"""Local FirmAE artifacts and isolated, network-disabled boot diagnostics.

The image transaction proves file identity on disk. It does not establish the
identity of a running guest process or authorize a verification result.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from ...arch.names import ARM32LE, MIPS32BE, MIPS32LE
from ...paths import resolve_under
from ...storage import save_json, sha
from ..runtime_observations import parse_serial_crash_signals

ImageKind = Literal["raw_verified_work", "raw_base", "raw_scratch", "tarball"]
MountBackend = Literal["auto", "libguestfs", "losetup"]
_ARCHES = {
    MIPS32BE: MIPS32BE, "mipseb": MIPS32BE, "mips": MIPS32BE, "mipsbe": MIPS32BE,
    MIPS32LE: MIPS32LE, "mipsel": MIPS32LE, "mipsle": MIPS32LE,
    ARM32LE: ARM32LE, "armel": ARM32LE, "arm": ARM32LE, "armle": ARM32LE,
}
_KERNELS = {
    MIPS32BE: ("qemu-system-mips", "vmlinux.mipseb.4"),
    MIPS32LE: ("qemu-system-mipsel", "vmlinux.mipsel.4"),
    ARM32LE: ("qemu-system-arm", "zImage.armel"),
}


def normalize_firmae_arch(architecture: str) -> str:
    """Map a supported FirmAE architecture spelling to its registry name."""
    try:
        return _ARCHES[architecture.strip().lower()]
    except KeyError as exc:
        raise ValueError("Unsupported FirmAE architecture") from exc


def firmae_boot_artifacts(architecture: str) -> tuple[str, str]:
    """Return the QEMU executable and kernel filename for a FirmAE architecture."""
    return _KERNELS[normalize_firmae_arch(architecture)]


def parse_run_sh(source: Path | str) -> dict[str, str]:
    """Read literal assignments from a path or script text without evaluating shell code."""
    text = source.read_text(encoding="utf-8") if isinstance(source, Path) else source
    values = {}
    for line in text.splitlines():
        if not re.match(r"^\s*(?:export\s+)?[A-Za-z_][A-Za-z_0-9]*=", line):
            continue
        try:
            words = shlex.split(line, comments=True)
        except ValueError:
            continue
        if words and words[0] == "export":
            words.pop(0)
        if len(words) != 1:
            continue
        name, _, value = words[0].partition("=")
        if re.fullmatch(r"[A-Za-z0-9_./:-]+", value):
            values[name] = value
    return values


def derive_host_cidr(guest_ip: str, prefix: int = 24) -> str:
    """Select an adjacent host address in the supplied guest IPv4 subnet."""
    guest = ipaddress.IPv4Interface(guest_ip if "/" in guest_ip else f"{guest_ip}/{prefix}")
    network = guest.network
    if network.prefixlen == 32 or (network.prefixlen < 31 and guest.ip in
                                   (network.network_address, network.broadcast_address)):
        raise ValueError("Guest address has no usable peer")
    host = next(ip for ip in network.hosts() if ip != guest.ip)
    return f"{host}/{network.prefixlen}"


def find_verified_work_image(verified_dir: Path | None) -> Path | None:
    """Look only in the caller's case-specific verified artifact directory."""
    if verified_dir is None:
        return None
    path = verified_dir / "image.work.raw"
    return path if path.is_file() and not path.is_symlink() else None


def resolve_image_source(case_dir: Path, *, verified_dir: Path | None = None,
                         scratch_dir: Path | None = None) -> tuple[ImageKind, Path]:
    """Prefer verified work, base, scratch, then an exported root filesystem."""
    scratch = scratch_dir or case_dir
    work = find_verified_work_image(verified_dir or case_dir)
    if work:
        return "raw_verified_work", work
    for kind, path in (("raw_base", scratch / "image.base.raw"),
                       ("raw_scratch", scratch / "image.raw"),
                       ("tarball", case_dir / "image.tar.gz")):
        if path.is_file() and not path.is_symlink():
            return kind, path
    raise FileNotFoundError("No usable FirmAE image source")


def parse_report_nvram_prereqs(report: Mapping) -> tuple[str, ...]:
    """Return only declared key names from the report's nvram_prereqs list or map."""
    keys = report.get("nvram_prereqs", [])
    if not isinstance(keys, (list, Mapping)) or any(
            not isinstance(key, str) or not key.strip() for key in keys):
        raise ValueError("Invalid NVRAM prerequisites")
    return tuple(sorted(set(keys)))


@dataclass(frozen=True, slots=True)
class FirmAECaseConfig:
    """Case-local artifact selection and static boot metadata."""

    arch: str
    image_source: ImageKind
    image_path: Path
    kernel_dir: Path
    guest_ip: str | None = None
    host_cidr: str | None = None
    network_type: str | None = None
    net_bridge: str | None = None
    net_interface: str | None = None
    nvram_prereqs: tuple[str, ...] = ()
    use_init_flag: bool | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "arch", normalize_firmae_arch(self.arch))
        if self.image_source not in ("raw_verified_work", "raw_base", "raw_scratch", "tarball"):
            raise ValueError("Unsupported image source")


def load_firmae_case_config(case_dir: Path, *, kernel_dir: Path,
                            verified_dir: Path | None = None, scratch_dir: Path | None = None,
                            arch: str | None = None, report: Mapping | None = None) -> FirmAECaseConfig:
    """Load non-executable case metadata, accepting exports without a run script."""
    kind, path = resolve_image_source(case_dir, verified_dir=verified_dir, scratch_dir=scratch_dir)
    script = case_dir / "run.sh"
    data = parse_run_sh(script) if script.is_file() else {}
    architecture = arch or data.get("ARCHEND") or data.get("ARCH")
    if not arch and architecture in ("mips", "arm") and "ENDIAN" in data:
        architecture += data["ENDIAN"]
    if not architecture:
        architecture = ((scratch_dir or case_dir) / "architecture").read_text().strip()
    ip = data.get("GUEST_IP") or data.get("IP_ADDRESS") or data.get("IP_ADDRESS_0") or data.get("IP")
    return FirmAECaseConfig(
        normalize_firmae_arch(architecture), kind, path.resolve(), kernel_dir.resolve(),
        ip, derive_host_cidr(ip) if ip else None, data.get("NETWORK_TYPE"),
        data.get("NET_BRIDGE"), data.get("NET_INTERFACE"),
        parse_report_nvram_prereqs(report or {}))


def _copy_disk(source: Path, dest: Path) -> None:
    # GNU cp preserves holes and can clone extents on a supporting filesystem.
    if source.is_symlink() or not source.is_file():
        raise ValueError("Expected a regular source image")
    subprocess.run(["cp", "--reflink=auto", "--sparse=always", "--", str(source), str(dest)],
                   check=True, timeout=600)
    dest.chmod(0o600)


def _publish(staged: Path, final: Path) -> None:
    with staged.open("rb") as stream:
        os.fsync(stream.fileno())
    os.replace(staged, final)
    directory = os.open(final.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def select_mount_backend(preferred: MountBackend = "auto") -> Literal["libguestfs", "losetup"]:
    """Prefer a usable appliance, falling back to Linux loop devices for trusted disks."""
    if preferred in ("libguestfs", "losetup"):
        return preferred
    if preferred != "auto":
        raise ValueError("Unknown mount backend")
    if all(shutil.which(tool) for tool in ("guestfish", "guestmount", "guestunmount")) and (
            os.geteuid() == 0 or os.environ.get("LIBGUESTFS_BACKEND")
            or any(os.access(kernel, os.R_OK) for kernel in Path("/boot").glob("vmlinuz*"))):
        return "libguestfs"
    if all(shutil.which(tool) for tool in ("losetup", "mount", "umount")):
        return "losetup"
    return "libguestfs"


def _sudo(*args: str | Path, timeout: int = 60) -> str:
    return subprocess.run(["sudo", "-n", *map(str, args)], check=True, timeout=timeout,
                          stdout=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL).stdout.strip()


@contextmanager
def _loop_mount(image: Path, sandbox: Path, *, read_only: bool,
                create: bool = False) -> Iterator[Path]:
    flags = ["--read-only"] if read_only else []
    loop = _sudo("losetup", "-Pf", "--show", *flags, image)
    if not re.fullmatch(r"/dev/loop[0-9]+", loop):
        raise OSError("Unexpected loop device")
    try:
        partition = Path(loop + "p1")
        deadline = time.monotonic() + 10
        while not partition.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("Loop partition did not appear")
            time.sleep(0.05)
        if create:
            _sudo("mkfs.ext2", "-q", partition)
        root = Path(tempfile.mkdtemp(dir=sandbox))
        mounted = False
        try:
            options = ("ro," if read_only else "") + "nodev,nosuid,noexec"
            _sudo("mount", "-o", options, partition, root)
            mounted = True
            yield root
        finally:
            try:
                # A timed-out mount command may have attached the partition.
                if mounted or root.is_mount():
                    try:
                        if not read_only:
                            _sudo("sync", "-f", root)
                    finally:
                        _sudo("umount", root)
            finally:
                if not root.is_mount():
                    root.rmdir()
    finally:
        _sudo("losetup", "-d", loop)


def _sudo_install(destination: Path, source: Path, original: os.stat_result | None) -> None:
    staged = destination.with_name(f".stage-{uuid.uuid4().hex}")
    mode, uid, gid = 0o644, 0, 0
    if original:
        mode, uid, gid = stat.S_IMODE(original.st_mode), original.st_uid, original.st_gid
    with ExitStack() as cleanup:
        cleanup.callback(_sudo, "rm", "-f", staged)
        _sudo("install", "-m", f"{mode:04o}", "-o", str(uid), "-g", str(gid),
              source.absolute(), staged)
        _sudo("mv", "-f", staged, destination)
        cleanup.pop_all()


def _replace_file(destination: Path, source: Path, *, use_sudo: bool = False) -> None:
    original = destination.lstat()
    if not stat.S_ISREG(original.st_mode) or source.is_symlink() or not source.is_file():
        raise ValueError("Expected a regular target and replacement")
    if use_sudo and (not os.access(destination.parent, os.W_OK)
                     or original.st_uid != os.geteuid()
                     or original.st_gid not in {os.getegid(), *os.getgroups()}):
        _sudo_install(destination, source, original)
        return
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
        staged = Path(stream.name)
        try:
            with source.open("rb") as candidate:
                shutil.copyfileobj(candidate, stream)
            stream.flush()
            os.fchown(stream.fileno(), original.st_uid, original.st_gid)
            os.fchmod(stream.fileno(), stat.S_IMODE(original.st_mode))
            os.fsync(stream.fileno())
            stream.close()
            _publish(staged, destination)
        finally:
            staged.unlink(missing_ok=True)


def write_guest_text(path: Path, text: str, *, use_sudo: bool = False) -> None:
    """Write validated metadata to a resolved path on an offline staging disk."""
    if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_nlink != 1)):
        raise ValueError("Unsafe guest metadata file")
    if use_sudo and not os.access(path if path.exists() else path.parent, os.W_OK):
        with tempfile.NamedTemporaryFile() as stream:
            stream.write(text.encode())
            stream.flush()
            _sudo_install(path, Path(stream.name), path.stat() if path.exists() else None)
    else:
        path.write_text(text, encoding="utf-8")


class SandboxImageManager:
    """Own a new private directory containing a sealed base and disposable work disk.

    The loop backend uses the host kernel and requires trusted local images.
    """

    def __init__(self, config: FirmAECaseConfig, sandbox_dir: Path, *,
                 prefer_qcow2: bool = False, disk_mib: int = 1024,
                 mount_backend: MountBackend = "auto"):
        self.config = config
        self.sandbox_dir = sandbox_dir.absolute()
        self.mount_backend = select_mount_backend(mount_backend)
        overlay = self.mount_backend == "libguestfs" and prefer_qcow2 and shutil.which("qemu-img")
        self.format = "qcow2" if overlay else "raw"
        self.sandbox_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.base = self.sandbox_dir / "base.raw"
        self.work = self.sandbox_dir / f"work.{self.format}"
        self.disk_mib = disk_mib
        self.base_sha256: str | None = None
        self.has_wrapper_init = False
        self._prepared_digests: dict[str, str] = {}
        self._baseline: dict[str, str] = {}
        self._lock = threading.Lock()

    @property
    def needs_sudo(self) -> bool:
        """Return whether guest ownership may require privileged file operations."""
        return self.mount_backend == "losetup" and os.geteuid() != 0

    def build_base_from_tarball(self, destination: Path) -> None:
        """Create a staged MBR disk with a single ext2 partition."""
        if (destination.parent.resolve().parent != self.sandbox_dir.resolve()
                or destination.parent.is_symlink()
                or destination.exists() or destination.is_symlink()):
            raise ValueError("Expected an unused sandbox destination")
        if self.config.image_source != "tarball" or self.disk_mib < 64:
            raise ValueError("Expected a tarball and at least 64 MiB")
        with destination.open("xb") as stream:
            stream.truncate(self.disk_mib * 1024 * 1024)
        if self.mount_backend == "losetup":
            subprocess.run(["sfdisk", str(destination)], input="label: dos\n,,L\n",
                           text=True, check=True, timeout=60)
            with _loop_mount(destination, self.sandbox_dir, read_only=False, create=True) as root:
                _sudo("tar", "--no-same-owner", "--no-overwrite-dir", "-xzf",
                      self.config.image_path.resolve(), "-C", root, timeout=600)
            return
        subprocess.run([
            "guestfish", "--rw", "--format=raw", "-a", str(destination),
            "run", ":", "part-disk", "/dev/sda", "mbr", ":",
            "mkfs", "ext2", "/dev/sda1", ":", "mount", "/dev/sda1", "/", ":",
            "tar-in", str(self.config.image_path.resolve()), "/", "compress:gzip", ":",
            "sync", ":", "umount-all",
        ], check=True, timeout=600)

    def initialize(self) -> None:
        """Copy or construct the base once, hash it, then prepare the first work disk."""
        if self.base.exists() or self.base_sha256 is not None:
            raise RuntimeError("Sandbox already initialized")
        source = self.config.image_path
        if source.is_symlink() or not source.is_file():
            raise ValueError("Invalid image source")
        digest = sha(source)
        with self._stage() as staged:
            if self.config.image_source == "tarball":
                self.build_base_from_tarball(staged)
            else:
                _copy_disk(source, staged)
            base_digest = sha(staged)
            if sha(source) != digest or (self.config.image_source != "tarball" and base_digest != digest):
                raise OSError("Image changed during staging")
            staged.chmod(0o400)
            _publish(staged, self.base)
        self.base_sha256 = base_digest
        save_json(self.sandbox_dir / "image.json", {
            "source_sha256": digest, "base_sha256": base_digest, "format": self.format})
        self._reset()

    @contextmanager
    def reserve_disk(self) -> Iterator[None]:
        """Exclude overlapping boot, mount and transaction operations."""
        if not self._lock.acquire(blocking=False):
            raise RuntimeError("Disk already in use")
        try:
            yield
        finally:
            self._lock.release()

    @contextmanager
    def _stage(self) -> Iterator[Path]:
        with self.reserve_disk(), tempfile.TemporaryDirectory(dir=self.sandbox_dir) as directory:
            yield Path(directory) / "staged.img"

    @contextmanager
    def mount_work_image(self, *, read_only: bool = True) -> Iterator[Path]:
        """Mount the active raw or QCOW2 disk with an explicit format."""
        with self.reserve_disk():
            with self._mount(self.work, read_only=read_only) as root:
                yield root

    @contextmanager
    def _mount(self, image: Path, *, read_only: bool) -> Iterator[Path]:
        if image.is_symlink() or not image.is_file():
            raise ValueError("Missing or unsafe sandbox disk")
        if self.mount_backend == "losetup":
            with _loop_mount(image, self.sandbox_dir, read_only=read_only) as root:
                yield root
            return
        root = Path(tempfile.mkdtemp(dir=self.sandbox_dir))
        image_format = "raw" if image == self.base else self.format
        command = ["guestmount", "--no-fork", "--ro" if read_only else "--rw",
                   f"--format={image_format}", "-a", str(image), "-m", "/dev/sda1", str(root)]
        try:
            with subprocess.Popen(command, stdin=subprocess.DEVNULL) as process:
                try:
                    deadline = time.monotonic() + 120
                    while not root.is_mount():
                        if process.poll() is not None or time.monotonic() >= deadline:
                            raise OSError("Guest mount failed")
                        time.sleep(0.05)
                    yield root
                finally:
                    try:
                        if root.is_mount():
                            subprocess.run(["guestunmount", str(root)], check=True, timeout=60)
                        if process.wait(timeout=60):
                            raise OSError("Guest mount exited unsuccessfully")
                    finally:
                        if process.poll() is None:
                            process.kill()
        finally:
            root.rmdir()

    def prepare_guest_image(self, root: Path) -> bool:
        """Preserve wrapper-managed settings and apply literal metadata on plain disks."""
        directory = resolve_under(root, "firmadyne")
        if not directory.is_dir():
            raise ValueError("Missing FirmAE guest files")
        if resolve_under(root, "firmadyne/wrapperInit.sh").is_file():
            return True
        for name in ("network_type", "net_bridge", "net_interface"):
            value = getattr(self.config, name)
            if value is not None:
                if not re.fullmatch(r"[a-zA-Z0-9_.:-]+", value):
                    raise ValueError("Invalid guest metadata")
                path = resolve_under(directory, name)
                write_guest_text(path, value + "\n", use_sudo=self.needs_sudo)
        return False

    def guest_digest(self, root: Path, relative: str, algorithm: Literal["sha256", "md5"] = "sha256") -> str:
        """Measure a resolved regular guest file, including root-owned executables."""
        target = resolve_under(root, relative)
        if not target.is_file() or algorithm not in ("sha256", "md5"):
            raise ValueError("Invalid digest request")
        if self.needs_sudo and not os.access(target, os.R_OK):
            return _sudo(algorithm + "sum", target).split()[0]
        if algorithm == "sha256":
            return sha(target)
        with target.open("rb") as stream:
            return hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()

    def _target_digest(self, image: Path, target_rel: str) -> str:
        with self._mount(image, read_only=True) as root:
            return self.guest_digest(root, target_rel)

    def _prepare_staged_image(self, staged: Path,
                              replacement: tuple[str, Path] | None = None) -> bool:
        """Build a fresh boot disk from the sealed base, optionally patching one target."""
        if not self.base_sha256 or sha(self.base) != self.base_sha256:
            raise OSError("Base image digest mismatch")
        if self.format == "qcow2":
            subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", "raw",
                            "-b", str(self.base), str(staged)], check=True, timeout=60)
        else:
            _copy_disk(self.base, staged)
            if sha(staged) != self.base_sha256:
                raise OSError("Work image copy mismatch")
        self._prepared_digests.clear()
        with self._mount(staged, read_only=False) as root:
            wrapper = self.prepare_guest_image(root)
            if replacement is not None:
                target_rel, new_binary = replacement
                target = resolve_under(root, target_rel)
                if not target.is_file():
                    raise ValueError("Expected a regular target")
                _replace_file(target, new_binary, use_sudo=self.needs_sudo)
        if self._prepared_digests:
            with self._mount(staged, read_only=True) as root:
                for name, digest in self._prepared_digests.items():
                    if self.guest_digest(root, name) != digest:
                        raise OSError("Prepared guest metadata digest mismatch")
        return wrapper

    def _reset(self) -> dict[str, str]:
        with self._stage() as staged:
            wrapper = self._prepare_staged_image(staged)
            actual = {name: self._target_digest(staged, name) for name in self._baseline}
            if actual != self._baseline:
                raise OSError("Restored target digest mismatch")
            _publish(staged, self.work)
            self.has_wrapper_init = wrapper
            return actual

    def replace_target_in_image(self, target_rel: str, new_binary: Path) -> str:
        """Publish one verified replacement, discarding all previous guest writes."""
        if not new_binary.is_file():
            raise ValueError("Expected a regular binary")
        expected = sha(new_binary)
        with self._stage() as staged:
            wrapper = self._prepare_staged_image(staged, (target_rel, new_binary))
            original = self._target_digest(self.base, target_rel)
            actual = self._target_digest(staged, target_rel)
            if actual != expected or sha(new_binary) != expected:
                raise OSError("Replacement digest mismatch")
            _publish(staged, self.work)
            self.has_wrapper_init = wrapper
            self._baseline.setdefault(target_rel, original)
            return actual

    def restore_target_in_image(self, target_rel: str) -> str:
        """Reset the whole disk, checking every replaced file before publication."""
        if target_rel not in self._baseline:
            raise ValueError("No recorded baseline for target")
        return self._reset()[target_rel]

    def rollback(self, target_rel: str) -> str:
        """Return the freshly measured target digest after rollback."""
        return self.restore_target_in_image(target_rel)


def build_qemu_command(config: FirmAECaseConfig, work_image: Path, serial_log: Path, *,
                       image_format: Literal["raw", "qcow2"] = "raw",
                       has_wrapper_init: bool = False,
                       use_init_flag: bool | None = None) -> list[str]:
    """Build a local full-system boot with no NIC, guest input or monitor."""
    if image_format not in ("raw", "qcow2"):
        raise ValueError("Unsupported disk format")
    binary, kernel = _KERNELS[config.arch]
    arm = config.arch == ARM32LE
    init_flag = config.use_init_flag if use_init_flag is None else use_init_flag
    init = "init" if arm or has_wrapper_init or init_flag else "rdinit"
    root, console = ("vda1", "ttyAMA0") if arm else ("sda1", "ttyS0")
    image = str(work_image.absolute()).replace(",", ",,")
    drive = f"file={image},format={image_format}"
    if arm:
        machine = ["-M", "virt", "-cpu", "cortex-a15", "-drive", drive + ",if=none,id=disk",
                   "-device", "virtio-blk-device,drive=disk"]
    else:
        machine = ["-M", "malta", "-drive", drive + ",if=ide,index=0"]
    return [
        binary, *machine, "-m", "256M", "-kernel", str(config.kernel_dir / kernel),
        "-append", f"root=/dev/{root} rw console={console} {init}=/firmadyne/preInit.sh",
        "-nodefaults", "-display", "none", "-monitor", "none", "-nic", "none",
        "-serial", f"file:{serial_log.absolute()}", "-no-reboot",
    ]


class FirmAEAuthoritativeSession:
    """Manage a diagnostic boot in a process-scoped Linux network namespace.

    A new anonymous namespace needs no persistent name or deletion authority.
    A running emulator supplies no evidence of a live target process.
    """

    def __init__(self, config: FirmAECaseConfig, sandbox_dir: Path, *,
                 prefer_qcow2: bool = False, cleanup: bool = False):
        self.config = config
        self.sandbox_dir = sandbox_dir.absolute()
        self.cleanup = cleanup
        self.prefer_qcow2 = prefer_qcow2
        self.images: SandboxImageManager | None = None
        self.serial_log: Path | None = None
        self._process: subprocess.Popen | None = None
        self._identity: tuple[int, int] | None = None
        self._disk_use = ExitStack()

    def __enter__(self) -> FirmAEAuthoritativeSession:
        """Start the emulator and unwind even if setup fails midway."""
        with ExitStack() as cleanup:
            cleanup.callback(self.close)
            session = self.start()
            cleanup.pop_all()
            return session

    def __exit__(self, exc_type, exc, traceback) -> None:
        """Stop the child before any optional directory removal."""
        self.close()

    def start(self) -> FirmAEAuthoritativeSession:
        """Launch a non-root emulator with a fresh log for this boot."""
        if os.geteuid() == 0:
            raise PermissionError("Run the emulator as an unprivileged account")
        if self._process is not None:
            raise RuntimeError("Stop the previous emulator before launching another")
        if self.images is None:
            self.images = SandboxImageManager(self.config, self.sandbox_dir,
                                              prefer_qcow2=self.prefer_qcow2)
            st = self.sandbox_dir.lstat()
            self._identity = st.st_dev, st.st_ino
            self.images.initialize()
        images = self.images
        self.serial_log = self.sandbox_dir / f"serial0-{uuid.uuid4().hex}.log"
        cmd = build_qemu_command(self.config, images.work, self.serial_log,
                                 image_format=images.format,
                                 has_wrapper_init=images.has_wrapper_init)
        with ExitStack() as cleanup:
            self._disk_use.enter_context(images.reserve_disk())
            cleanup.callback(self._disk_use.close)
            if images.work.is_symlink() or not images.work.is_file():
                raise OSError("Missing or unsafe work image")
            self._process = subprocess.Popen(
                ["unshare", "--user", "--map-current-user", "--net", "--", *cmd],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, close_fds=True)
            cleanup.pop_all()
        return self

    def status(self) -> dict:
        """Report emulator state separately from unavailable guest identity."""
        process = self._process
        running = process is not None and process.poll() is None
        return {"ok": running, "target": None, "emulator_pid": process.pid if running else None,
                "authoritative_verification": False}

    def serial_crash_signals(self, *, start_offset: int = 0) -> list[dict]:
        """Read boot diagnostics without attributing system events to a target."""
        if not self.serial_log or not self.serial_log.is_file():
            return []
        text = self.serial_log.read_text(encoding="utf-8", errors="replace")
        return parse_serial_crash_signals(text, start_offset=start_offset)

    def stop(self, timeout: float = 10.0) -> None:
        """Reap the owned child, escalating to a kill after the grace period."""
        process = self._process
        if process is not None:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            self._process = None
            self._disk_use.close()

    def restart(self) -> FirmAEAuthoritativeSession:
        """Reboot from the current private work disk."""
        self.stop()
        return self.start()

    def close(self) -> None:
        """Clean up only the directory created by this instance."""
        self.stop()
        if self.cleanup and self._identity is not None and self.images is not None:
            with self.images.reserve_disk():
                st = self.sandbox_dir.lstat()
                if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != self._identity:
                    raise RuntimeError("Refusing to remove a different sandbox")
                if any(path.is_mount() for path in self.sandbox_dir.iterdir()):
                    raise RuntimeError("Refusing to remove a mounted sandbox")
                shutil.rmtree(self.sandbox_dir)
            self._identity = None
            self.images = None
