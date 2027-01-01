"""Private, disposable FirmAE boots for local firmware regression testing."""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import uuid
from collections.abc import Collection, Mapping, Sequence
from contextlib import ExitStack
from pathlib import Path
from textwrap import indent
from typing import Any, Literal

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from ...arch.names import ARM32LE
from ...errors import RepairError
from ...paths import resolve_under
from ...storage import sha
from ..runtime_observations import (
    HttpObservation, MarkerObservation, NvramSnapshot, ProtocolObservation,
    ServiceLivenessObservation, parse_serial_crash_signals,
)
from ..webroots import WEBROOT_DIRS, resolve_in_rootfs
from .firmae_authoritative import (
    FirmAECaseConfig, MountBackend, SandboxImageManager, derive_host_cidr,
    firmae_boot_artifacts, write_guest_text,
)
from .firmae_telemetry import Serial1Telemetry
from .firmae_transport import (
    deliver_http_in_netns, deliver_protocol_in_netns, deliver_tcp_exchange_in_netns,
    deliver_tcp_in_netns, deliver_udp_in_netns, netns_prefix,
)


def build_live_qemu_command(config: FirmAECaseConfig, work_image: Path, serial0_log: Path,
                            serial1_sock: Path, monitor_sock: Path, *, tap_name: str,
                            image_format: Literal["raw", "qcow2"] = "raw",
                            has_wrapper_init: bool = False, use_init_flag: bool | None = None,
                            memory_mib: int = 1024) -> list[str]:
    """Build the architecture-specific argument vector for use only inside the private netns."""
    if image_format not in ("raw", "qcow2") or not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", tap_name):
        raise ValueError("Invalid image format or TAP name")
    if type(memory_mib) is not int or memory_mib <= 0:
        raise ValueError("Invalid guest memory size")
    binary, kernel = firmae_boot_artifacts(config.arch)
    arm = config.arch == ARM32LE
    root = "vda1" if arm else "sda1"
    init_flag = config.use_init_flag if use_init_flag is None else use_init_flag
    init = "init" if arm or has_wrapper_init or init_flag else "rdinit"
    image = str(work_image.absolute()).replace(",", ",,")
    drive = (["-drive", f"if=none,file={image},format={image_format},id=rootfs",
              "-device", "virtio-blk-device,drive=rootfs"] if arm else
             ["-drive", f"if=ide,format={image_format},file={image}"])
    append = (f"root=/dev/{root} console=ttyS0 nandsim.parts=64,64,64,64,64,64,64,64,64,64 "
              f"{init}=/firmadyne/preInit.sh rw debug ignore_loglevel print-fatal-signals=1 "
              "FIRMAE_NET=true FIRMAE_NVRAM=true FIRMAE_KERNEL=true FIRMAE_ETC=true "
              "user_debug=0 firmadyne.syscall=1")
    if any("," in str(p) for p in (serial0_log, serial1_sock, monitor_sock)):
        raise ValueError("Unsupported comma in QEMU character device path")
    # The ARM virt guest has no second UART. Keep the same private telemetry socket.
    serial1 = [
        "-device", "virtio-serial-device",
        "-chardev", f"socket,id=s1,path={serial1_sock.absolute()},server=on,wait=off",
        "-device", "virtconsole,chardev=s1",
    ] if arm else ["-serial", f"unix:{serial1_sock.absolute()},server,nowait"]
    nic = "virtio-net-device" if arm else "e1000"
    args = [
        binary, "-m", str(memory_mib), "-M", "virt" if arm else "malta",
        "-kernel", str(config.kernel_dir / kernel), *drive, "-append", append,
        "-serial", f"file:{serial0_log.absolute()}",
        *serial1,
        "-monitor", f"unix:{monitor_sock.absolute()},server,nowait", "-display", "none",
        "-no-reboot", "-device", f"{nic},netdev=net0",
        "-netdev", f"tap,id=net0,ifname={tap_name},script=no",
    ]
    if not arm:
        for i in range(1, 4):
            args.extend(["-device", f"e1000,netdev=net{i}", "-netdev",
                         f"socket,id=net{i},listen=:{2000+i}"])
    return args


_RESTART_WEB = re.compile(r"(?m)^[ \t]*# --- RESTART_WEB_SERVICE")
_FIX_MARK = "# --- V3_COLD_BOOT_FIX ---"
_RUN_FIXES = """if [ -x /firmadyne/sh ]; then
    /firmadyne/sh /firmadyne/agent_fixes.sh
else
    /bin/sh /firmadyne/agent_fixes.sh
fi
"""
# Restore the image's CGI arguments before the generic web restart can run.
_FIX_LINK = f"""if [ -d /tmp/www ] && [ -L /tmp/www/www.eng ]; then
    if rm -rf /tmp/www && ln -s /www.eng /tmp/www; then
        /firmadyne/busybox killall mini_httpd 2>/dev/null || true
{indent(_RUN_FIXES.rstrip(), "        ")}
    fi
fi
"""


def prepare_wrapper_cold_boot(root: Path, *, use_sudo: bool = False) -> bool:
    """Normalize a complete wrapper installation immediately before its web restart."""
    wrapper, post, fixes = (resolve_under(root, f"firmadyne/{name}.sh")
                            for name in ("wrapperInit", "postFixInit", "agent_fixes"))
    if not all(path.is_file() for path in (wrapper, post, fixes)):
        return False
    text = post.read_text(encoding="utf-8")
    restart = _RESTART_WEB.search(text)
    if not restart or _FIX_MARK in text:
        return False
    head, tail = text[:restart.start()], text[restart.start():]
    block = _FIX_MARK + "\n"
    existing = re.search(
        r"(?m)^[ \t]*(?:(?P<shell>(?:/(?:bin|firmadyne)/)?sh)[ \t]+)?"
        r"/firmadyne/agent_fixes\.sh(?P<suffix>[ \t].*)?$", head
    )
    if not existing:
        block += _RUN_FIXES
    elif existing["shell"] in ("sh", "/bin/sh") and not (existing["suffix"] or "").strip():
        # Replace only a standalone legacy invocation, preserving custom command lines.
        head = head[:existing.start()] + _RUN_FIXES.rstrip() + head[existing.end():]
    write_guest_text(post, head + block + _FIX_LINK + tail, use_sudo=use_sudo)
    return True


_POSTFIX_MARK = "# --- V3_POSTFIX_DONE ---"
_POSTFIX_DONE = "/tmp/.v3_postfix_done"


def prepare_postfix_done_sentinel(root: Path, *, use_sudo: bool = False) -> bool:
    """Append a completion signal after the wrapper's final web service restart."""
    wrapper = resolve_under(root, "firmadyne/wrapperInit.sh")
    post = resolve_under(root, "firmadyne/postFixInit.sh")
    if not wrapper.is_file() or not post.is_file():
        return False
    text = post.read_text(encoding="utf-8")
    if _POSTFIX_MARK in text:
        return False
    if text and not text.endswith("\n"):
        text += "\n"
    text += f"{_POSTFIX_MARK}\n: > {_POSTFIX_DONE} 2>/dev/null || true\n"
    write_guest_text(post, text, use_sudo=use_sudo)
    return True


_HVC0_MARK = "# --- V3_ARM_HVC0_CONSOLE ---"
# /dev can persist across boots. Never remove another init invocation's lock.
# Without the proc sysctl, each freshly staged disk starts with a clean fallback lock.
_HVC0_BLOCK = _HVC0_MARK + """
[ -c /dev/hvc0 ] || /firmadyne/busybox mknod /dev/hvc0 c 229 0 2>/dev/null || true
if [ -c /dev/hvc0 ]; then
    (
        boot_id=$(/firmadyne/busybox cat /proc/sys/kernel/random/boot_id 2>/dev/null) || boot_id=
        boot_id=${boot_id:-boot}
        /firmadyne/busybox mkdir /dev/.v3-hvc0-"$boot_id" 2>/dev/null || exit 0
        trap '/firmadyne/busybox rmdir /dev/.v3-hvc0-"$boot_id"' EXIT
        while true; do
            /firmadyne/sh </dev/hvc0 >/dev/hvc0 2>&1
            /firmadyne/busybox sleep 1
        done
    ) &
fi
"""
_DEV_MOUNT = re.compile(
    r"(?m)^[ \t]*(?:\S*/)?(?:busybox[ \t]+)?mount\b[^\n#;]*[ \t]/dev/?(?=[ \t;]|$).*(?:\n|$)"
)


def _arm_console_script(root: Path) -> Path:
    post = resolve_under(root, "firmadyne/postFixInit.sh")
    return post if post.is_file() else resolve_under(root, "firmadyne/preInit.sh")


def prepare_arm_hvc0_console(root: Path, *, use_sudo: bool = False) -> bool:
    """Attach one guest shell loop to the private ARM virtio console during boot."""
    script = _arm_console_script(root)
    if not script.is_file():
        return False
    text = script.read_text(encoding="utf-8")
    if _HVC0_MARK in text:
        return False
    if script.name == "postFixInit.sh":
        shebang = re.match(r"#![^\n]*(?:\n|$)", text)
        offset = shebang.end() if shebang else 0
    else:
        execute = re.search(r"(?m)^[ \t]*exec[ \t]+", text)
        offset = execute.start() if execute else len(text)
        mount = _DEV_MOUNT.search(text, 0, offset)
        if mount:
            offset = mount.end()
    head = text[:offset]
    if head and not head.endswith("\n"):
        head += "\n"
    write_guest_text(script, head + _HVC0_BLOCK + text[offset:], use_sudo=use_sudo)
    return True


def _executable_elf(root: Path, relative: str) -> bool:
    """Require an executable ELF or an interpreter-backed PIE on the offline disk."""
    try:
        path = resolve_under(root, relative)
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111 or info.st_nlink != 1:
            return False
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            if not any(seg["p_flags"] & 1 and seg["p_vaddr"] <= elf["e_entry"] < seg["p_vaddr"] + seg["p_filesz"]
                       for seg in elf.iter_segments(type="PT_LOAD")):
                return False
            return elf["e_type"] == "ET_EXEC" or (
                elf["e_type"] == "ET_DYN" and any(elf.iter_segments(type="PT_INTERP")))
    except (RepairError, OSError, ELFError, ValueError):
        return False


class _LiveImages(SandboxImageManager):
    """Perform cold boot preparation during staging, including every rollback."""

    has_postfix_done = False
    monitored_target_rel: str | None = None
    target_is_executable = False

    def prepare_guest_image(self, root: Path) -> bool:
        """Prepare boot hooks and record the final contents for staging verification."""
        wrapper = super().prepare_guest_image(root)
        if self.monitored_target_rel:
            self.target_is_executable = _executable_elf(root, self.monitored_target_rel)
        self.has_postfix_done = False
        updated = None
        if wrapper:
            cold_boot = prepare_wrapper_cold_boot(root, use_sudo=self.needs_sudo)
            added = prepare_postfix_done_sentinel(root, use_sudo=self.needs_sudo)
            post = resolve_under(root, "firmadyne/postFixInit.sh")
            self.has_postfix_done = added or (
                post.is_file() and _POSTFIX_MARK in post.read_text(encoding="utf-8"))
            if cold_boot or added:
                updated = "firmadyne/postFixInit.sh"
        else:
            for name in ("network_type", "net_bridge", "net_interface"):
                value = getattr(self.config, name)
                if value is not None:
                    digest = hashlib.sha256((value + "\n").encode("ascii")).hexdigest()
                    self._prepared_digests[f"firmadyne/{name}"] = digest
        if self.config.arch == ARM32LE and prepare_arm_hvc0_console(root, use_sudo=self.needs_sudo):
            updated = _arm_console_script(root).relative_to(root).as_posix()
        if updated:
            self._prepared_digests[updated] = self.guest_digest(root, updated)
        return wrapper


def _ip(*args: str) -> None:
    subprocess.run(["sudo", "-n", "ip", *args], check=True, timeout=15,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)


class PrivateNetnsTap:
    """Own a named Linux network namespace with one unprivileged TAP and no uplink."""

    def __init__(self, config: FirmAECaseConfig):
        guest = ipaddress.IPv4Interface(config.guest_ip or "").ip
        cidr = config.host_cidr or derive_host_cidr(config.guest_ip)
        host = ipaddress.IPv4Interface(cidr)
        if guest == host.ip or guest not in host.network or guest.is_loopback or guest.is_multicast:
            raise ValueError("Guest and TAP must be distinct peers on the same subnet")
        self.host_cidr = str(host)
        token = uuid.uuid4().hex[:8]
        self.ns = f"v3_{token}"
        self.tap_name = f"tap_{token}"
        self._identity: tuple[int, int] | None = None

    def _identity_on_disk(self) -> tuple[int, int]:
        entry = (Path("/run/netns") / self.ns).lstat()
        return entry.st_dev, entry.st_ino

    def check_owned(self) -> None:
        """Reject missing or replaced namespaces before entering or removing them."""
        if self._identity is None or self._identity != self._identity_on_disk():
            raise RuntimeError("Private namespace is no longer owned")

    def create(self) -> PrivateNetnsTap:
        """Create the namespace first and perform every link operation inside it."""
        if self._identity is not None:
            raise RuntimeError("Namespace already created")
        _ip("netns", "add", self.ns)
        with ExitStack() as cleanup:
            cleanup.callback(self._cancel_creation)
            self._identity = self._identity_on_disk()
            prefix = ("-n", self.ns)
            _ip(*prefix, "link", "set", "lo", "up")
            _ip(*prefix, "tuntap", "add", "dev", self.tap_name, "mode", "tap",
                "user", str(os.getuid()))
            _ip(*prefix, "addr", "add", self.host_cidr, "dev", self.tap_name)
            _ip(*prefix, "link", "set", self.tap_name, "up")
            cleanup.pop_all()
        return self

    def _cancel_creation(self) -> None:
        if self._identity is None:
            _ip("netns", "del", self.ns)
        else:
            self.close()

    def close(self) -> None:
        """Delete only the namespace created by this instance and its contained TAP."""
        if self._identity is None:
            return
        try:
            self.check_owned()
        except FileNotFoundError:
            self._identity = None
            return
        _ip("netns", "del", self.ns)
        self._identity = None

    def __enter__(self) -> PrivateNetnsTap:
        """Provision a fresh network for the scope."""
        return self.create()

    def __exit__(self, *exc) -> None:
        """Release the owned network."""
        self.close()


_WEB_SUFFIXES = {".html", ".htm", ".js", ".asp", ".cgi", ".css", ".conf", ".cfg",
                 ".config", ".xml", ".json", ".ini", ".shtml", ".php", ".inc"}


def _copy_out(source: Path, output: Path, relative: str, limit: int, use_sudo: bool) -> Path:
    dest = resolve_under(output, relative)
    dest.parent.mkdir(parents=True, exist_ok=True)
    size = source.stat().st_size
    if size > limit:
        raise ValueError("Extraction limit exceeded")
    with dest.open("xb") as dst:
        os.fchmod(dst.fileno(), 0o600)
        if use_sudo and not os.access(source, os.R_OK):
            subprocess.run(["sudo", "-n", "head", "-c", str(size), "--", str(source)],
                           stdin=subprocess.DEVNULL, stdout=dst, check=True, timeout=60)
        else:
            with source.open("rb") as src:
                shutil.copyfileobj(src, dst)
        if dst.tell() != size:
            raise OSError("Incomplete file extraction")
    return dest


def _extract(root: Path, target_rel: str, output: Path, count: int, limit: int,
             use_sudo: bool) -> dict:
    resolved_root = root.resolve(strict=True)
    target = resolve_under(resolved_root, target_rel)
    try:
        target_info = target.lstat()
    except OSError as exc:
        raise ValueError("Invalid extraction target") from exc
    if not stat.S_ISREG(target_info.st_mode) or target_info.st_size > 128 << 20:
        raise ValueError("Invalid target or target too large")
    resolved_output = output.resolve()
    if output.is_symlink() or resolved_output.is_relative_to(resolved_root):
        raise ValueError("Expected a separate output directory")
    output = resolved_output
    output.mkdir(mode=0o700, exist_ok=True, parents=True)
    binary = _copy_out(target, output, target_rel, 128 << 20, use_sudo)
    files: list[str] = []
    seen_files: set[tuple[int, int]] = set()
    seen_rels: set[str] = set()
    seen_roots: set[tuple[int, int]] = set()
    total_dirs_walked = 0
    max_dirs_per_root = 512
    max_total_dirs = 4096
    for web in WEBROOT_DIRS:
        if len(files) >= count or total_dirs_walked >= max_total_dirs:
            break
        directory = resolve_in_rootfs(resolved_root, web)
        if directory is None:
            continue
        try:
            dinfo = directory.lstat()
        except OSError:
            continue
        if not stat.S_ISDIR(dinfo.st_mode):
            continue
        root_key = (dinfo.st_dev, dinfo.st_ino)
        if root_key in seen_roots:
            continue
        seen_roots.add(root_key)
        root_visited: set[tuple[int, int]] = {root_key}
        total_dirs_walked += 1
        pending = [directory]
        while pending and len(files) < count:
            current = pending.pop()
            try:
                entries = sorted(os.listdir(current))
            except OSError:
                continue
            sub_dirs: list[Path] = []
            for name in entries:
                if len(files) >= count:
                    break
                child = current / name
                try:
                    cinfo = child.lstat()
                except OSError:
                    continue
                is_link = stat.S_ISLNK(cinfo.st_mode)
                try:
                    child_rel = child.relative_to(resolved_root).as_posix()
                except ValueError:
                    continue
                if is_link:
                    resolved = resolve_in_rootfs(resolved_root, child_rel)
                    if resolved is None:
                        continue
                    try:
                        cinfo = resolved.lstat()
                    except OSError:
                        continue
                else:
                    resolved = child
                if stat.S_ISDIR(cinfo.st_mode):
                    dkey = (cinfo.st_dev, cinfo.st_ino)
                    if (dkey not in root_visited and len(root_visited) < max_dirs_per_root
                            and total_dirs_walked < max_total_dirs):
                        root_visited.add(dkey)
                        total_dirs_walked += 1
                        sub_dirs.append(resolved)
                    continue
                if not stat.S_ISREG(cinfo.st_mode):
                    continue
                try:
                    canonical_rel = resolved.relative_to(resolved_root).as_posix()
                    contained = resolve_under(resolved_root, canonical_rel)
                except (RepairError, RuntimeError, OSError, ValueError):
                    continue
                if contained == target:
                    continue
                if contained.suffix.lower() in _WEB_SUFFIXES:
                    export_rel = canonical_rel
                elif is_link and child.suffix.lower() in _WEB_SUFFIXES:
                    export_rel = child_rel
                else:
                    continue
                try:
                    resolve_under(output, export_rel)
                except (RepairError, RuntimeError, OSError, ValueError):
                    continue
                fkey = (cinfo.st_dev, cinfo.st_ino)
                if fkey in seen_files or export_rel in seen_rels:
                    continue
                if cinfo.st_size <= limit:
                    _copy_out(contained, output, export_rel, limit, use_sudo)
                    seen_files.add(fkey)
                    seen_rels.add(export_rel)
                    files.append(export_rel)
            pending.extend(reversed(sub_dirs))
    return {"target": str(binary), "target_sha256": sha(binary), "web_files": files,
            "web_file_count": len(files)}


def _guest_target(relative: str) -> str:
    if (not re.fullmatch(r"[A-Za-z0-9._/-]{1,239}", relative) or ".." in relative
            or any(part in ("", ".") for part in relative.split("/"))):
        raise ValueError("Invalid relative guest target")
    return "/" + relative


def _digest_matches(measured: tuple[str, str] | None, expected_sha256: str,
                    expected_md5: str | None) -> bool:
    if measured is None:
        return False
    algorithm, actual = measured
    expected = {"sha256": expected_sha256, "md5": expected_md5}.get(algorithm)
    return bool(expected and expected.lower() == actual)


class FirmAELiveSession:
    """Run one isolated guest at a time from a sealed, case-local disk baseline."""

    def __init__(self, config: FirmAECaseConfig, sandbox_dir: Path, *,
                 mount_backend: MountBackend = "auto", prefer_qcow2: bool = False,
                 cleanup: bool = False, memory_mib: int = 1024, use_init_flag: bool | None = None,
                 disk_mib: int = 1024, monitored_comms: Collection[str] | None = None,
                 monitored_target_rel: str | None = None):
        self.config = config
        self.monitored_comms = frozenset(monitored_comms or ())
        self._monitored_target_rel = monitored_target_rel
        self.sandbox_dir = sandbox_dir.absolute()
        self.cleanup = cleanup
        self.memory_mib = memory_mib
        self.use_init_flag = use_init_flag
        self._image_options = dict(mount_backend=mount_backend, prefer_qcow2=prefer_qcow2,
                                   disk_mib=disk_mib)
        self.images: _LiveImages | None = None
        self.network: PrivateNetnsTap | None = None
        self.serial_log: Path | None = None
        self._socket_dir: tempfile.TemporaryDirectory | None = None
        self._configure_sockets()
        self._pidfile = self.sandbox_dir / "qemu.pid"
        self._identity: tuple[int, int] | None = None
        self._process: subprocess.Popen | None = None
        self._disk = ExitStack()

    def _configure_sockets(self) -> None:
        directory = self.sandbox_dir
        # Both socket names have the same byte length. Keep room for the NUL.
        if len(os.fsencode(directory / "serial1.sock")) >= 104:
            self._socket_dir = tempfile.TemporaryDirectory(prefix="v3sock_")
            directory = Path(self._socket_dir.name)
            if len(os.fsencode(directory / "serial1.sock")) >= 104:
                self._socket_dir.cleanup()
                self._socket_dir = None
                raise ValueError("Temporary directory path too long for Unix sockets")
        self.serial1_sock = directory / "serial1.sock"
        self.monitor_sock = directory / "monitor.sock"
        self.telemetry = Serial1Telemetry(self.serial1_sock)

    def __enter__(self) -> FirmAELiveSession:
        """Start a fresh guest and wait for the default web endpoint."""
        with ExitStack() as cleanup:
            cleanup.callback(self.close)
            session = self.start()
            cleanup.pop_all()
            return session

    def __exit__(self, *exc) -> None:
        """Release the emulator, network and optional sandbox."""
        self.close()

    def _check_directory(self) -> None:
        info = self.sandbox_dir.lstat()
        if (self._identity != (info.st_dev, info.st_ino) or not stat.S_ISDIR(info.st_mode)
                or info.st_mode & 0o077 or info.st_uid != os.geteuid()):
            raise RuntimeError("Unsafe or replaced sandbox")

    def _images(self) -> _LiveImages:
        if self.images is None:
            self.images = _LiveImages(self.config, self.sandbox_dir, **self._image_options)
            self.images.monitored_target_rel = self._monitored_target_rel
            info = self.sandbox_dir.lstat()
            self._identity = info.st_dev, info.st_ino
            self.images.initialize()
        self._check_directory()
        if not self.images.base_sha256 or not self.images.work.is_file() or self.images.work.is_symlink():
            raise OSError("Missing or unsafe work image")
        return self.images

    from ..runtime_observations import ReadinessSpec

    def start(self, wait_ready: bool = True, ready_path: str = "/", ready_port: int = 80,
              ready_timeout: float = 120.0, readiness: ReadinessSpec | None = None) -> FirmAELiveSession:
        """Boot a new private network and stop it on launch or readiness failure."""
        if self._process is not None or self.network is not None:
            raise RuntimeError("Stop the previous guest first")
        with ExitStack() as cleanup:
            cleanup.callback(self.stop)
            if os.geteuid() == 0:
                raise PermissionError("Run QEMU as an unprivileged user")
            if self._socket_dir is None and self.serial1_sock.parent != self.sandbox_dir:
                self._configure_sockets()
            images = self._images()
            self._disk.enter_context(images.reserve_disk())
            if images.base.is_symlink() or sha(images.base) != images.base_sha256:
                raise OSError("Sealed base digest mismatch")
            self.network = PrivateNetnsTap(self.config)
            self.network.create()
            self.serial_log = self.sandbox_dir / f"serial0-{uuid.uuid4().hex}.log"
            for path in (self.serial1_sock, self.monitor_sock, self._pidfile):
                path.unlink(missing_ok=True)
            cmd = build_live_qemu_command(
                self.config, images.work, self.serial_log, self.serial1_sock, self.monitor_sock,
                tap_name=self.network.tap_name, image_format=images.format,
                has_wrapper_init=images.has_wrapper_init, memory_mib=self.memory_mib,
                use_init_flag=self.use_init_flag)
            self.network.check_owned()
            self._process = subprocess.Popen(
                [*netns_prefix(self.network.ns), *cmd, "-pidfile", str(self._pidfile)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, close_fds=True)
            if wait_ready:
                if readiness is None:
                    self.wait_for_http_ready(ready_path, ready_port, ready_timeout)
                else:
                    self.wait_for_ready(readiness)
            cleanup.pop_all()
            return self

    def _peer(self) -> tuple[str, str]:
        if not self._process or self._process.poll() is not None or not self.network:
            raise RuntimeError("Guest emulator is not running")
        self.network.check_owned()
        return self.network.ns, str(ipaddress.IPv4Interface(self.config.guest_ip).ip)

    def wait_for_http_ready(self, path: str = "/", port: int = 80, timeout_seconds: float = 120.0,
                            poll_interval: float = 2.0) -> HttpObservation:
        """Wait for a complete non-5xx response, stopping early if QEMU exits."""
        if timeout_seconds <= 0:
            raise TimeoutError("Guest HTTP readiness timed out")
        spec = self.ReadinessSpec(path=path, port=port, timeout_seconds=timeout_seconds)
        probe = self._wait_ready(spec, poll_interval, legacy_http=True)
        assert isinstance(probe, HttpObservation)
        return probe

    def wait_for_ready(self, readiness: ReadinessSpec | None = None, *, path: str = "/",
                       port: int = 80, timeout_seconds: float = 120.0,
                       poll_interval: float = 2.0) -> ProtocolObservation:
        """Wait for the configured service to answer after guest initialization."""
        spec = readiness or self.ReadinessSpec(path=path, port=port, timeout_seconds=timeout_seconds)
        probe = self._wait_ready(spec, poll_interval)
        assert isinstance(probe, ProtocolObservation)
        return probe

    def _probe_http(self, spec: ReadinessSpec, timeout_seconds: float) -> tuple[HttpObservation, bool]:
        """Preserve the original observation for the legacy HTTP interface."""
        http = self.deliver_http("GET", spec.path, port=spec.port, timeout_seconds=timeout_seconds)
        healthy = (http.transport_ok and not http.timed_out and http.receive == "complete"
                   and http.http_status is not None and http.http_status < 500)
        return http, healthy

    def _probe_service(
        self, spec: ReadinessSpec, timeout_seconds: float,
    ) -> tuple[ProtocolObservation, bool]:
        from ..runtime_observations import readiness_probe_healthy

        if spec.protocol in ("http", "https"):
            probe = self.deliver_protocol(scheme=spec.protocol, port=spec.port, method="GET",
                                          path=spec.path, timeout_seconds=timeout_seconds)
        else:
            probe = self.deliver_protocol(scheme=spec.protocol, port=spec.port,
                                          body=spec.probe_bytes(), timeout_seconds=timeout_seconds)
        return probe, readiness_probe_healthy(spec, probe)

    def _wait_ready(
        self, spec: ReadinessSpec, poll_interval: float, *, legacy_http: bool = False,
    ) -> HttpObservation | ProtocolObservation:
        timeout_seconds = spec.timeout_seconds
        start = time.monotonic()
        deadline = start + timeout_seconds
        if getattr(self.images, "has_postfix_done", False):
            # The first web server can answer before postFixInit restarts it.
            postfix_deadline = start + min(timeout_seconds * 0.65, 150.0)
            while (remaining := postfix_deadline - time.monotonic()) > 0:
                self._peer()
                obs = self.telemetry.check_markers((_POSTFIX_DONE,), timeout=min(remaining, 5.0))
                if obs.available and obs.markers.get(_POSTFIX_DONE, {}).get("present"):
                    break
                time.sleep(max(0, min(poll_interval, postfix_deadline - time.monotonic())))
        check = self._probe_http if legacy_http else self._probe_service
        while (remaining := deadline - time.monotonic()) > 0:
            probe, healthy = check(spec, min(remaining, 5.0))
            if healthy:
                return probe
            time.sleep(max(0, min(poll_interval, deadline - time.monotonic())))
        raise TimeoutError(f"Guest {spec.protocol.upper()} readiness timed out")

    def deliver_http(self, method: str, path: str, *, port: int = 80,
                     headers: Mapping[str, str] | None = None, body: bytes | str | None = None,
                     timeout_seconds: float = 10.0,
                     scheme: Literal["http", "https"] = "http") -> HttpObservation:
        """Send one request to this session's guest."""
        return deliver_http_in_netns(*self._peer(), method, path, port=port, headers=headers,
                                     body=body, timeout_seconds=timeout_seconds, scheme=scheme)

    def deliver_udp(self, port: int, payload: bytes, *, timeout_seconds: float = 5.0) -> HttpObservation:
        """Send one datagram to this session's guest."""
        return deliver_udp_in_netns(*self._peer(), port, payload, timeout_seconds=timeout_seconds)

    def deliver_tcp(self, port: int, payload: bytes, *, timeout_seconds: float = 5.0) -> HttpObservation:
        """Exchange one raw TCP message with this session's guest."""
        return deliver_tcp_in_netns(*self._peer(), port, payload, timeout_seconds=timeout_seconds)

    def deliver_tcp_exchange(
        self, port: int, steps: Sequence[Mapping[str, Any]], *, timeout_seconds: float = 10.0,
    ) -> ProtocolObservation:
        """Run a bounded sequence on one connection to this session's guest."""
        return deliver_tcp_exchange_in_netns(*self._peer(), port, steps, timeout_seconds=timeout_seconds)

    def deliver_protocol(
        self, *, scheme: Literal["http", "https", "udp", "tcp"], port: int,
        method: str = "", path: str = "", headers: Mapping[str, str] | None = None,
        body: bytes | str | None = None, timeout_seconds: float = 10.0,
    ) -> ProtocolObservation:
        """Exchange one message and retain the guest's exact response bytes."""
        return deliver_protocol_in_netns(
            *self._peer(), scheme=scheme, port=port, method=method, path=path,
            headers=headers, body=body, timeout_seconds=timeout_seconds)

    def snapshot_nvram(self, timeout: float = 30.0) -> NvramSnapshot:
        """Read current NVRAM metadata over serial1."""
        return self.telemetry.snapshot_nvram(timeout)

    def clear_markers(self, paths: Sequence[str], timeout: float = 10.0) -> None:
        """Clear witness markers left by guest startup and reset probes."""
        self.telemetry.clear_markers(paths, timeout)

    def check_markers(self, paths: Sequence[str], timeout: float = 10.0) -> MarkerObservation:
        """Check only the supplied marker paths."""
        return self.telemetry.check_markers(paths, timeout)

    def _log_text(self) -> str:
        if not self.serial_log or not self.serial_log.is_file():
            return ""
        return self.serial_log.read_text(encoding="utf-8", errors="replace")

    def serial_offset(self) -> int:
        """Return a character offset compatible with the canonical crash parser."""
        return len(self._log_text())

    def serial_crash_signals(self, start_offset: int = 0, *,
                             process_name: str | None = None) -> list[dict]:
        """Report fatal serial events from the current boot after a saved offset."""
        targets = self.monitored_comms
        if self._monitored_target_rel and not (self.images and self.images.target_is_executable):
            targets = frozenset()
        if targets and process_name:
            targets = targets | {process_name}
        return parse_serial_crash_signals(self._log_text(), start_offset=start_offset, target_comms=targets)

    def check_service_alive(self, *, probe_path: str = "/", port: int = 80,
                            process_name: str | None = None, serial_offset: int = 0,
                            timeout_seconds: float = 10.0,
                            readiness: ReadinessSpec | None = None) -> ServiceLivenessObservation:
        """Combine the service probe with requested process evidence and serial signals."""
        spec = readiness or self.ReadinessSpec(path=probe_path, port=port)
        proc = (self.telemetry.check_process_alive(process_name, timeout_seconds)
                if process_name is not None else None)
        check = self._probe_http if readiness is None else self._probe_service
        _, healthy = check(spec, timeout_seconds)
        http = spec.protocol in ("http", "https") and healthy
        rows = (self.serial_crash_signals(serial_offset, process_name=process_name)
                if process_name else self.serial_crash_signals(serial_offset))
        signals = tuple(row["signal_name"] for row in rows)
        alive = healthy and (process_name is None or proc is True) and not signals
        return ServiceLivenessObservation(True, http, proc, signals, alive, spec.protocol, healthy,
                                          process_required=process_name is not None)

    def verify_live_target_digest(self, target_rel: str, expected_sha256: str,
                                  expected_md5: str | None = None) -> bool:
        """Match a live regular file using only a supplied digest of the same algorithm."""
        measured = self.telemetry.measure_file_digest(_guest_target(target_rel))
        return _digest_matches(measured, expected_sha256, expected_md5)

    def _wait_for_live_digest(self, target_rel: str) -> tuple[str, str] | None:
        """HTTP can be ready before the guest opens its virtconsole."""
        guest_path = _guest_target(target_rel)
        deadline = time.monotonic() + 30.0
        measured = self.telemetry.measure_file_digest(guest_path)
        while measured is None and self._process and self._process.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 2.0:
                break
            time.sleep(2.0)
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self._process or self._process.poll() is not None:
                break
            measured = self.telemetry.measure_file_digest(guest_path, timeout=min(8.0, remaining))
        return measured

    def _reboot_verified(self, target_rel: str, expected: str, path: str,
                         port: int, timeout: float, readiness: ReadinessSpec | None = None) -> dict:
        images = self._images()
        with images.mount_work_image(read_only=True) as root:
            if images.guest_digest(root, target_rel) != expected:
                raise OSError("Published target digest mismatch")
            # Staging checks the original disk before the replacement is copied.
            if self._monitored_target_rel and images.target_is_executable:
                images.target_is_executable = _executable_elf(root, self._monitored_target_rel)
            md5 = images.guest_digest(root, target_rel, "md5")
        self.start(wait_ready=False)
        with ExitStack() as cleanup:
            cleanup.callback(self.stop)
            ready = (self.wait_for_http_ready(path, port, timeout) if readiness is None
                     else self.wait_for_ready(readiness))
            if not _digest_matches(self._wait_for_live_digest(target_rel), expected, md5):
                raise OSError("Live guest digest unavailable or mismatched")
            result = {"ok": True, "target": target_rel, "sha256": expected,
                      "live_verified": True, "ready": ready.to_dict()}
            cleanup.pop_all()
            return result

    def replace_target_and_reboot(self, target_rel: str, candidate_binary: Path, *,
                                  ready_path: str = "/", ready_port: int = 80,
                                  ready_timeout: float = 120.0,
                                  readiness: ReadinessSpec | None = None) -> dict:
        """Publish a staged replacement, reboot and require a matching live digest."""
        _guest_target(target_rel)
        self.stop()
        expected = self._images().replace_target_in_image(target_rel, candidate_binary)
        return self._reboot_verified(target_rel, expected, ready_path, ready_port, ready_timeout,
                                     readiness=readiness)

    def rollback_and_reboot(self, target_rel: str, *, ready_path: str = "/", ready_port: int = 80,
                            ready_timeout: float = 120.0,
                            readiness: ReadinessSpec | None = None) -> dict:
        """Reset from the sealed disk and verify the restored target after reboot."""
        _guest_target(target_rel)
        self.stop()
        expected = self._images().rollback(target_rel)
        return self._reboot_verified(target_rel, expected, ready_path, ready_port, ready_timeout,
                                     readiness=readiness)

    def extract_target_and_webroot(self, target_rel: str, out_dir: Path, *,
                                   max_web_files: int = 400, max_file_bytes: int = 262144) -> dict:
        """Copy an offline target and bounded web assets, resolving guest symlinks strictly inside rootfs."""
        if max_web_files < 0 or max_file_bytes < 0:
            raise ValueError("Invalid extraction bound")
        _guest_target(target_rel)
        self.stop()
        images = self._images()
        with images.mount_work_image(read_only=True) as root:
            return _extract(root, target_rel, out_dir, max_web_files, max_file_bytes,
                            images.needs_sudo)

    def _kill_emulator(self) -> None:
        # sudo can be a supervising process. Escalate only against the unprivileged
        # emulator that holds this boot's pidfile, using a stable Linux pidfd.
        self._check_directory()
        pid = int(self._pidfile.read_text().strip())
        descriptor = os.pidfd_open(pid)
        try:
            args = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            monitor = os.fsencode(f"unix:{self.monitor_sock},server,nowait")
            if os.fsencode(self._pidfile) not in args or monitor not in args:
                raise RuntimeError("Refusing to signal unrelated process")
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
        finally:
            os.close(descriptor)

    def stop(self) -> None:
        """Reap the child before releasing the work disk and named network."""
        try:
            process = self._process
            if process is not None:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self._kill_emulator()
                    process.wait(timeout=10)
                self._process = None
            if self._socket_dir is not None:
                self._socket_dir.cleanup()
                self._socket_dir = None
            self._disk.close()
        finally:
            if self.network:
                self.network.close()
                self.network = None

    def close(self) -> None:
        """Stop the guest and optionally remove only the original unmounted sandbox."""
        self.stop()
        if self.cleanup and self.images is not None:
            with self.images.reserve_disk():
                self._check_directory()
                if any(path.is_mount() for path in self.sandbox_dir.iterdir()):
                    raise RuntimeError("Refusing to remove a mounted sandbox")
                shutil.rmtree(self.sandbox_dir)
            self.images = None
            self._identity = None
