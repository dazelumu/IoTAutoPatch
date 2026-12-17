"""Built-in local extraction backend for raw SquashFS firmware images.

Many D-Link vendor images contain one or more SquashFS partitions packed after a
vendor header (DLK, SEAMA, uImage, Broadcom, etc.).  This adapter locates valid
SquashFS superblocks locally, extracts them via ``sasquatch`` or ``unsquashfs``,
applies static second-partition mounts (for example ``/usr/www``) and
``usr/mv2ram`` RAM template materialization declared in vendor init scripts,
scrubs non-regular device nodes/suid bits for intake safety, and exports the
standard ``minimal/fs`` tree without executing any image binaries or scripts.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import time
from pathlib import Path
from typing import Any

from ...config import RepairError
from ...paths import contains_or_equals
from ...storage import save_json, sha
from .container_fs import extract_container_partitions, has_container_partition

SQUASHFS_REPORT_SCHEMA = "squashfs-report-v1"

_BRAND = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_SHRS_MAGIC = b"SHRS"
_SQUASHFS_MAGICS = (b"hsqs", b"sqsh", b"shsq", b"qshs")
_SQUASHFS_PATTERN = re.compile(b"(?:hsqs|sqsh|shsq|qshs)")
_MOUNT_SQUASHFS_RE = re.compile(
    r"mount\s+(?:-t\s+squashfs\s+)?/dev/mtdblock\d+\s+(/[A-Za-z0-9_./-]+)"
)
_ROOTFS_DIRS = frozenset({"bin", "sbin", "usr", "etc", "lib"})

MAX_IMAGE_BYTES = 256 * 1024 * 1024
MAX_ROOTFS_BYTES = 2 * 1024 * 1024 * 1024
MAX_ROOTFS_FILES = 100_000
MAX_PARTITIONS = 4


def _valid_squashfs_superblock(data: bytes, offset: int) -> bool:
    """Return True when the bytes at *offset* look like a real SquashFS superblock."""
    if offset < 0 or offset + 64 > len(data):
        return False
    magic = data[offset:offset + 4]
    if magic not in _SQUASHFS_MAGICS:
        return False
    for endian in ("<", ">"):
        inodes, _mkfs_or_used, field_12 = struct.unpack_from(
            endian + "III", data, offset + 4
        )
        major, minor = struct.unpack_from(endian + "HH", data, offset + 28)
        if not (1 <= inodes <= 500_000 and 2 <= major <= 5 and minor <= 10):
            continue
        if major >= 4:
            if 4096 <= field_12 <= 1_048_576 and (field_12 & (field_12 - 1)) == 0:
                return True
        else:
            block_log = struct.unpack_from(endian + "H", data, offset + 34)[0]
            if 12 <= block_log <= 20:
                return True
    return False


def find_squashfs_offsets(data: bytes) -> list[int]:
    """Locate byte offsets of plausible SquashFS superblocks inside *data*."""
    offsets: list[int] = []
    for match in _SQUASHFS_PATTERN.finditer(data):
        offset = match.start()
        if _valid_squashfs_superblock(data, offset):
            offsets.append(offset)
            if len(offsets) >= MAX_PARTITIONS * 2:
                break
    return offsets


def _is_primary_rootfs(directory: Path) -> bool:
    """Return True when *directory* contains core Linux rootfs directories."""
    if not directory.is_dir():
        return False
    present = {
        entry.name for entry in directory.iterdir()
        if entry.name in _ROOTFS_DIRS and entry.is_dir()
    }
    return len(present) >= 2


def _extract_squashfs_slice(blob_path: Path, destination: Path) -> str:
    """Extract a SquashFS image slice into *destination* via host extractor."""
    sasquatch = shutil.which("sasquatch")
    unsquashfs = shutil.which("unsquashfs")
    tools: list[tuple[str, list[str]]] = []
    if sasquatch:
        tools.append(("sasquatch", [sasquatch, "-p", "1", "-f", "-d", str(destination), str(blob_path)]))
    if unsquashfs:
        tools.append(("unsquashfs", [unsquashfs, "-f", "-no-xattrs", "-d", str(destination), str(blob_path)]))
    last_error = "no extractor available"
    for name, argv in tools:
        shutil.rmtree(destination, ignore_errors=True)
        try:
            proc = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            if name == "sasquatch" and "Failed to write " in (proc.stderr or ""):
                detected = re.search(r"Detected ([A-Za-z0-9_-]+) compression", proc.stderr or "")
                if detected:
                    shutil.rmtree(destination, ignore_errors=True)
                    proc = subprocess.run(
                        [sasquatch, "-p", "1", "-c", detected.group(1), "-f", "-d", str(destination), str(blob_path)],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=300,
                        check=False,
                    )
        except (OSError, subprocess.SubprocessError) as exc:
            last_error = f"{name}: {exc}"
            continue
        if destination.is_dir() and any(destination.iterdir()):
            return name
        detail = (proc.stderr or proc.stdout)[-400:].strip()
        last_error = f"{name} rc={proc.returncode}: {detail}"
    raise RepairError("unsupported_firmware_format", f"SquashFS extraction failed: {last_error}")


def _declared_secondary_mounts(rootfs: Path) -> list[str]:
    """Read secondary SquashFS mountpoints such as ``/usr/www`` from init scripts."""
    mounts: list[str] = []
    for rel in ("usr/etc/rcS", "etc/init.d/rcS", "etc/rc.d/rcS", "etc/rcS"):
        path = rootfs / rel
        if not path.is_file() or path.is_symlink():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in _MOUNT_SQUASHFS_RE.finditer(text):
            mount_point = match.group(1).strip()
            if mount_point not in ("/", "") and mount_point not in mounts:
                mounts.append(mount_point)
    return mounts


def _materialize_mv2ram(rootfs: Path) -> list[str]:
    """Populate ``/ram`` from ``usr/mv2ram`` and turn ``ram/*`` links into real dirs."""
    mv2ram = rootfs / "usr" / "mv2ram"
    if not mv2ram.is_dir() or mv2ram.is_symlink():
        return []
    ram = rootfs / "ram"
    ram.mkdir(parents=True, exist_ok=True)
    shutil.copytree(mv2ram, ram, symlinks=True, dirs_exist_ok=True)
    for rel in ("etc/httpd.conf", "var/run", "var/log", "var/lock", "var/config", "tmp/csman"):
        target = ram / rel
        if rel.endswith(".conf"):
            target.parent.mkdir(parents=True, exist_ok=True)
        else:
            target.mkdir(parents=True, exist_ok=True)
    converted: list[str] = []
    for name in ("etc", "var", "tmp"):
        link = rootfs / name
        if link.is_symlink():
            target = os.readlink(link)
            if target.lstrip("/").startswith("ram/"):
                link.unlink()
                shutil.copytree(ram / name, link, symlinks=True, dirs_exist_ok=True)
                converted.append(name)
    return converted


def _validate_symlink(entry: Path, root_resolved: Path) -> bool:
    target = os.readlink(entry)
    if not target or "\x00" in target:
        entry.unlink()
        return False
    if not Path(target).is_absolute():
        resolved = Path(os.path.abspath(entry.parent / target))
        if root_resolved not in resolved.parents and resolved != root_resolved:
            entry.unlink()
            return False
    return True


def _sanitize_rootfs(rootfs: Path) -> dict[str, int]:
    """Remove device/FIFO/socket nodes, clear suid/sgid bits, and enforce bounds."""
    root_resolved = rootfs.resolve()
    files = dirs = links = total_bytes = removed_specials = 0
    for dirpath, dirnames, filenames in os.walk(rootfs, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in dirnames:
            dentry = current / dname
            if dentry.is_symlink():
                if _validate_symlink(dentry, root_resolved):
                    links += 1
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs
        dirs += len(dirnames)
        for name in filenames:
            entry = current / name
            if entry.is_symlink():
                if _validate_symlink(entry, root_resolved):
                    links += 1
                continue
            try:
                st = entry.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                entry.unlink(missing_ok=True)
                removed_specials += 1
                continue
            mode = stat.S_IMODE(st.st_mode)
            if mode & (stat.S_ISUID | stat.S_ISGID):
                os.chmod(entry, mode & ~(stat.S_ISUID | stat.S_ISGID))
            files += 1
            total_bytes += st.st_size
            if files + dirs + links > MAX_ROOTFS_FILES:
                raise RepairError("preparation_failed", "SquashFS rootfs exceeds entry limit")
            if total_bytes > MAX_ROOTFS_BYTES:
                raise RepairError("preparation_failed", "SquashFS rootfs exceeds byte limit")
    return {
        "files": files,
        "directories": dirs,
        "symlinks": links,
        "bytes": total_bytes,
        "removed_specials": removed_specials,
    }


def _tree_digest(root: Path) -> str:
    """Order-independent digest over every regular file and symlink."""
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        rel = path.relative_to(root).as_posix().encode()
        if path.is_symlink():
            digest.update(
                b"L\0" + rel + b"\0"
                + os.readlink(path).encode("utf-8", "surrogateescape")
            )
        elif path.is_file():
            digest.update(b"F\0" + rel + b"\0" + path.read_bytes())
    return digest.hexdigest()


class SquashfsAdapter:
    """Local deterministic SquashFS extractor producing a rehost-style export."""

    backend = "squashfs"

    def __init__(self, work_root: Path, *, enabled: bool = True,
                 expose_to_model: bool = False) -> None:
        """Store adapter workspace root and enablement flags."""
        self.work_root = Path(work_root)
        self.enabled = enabled
        self.expose_to_model = expose_to_model

    @classmethod
    def from_config(cls, cfg: dict) -> "SquashfsAdapter":
        """Resolve case settings and construct the local SquashFS adapter."""
        triage = cfg.get("triage", {})
        values = triage.get("squashfs", {}) if isinstance(triage, dict) else {}
        if not isinstance(values, dict):
            values = {}
        base = Path(cfg.get("config_path", ".")).resolve().parent
        work_root = values.get("work_root")
        if not isinstance(work_root, str) or not work_root:
            output_root = triage.get("output_root") if isinstance(triage, dict) else None
            if isinstance(output_root, str) and output_root:
                out_path = Path(output_root)
                work_root = str(out_path.parent / (out_path.name + "-squashfs-work"))
            else:
                work_root = str(base / "triage-results-squashfs-work")
        path = Path(work_root)
        work_root = str((path if path.is_absolute() else base / path).resolve())
        values["work_root"] = work_root
        return cls(
            Path(work_root),
            enabled=values.get("enabled", True) is not False,
            expose_to_model=values.get("expose_to_model", False) is True,
        )

    def configuration_status(self) -> tuple[bool, str | None]:
        """Return whether the adapter is enabled and an extractor binary exists."""
        if not self.enabled:
            return False, "squashfs_disabled"
        if not (shutil.which("sasquatch") or shutil.which("unsquashfs")):
            return False, "squashfs_tool_missing"
        return True, None

    def validate_execution(self, firmware: Path, *, brand: str) -> None:
        """Raise RepairError when *firmware* cannot be handled as raw SquashFS."""
        configured, reason = self.configuration_status()
        if not configured:
            raise RepairError("preparation_failed", reason or "squashfs not configured")
        if not _BRAND.match(brand or ""):
            raise RepairError("preparation_failed", "Invalid brand")
        firmware = Path(firmware).resolve()
        if not firmware.is_file():
            raise RepairError("preparation_failed", f"Firmware not found: {firmware}")
        if firmware.stat().st_size > MAX_IMAGE_BYTES:
            raise RepairError("preparation_failed", "Firmware exceeds size limit")
        data = firmware.read_bytes()
        if data.startswith(_SHRS_MAGIC):
            raise RepairError("unsupported_firmware_format", "SHRS image handled by shrs")
        if not find_squashfs_offsets(data) and not has_container_partition(data):
            raise RepairError("unsupported_firmware_format", "No SquashFS superblock found")

    @staticmethod
    def _finish(output: Path, report: dict) -> dict:
        capability = {
            "schema": "runtime-capability-v1",
            "runtime": "squashfs",
            "capabilities": {"authoritative_verification": False, "diagnostic_only": True},
        }
        save_json(output / "capability-report.json", capability)
        report["output"] = str(output)
        save_json(output / "report.json", report)
        return report

    def execute(self, firmware: Path, *, output: Path, run_id: str, brand: str) -> dict:
        """Extract SquashFS rootfs locally into a rehost export and write report.json."""
        firmware = Path(firmware).resolve()
        self.validate_execution(firmware, brand=brand)
        output = output.resolve()
        for name in ("raw", "stdout", "stderr", "normalized"):
            (output / name).mkdir(parents=True, exist_ok=True)
        firmware_sha256 = sha(firmware)
        started = time.monotonic()
        report: dict[str, Any] = {
            "schema": "triage-report-v1",
            "kind": "firmware-triage",
            "backend": "squashfs",
            "status": "squashfs_extraction_failed",
            "mode": "rehost",
            "run_id": run_id,
            "authoritative": False,
            "diagnostic_only": True,
            "security": {
                "privileged_container_required": False,
                "network_required": False,
                "executes_image_content": False,
            },
            "firmware": {
                "sha256": firmware_sha256,
                "size": firmware.stat().st_size,
                "original_unchanged": True,
            },
        }
        work_root = self.work_root.resolve()
        for protected in (output, firmware):
            if contains_or_equals(work_root, protected):
                raise RepairError(
                    "preparation_failed",
                    "SquashFS work directory overlaps protected inputs/output",
                )
        work_run = work_root / run_id
        if work_run.exists():
            raise RepairError(
                "preparation_failed",
                f"SquashFS work directory already exists: {work_run}",
            )
        work_run.mkdir(parents=True)
        rootfs = work_run / "export" / "squashfs" / "minimal" / "fs"
        stage = work_run / "stage"
        stage.mkdir(parents=True)
        steps: list[dict] = []
        try:
            data = firmware.read_bytes()
            offsets = find_squashfs_offsets(data)
            extracted_parts: list[tuple[int, Path, str]] = []
            for idx, off in enumerate(offsets[:MAX_PARTITIONS]):
                end = offsets[idx + 1] if idx + 1 < len(offsets) else len(data)
                slice_path = stage / f"part-{idx}.sqfs"
                part_dir = stage / f"part-{idx}"
                slice_path.write_bytes(data[off:end])
                try:
                    tool = _extract_squashfs_slice(slice_path, part_dir)
                finally:
                    slice_path.unlink(missing_ok=True)
                extracted_parts.append((off, part_dir, tool))
            if not any(_is_primary_rootfs(item[1]) for item in extracted_parts):
                extracted_parts.extend(extract_container_partitions(data, stage))
            del data
            primary = next(
                (item for item in extracted_parts if _is_primary_rootfs(item[1])),
                None,
            )
            if primary is None:
                raise RepairError(
                    "unsupported_firmware_format",
                    "Extracted SquashFS partition is not a Linux rootfs",
                )
            rootfs.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(primary[1]), str(rootfs))
            steps.append({
                "step": "extract_primary",
                "offset": hex(primary[0]),
                "tool": primary[2],
            })
            secondary_parts = [item for item in extracted_parts if item[0] != primary[0]]
            declared_mounts = _declared_secondary_mounts(rootfs)
            for idx, (off, part_dir, tool) in enumerate(secondary_parts):
                mount_guest = declared_mounts[idx] if idx < len(declared_mounts) else None
                if mount_guest:
                    parts = Path(mount_guest.lstrip("/")).parts
                    if not parts or any(p in {"", ".", ".."} for p in parts):
                        continue
                    cur = rootfs
                    for seg in parts:
                        cur = cur / seg
                        if cur.is_symlink():
                            cur.unlink()
                    dest = rootfs.joinpath(*parts)
                    if not dest.exists() or (dest.is_dir() and not any(dest.iterdir())):
                        dest.mkdir(parents=True, exist_ok=True)
                        shutil.copytree(part_dir, dest, symlinks=True, dirs_exist_ok=True)
                        steps.append({
                            "step": "mount_secondary_squashfs",
                            "offset": hex(off),
                            "mount": mount_guest,
                            "tool": tool,
                        })
            mv2ram_converted = _materialize_mv2ram(rootfs)
            if mv2ram_converted:
                steps.append({"step": "materialize_mv2ram", "links": mv2ram_converted})
            counts = _sanitize_rootfs(rootfs)
            steps.append({"step": "sanitize", **counts})
        except RepairError as exc:
            report["status"] = exc.status
            report["error"] = str(exc)
            report["steps"] = steps
            shutil.rmtree(work_run, ignore_errors=True)
            return self._finish(output, report)
        finally:
            shutil.rmtree(stage, ignore_errors=True)

        report["firmware"]["original_unchanged"] = sha(firmware) == firmware_sha256
        if not report["firmware"]["original_unchanged"]:
            report["status"] = "squashfs_input_changed"
            shutil.rmtree(work_run, ignore_errors=True)
            return self._finish(output, report)
        rootfs_sha256 = _tree_digest(rootfs)
        raw_report = {
            "schema": SQUASHFS_REPORT_SCHEMA,
            "version": 1,
            "tool": {"name": "squashfs-local-extractor", "version": 1},
            "input": {
                "firmware_sha256": firmware_sha256,
                "brand": brand,
                "rootfs_sha256": rootfs_sha256,
            },
            "observed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "results": {"rehost": "success", "exported": True},
            "steps": steps,
            "interventions": [],
            "crashes": [],
            "patch_suggestions": [],
        }
        raw_path = output / "raw" / (SQUASHFS_REPORT_SCHEMA + ".json")
        raw_path.write_text(
            json.dumps(raw_report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        report["execution"] = {
            "command": ["builtin:squashfs"],
            "shell": False,
            "returncode": 0,
            "timed_out": False,
            "output_limited": False,
            "error": None,
            "duration_seconds": round(time.monotonic() - started, 6),
        }
        report["firmware"]["copy_unchanged"] = True
        report["squashfs"] = {
            "steps": steps,
            "rootfs": str(rootfs),
            "rootfs_sha256": rootfs_sha256,
        }
        report["status"] = "diagnostics_generated"
        return self._finish(output, report)
