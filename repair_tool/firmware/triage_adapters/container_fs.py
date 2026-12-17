"""Bounded extraction for non-SquashFS firmware filesystem containers (CramFS, 1QS8 tar.gz)."""
from __future__ import annotations

import gzip
import io
import os
import shutil
import struct
import subprocess
import tarfile
from pathlib import Path

from ...config import RepairError
from ...paths import contains_or_equals

_CRAMFS_MAGIC = b"E=\xcd("
_CRAMFS_SIG = b"Compressed ROMFS"
_1QS8_MAGIC = b"1QS8"
_MAX_CONTAINER_PARTITIONS = 4
_MAX_CRAMFS_SLICE_BYTES = 128 * 1024 * 1024
_MAX_TAR_BYTES = 256 * 1024 * 1024
_MAX_TAR_MEMBERS = 60_000


def _safe_member_rel(raw_name: str) -> Path | None:
    """Validate and normalize a relative archive entry path inside extraction root."""
    cleaned = raw_name.replace("\\", "/").lstrip("./")
    if not cleaned or cleaned.startswith("/") or "\x00" in cleaned:
        return None
    rel = Path(cleaned)
    if any(part in {"", ".", ".."} for part in rel.parts):
        return None
    return rel


def _safe_symlink_into(root: Path, link_rel: Path, target_text: str) -> bool:
    """Create a relative symlink normalized strictly within *root*."""
    if not target_text or "\x00" in target_text or "\\" in target_text:
        return False
    link_path = root / link_rel
    link_path.parent.mkdir(parents=True, exist_ok=True)
    if target_text.startswith("/"):
        target_rel = _safe_member_rel(target_text.lstrip("/"))
        if target_rel is None:
            return False
        abs_target = root / target_rel
        normalized_target = os.path.relpath(abs_target, link_path.parent)
    else:
        resolved_candidate = (link_path.parent / target_text).resolve()
        if not contains_or_equals(resolved_candidate, root.resolve()):
            return False
        normalized_target = target_text
    link_path.unlink(missing_ok=True)
    os.symlink(normalized_target, link_path)
    return True


def _recreate_cramfs_symlinks(sevenz: str, slice_path: Path, part_dir: Path) -> None:
    """Restore symlinks skipped by 7z using `7z l -slt` metadata."""
    listing = subprocess.run(
        [sevenz, "l", "-slt", str(slice_path)],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=60,
        check=False,
    )
    if listing.returncode != 0:
        return
    current: dict[str, str] = {}
    for line in listing.stdout.splitlines() + [""]:
        stripped = line.strip()
        if not stripped:
            rel_raw = current.get("Path", "")
            link_target = current.get("Symbolic Link", "")
            if rel_raw and link_target:
                rel = _safe_member_rel(rel_raw)
                if rel is not None:
                    _safe_symlink_into(part_dir, rel, link_target)
            current = {}
            continue
        if " = " in line:
            key, val = line.split(" = ", 1)
            current[key.strip()] = val.strip()


def find_cramfs_offsets(data: bytes) -> list[int]:
    """Locate valid little-endian CramFS superblock offsets in *data*."""
    offsets: list[int] = []
    pos = 0
    while len(offsets) < _MAX_CONTAINER_PARTITIONS:
        idx = data.find(_CRAMFS_MAGIC, pos)
        if idx < 0 or idx + 64 > len(data):
            break
        if data[idx + 16:idx + 32] == _CRAMFS_SIG:
            size = struct.unpack_from("<I", data, idx + 4)[0]
            if 64 <= size <= len(data) - idx:
                offsets.append(idx)
                pos = idx + size
                continue
        pos = idx + 4
    return offsets


def _extract_cramfs_partitions(data: bytes, stage: Path) -> list[tuple[int, Path, str]]:
    """Extract CramFS partitions using 7z plus safe symlink reconstruction."""
    offsets = find_cramfs_offsets(data)
    if not offsets:
        return []
    sevenz = shutil.which("7z") or shutil.which("7zz")
    if not sevenz:
        raise RepairError(
            "unsupported_firmware_format",
            "Firmware contains CramFS but host extractor `7z` is unavailable",
        )
    parts: list[tuple[int, Path, str]] = []
    for idx, off in enumerate(offsets):
        size = struct.unpack_from("<I", data, off + 4)[0]
        end = min(len(data), off + max(size, 64))
        if end - off > _MAX_CRAMFS_SLICE_BYTES:
            raise RepairError("unsupported_firmware_format", "CramFS partition exceeds size limit")
        slice_path = stage / f"cramfs-{idx}.img"
        part_dir = stage / f"cramfs-{idx}"
        part_dir.mkdir(parents=True, exist_ok=True)
        slice_path.write_bytes(data[off:end])
        try:
            subprocess.run(
                [sevenz, "x", "-y", f"-o{part_dir}", str(slice_path)],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=120,
                check=False,
            )
            if not any(part_dir.iterdir()):
                raise RepairError("unsupported_firmware_format", "CramFS extraction produced empty tree")
            _recreate_cramfs_symlinks(sevenz, slice_path, part_dir)
        finally:
            slice_path.unlink(missing_ok=True)
        parts.append((off, part_dir, "7z-cramfs"))
    return parts


def _extract_tar_gz_stream(gz_bytes: bytes, dest: Path, stage: Path, tag: str) -> list[tuple[int, Path, str]]:
    """Decompress gzip tar payload safely into *dest* without running installer scripts."""
    try:
        tar_bytes = gzip.decompress(gz_bytes)
    except OSError as exc:
        raise RepairError("unsupported_firmware_format", f"Corrupt gzip container ({tag}): {exc}") from exc
    if len(tar_bytes) > _MAX_TAR_BYTES:
        raise RepairError("unsupported_firmware_format", "Expanded tar container exceeds size limit")

    part_dir = stage / f"{tag}-root"
    part_dir.mkdir(parents=True, exist_ok=True)
    symlinks: list[tuple[Path, str]] = []
    count = 0
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        for member in tf:
            count += 1
            if count > _MAX_TAR_MEMBERS:
                raise RepairError("unsupported_firmware_format", "Container tar exceeds file limit")
            rel = _safe_member_rel(member.name)
            if rel is None:
                continue
            target_path = part_dir / rel
            if member.isdir():
                target_path.mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                target_path.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, target_path.open("wb") as out:
                    shutil.copyfileobj(src, out, length=65536)
                os.chmod(target_path, (member.mode & 0o755) or 0o644)
            elif member.issym():
                symlinks.append((rel, member.linkname))
    for rel, linkname in symlinks:
        _safe_symlink_into(part_dir, rel, linkname)
    if not any(part_dir.iterdir()):
        return []
    return [(0, part_dir, tag)]


def _extract_1qs8_or_gzip_tar(data: bytes, stage: Path) -> list[tuple[int, Path, str]]:
    """Extract Vivotek/Spook `1QS8` gzip-tar containers or leading tar.gz blobs."""
    if data[:4] == _1QS8_MAGIC:
        gz_off = data.find(b"\x1f\x8b\x08", 4, 256)
        if gz_off >= 0:
            return _extract_tar_gz_stream(data[gz_off:], stage, stage, "1qs8-targz")
    return []


def has_container_partition(data: bytes) -> bool:
    """Return True when *data* embeds a CramFS or 1QS8 tar.gz rootfs container."""
    return bool(find_cramfs_offsets(data) or (data[:4] == _1QS8_MAGIC and data.find(b"\x1f\x8b\x08", 4, 256) >= 0))


def extract_container_partitions(data: bytes, stage: Path) -> list[tuple[int, Path, str]]:
    """Extract non-SquashFS firmware filesystem containers into *stage* directories."""
    parts = _extract_cramfs_partitions(data, stage)
    if parts:
        return parts
    return _extract_1qs8_or_gzip_tar(data, stage)
