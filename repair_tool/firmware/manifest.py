"""Integrity manifests for archived repair inputs and candidate artifacts."""
from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

from ..errors import RepairError
from ..storage import sha


ROOTFS_MANIFEST_EXCLUDES = (
    "dev", "proc", "run", "sys", "tmp", "var/lock", "var/run",
)


def canonical_json_sha256(data: object) -> str:
    """Return the SHA-256 hex digest of canonically serialized JSON data."""
    encoded = json.dumps(data, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def rootfs_manifest(rootfs: Path) -> dict:
    """Describe immutable rootfs inputs without reading volatile trees."""
    rootfs = rootfs.resolve()
    if not rootfs.is_dir():
        raise RepairError("integrity_failed",
                          f"Firmware rootfs is missing: {rootfs}")
    entries: list[dict] = []

    def excluded(relative: str) -> bool:
        return any(relative == prefix or relative.startswith(prefix + "/")
                   for prefix in ROOTFS_MANIFEST_EXCLUDES)

    def visit(directory: Path, relative_parent: str = "") -> None:
        try:
            children = sorted(os.scandir(directory), key=lambda item: item.name)
        except OSError as exc:
            raise RepairError("integrity_failed",
                              f"Cannot enumerate rootfs directory: {directory}") from exc
        for child in children:
            relative = (f"{relative_parent}/{child.name}"
                        if relative_parent else child.name)
            relative = relative.replace("\\", "/")
            if excluded(relative):
                continue
            try:
                info = child.stat(follow_symlinks=False)
            except OSError as exc:
                raise RepairError("integrity_failed",
                                  f"Cannot inspect rootfs entry: {relative}") from exc
            entry = {"path": relative,
                     "mode": format(stat.S_IMODE(info.st_mode), "04o")}
            path = Path(child.path)
            if stat.S_ISLNK(info.st_mode):
                entry.update(type="symlink", target=os.readlink(path))
            elif stat.S_ISDIR(info.st_mode):
                entry["type"] = "directory"
            elif stat.S_ISREG(info.st_mode):
                entry.update(type="file", size=info.st_size,
                             sha256=sha(path))
            elif stat.S_ISCHR(info.st_mode):
                entry["type"] = "character-device"
            elif stat.S_ISBLK(info.st_mode):
                entry["type"] = "block-device"
            elif stat.S_ISFIFO(info.st_mode):
                entry["type"] = "fifo"
            elif stat.S_ISSOCK(info.st_mode):
                entry["type"] = "socket"
            else:
                entry["type"] = "other"
            entries.append(entry)
            if stat.S_ISDIR(info.st_mode):
                visit(path, relative)

    visit(rootfs)
    return {"schema": 1,
            "excluded_prefixes": list(ROOTFS_MANIFEST_EXCLUDES),
            "entries": entries}


def rootfs_manifest_changes(expected: dict, current: dict,
                            limit: int = 20) -> list[str]:
    """Return concise path-level differences for an integrity error."""
    if not isinstance(expected, dict) or not isinstance(current, dict):
        return ["manifest structure"]
    if expected.get("schema") != 1 or current.get("schema") != 1:
        return ["manifest schema"]
    if expected.get("excluded_prefixes") != current.get("excluded_prefixes"):
        return ["excluded prefixes"]
    expected_entries = {item.get("path"): item
                        for item in expected.get("entries", [])
                        if isinstance(item, dict)}
    current_entries = {item.get("path"): item
                       for item in current.get("entries", [])
                       if isinstance(item, dict)}
    paths = sorted(set(expected_entries) | set(current_entries))
    return [path for path in paths
            if expected_entries.get(path) != current_entries.get(path)][:limit]


def safe_manifest_relative(root: Path, path: Path) -> str:
    """Return a POSIX relative path under *root* after verifying the artifact exists."""
    root = root.resolve()
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(root)
    except ValueError as exc:
        raise RepairError(
            "integrity_failed",
            f"Manifest artifact is outside the run directory: {path}") from exc
    if not resolved.is_file():
        raise RepairError("integrity_failed",
                          f"Manifest artifact is missing: {relative}")
    return relative.as_posix()


def firmware_manifest_files(root: Path, round_dir: Path, record: dict,
                            cfg: dict, *,
                            include_rootfs_manifest: bool = True) -> dict[str, str]:
    """Hash the files needed to audit model-owned localization and repair.

    The candidate binary, plan, tests and checks have dedicated semantic
    hashes in the manifest. This map binds the original PoC snapshot, baseline
    bytes, model evidence/proposal, patch record and compiler artifacts.
    """
    poc_name = Path(cfg["poc"]["path"]).name
    paths = [
        root / "inputs" / "poc" / poc_name,
        root / "baseline" / Path(cfg["firmware"]["target"]).name,
        root / "localize" / "result.json",
        root / "evidence" / "evidence-ledger.json",
        root / "evidence" / "query-trace.jsonl",
        round_dir / "proposal.json",
        round_dir / "patch-record.json",
        root / "final" / "candidate.json",
    ]
    if include_rootfs_manifest:
        paths.append(root / "baseline" / "rootfs-manifest.json")
    build_root = round_dir / "build"
    for artifact in record.get("artifacts", []):
        if not isinstance(artifact, dict):
            raise RepairError("integrity_failed",
                              "Candidate artifact record must be an object")
        for key in ("source", "object"):
            value = artifact.get(key)
            if isinstance(value, str) and value:
                paths.append(build_root / value)
    hashes: dict[str, str] = {}
    for path in paths:
        relative = safe_manifest_relative(root, path)
        hashes[relative] = sha(path)
    return dict(sorted(hashes.items()))


def verify_manifest_file_hashes(root: Path, manifest: dict,
                                required_paths: set[str]) -> None:
    """Verify every manifest file hash against the archived artifacts on disk."""
    values = manifest.get("file_sha256")
    if not isinstance(values, dict) or set(values) != required_paths:
        raise RepairError(
            "integrity_failed",
            "Run lineage file set differs from the accepted artifact set")
    root_resolved = root.resolve()
    for relative, expected in values.items():
        if not isinstance(relative, str) or not relative \
                or not isinstance(expected, str) or len(expected) != 64:
            raise RepairError("integrity_failed",
                              "Run lineage file hash entry is malformed")
        candidate = (root / relative).resolve()
        try:
            candidate.relative_to(root_resolved)
        except ValueError as exc:
            raise RepairError("integrity_failed",
                              "Run lineage references a file outside the run") from exc
        if not candidate.is_file() or sha(candidate) != expected:
            raise RepairError("integrity_failed",
                              f"Run lineage artifact changed: {relative}")


_canonical_json_sha256 = canonical_json_sha256
_rootfs_manifest = rootfs_manifest
_rootfs_manifest_changes = rootfs_manifest_changes
_safe_manifest_relative = safe_manifest_relative
_firmware_manifest_files = firmware_manifest_files
_verify_manifest_file_hashes = verify_manifest_file_hashes
