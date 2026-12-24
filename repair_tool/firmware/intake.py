"""FirmAE route-A automated intake and rootfs materialization.

FirmAE remains a diagnostic and extraction backend.  This module converts a
successful analysis artifact snapshot into an independent, bounded rootfs and a
generated firmware case; it never executes content from the firmware image.
"""
from __future__ import annotations

import copy
import json
import os
import re
import shutil
import stat
import subprocess
from contextlib import ExitStack
from tempfile import mkdtemp
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from ..paths import contains_or_equals
from ..arch.platforms import architecture_for_elf_bytes
from ..arch.registry import architecture_names
from ..config import RepairError, case_triage_overrides, load_config
from ..storage import save_json, sha as _sha256
from .case import architecture_facts
from .diagnostics_intake import (
    FIRMAE_REPORT_SCHEMA, GREENHOUSE_REPORT_SCHEMA,
    FIRMWELL_REPORT_SCHEMA, SHRS_REPORT_SCHEMA, SQUASHFS_REPORT_SCHEMA,
)
from .profiles.registry import resolve_profile
from .profiles.auto_profile import (load_auto_profile,
                                    run_boot_trial,
                                    save_auto_profile,
                                    run_boot_trial_candidates)
from .profiles.boot_plan import infer_boot_plan
from .profiles.boot_plan_extensions import filter_writable_target_read_only_paths
from .runtime import capability_report as runtime_capability_report


INTAKE_SCHEMA = "firmware-intake-v1"
ARTIFACT_SCHEMA = "firmae-artifacts-v1"
SEVEN_ZIP = Path("/usr/bin/7z")
SEVEN_ZIP_TIMEOUT_SECONDS = 900
MAX_IMAGE_BYTES = 16 * 1024 * 1024 * 1024
MAX_FILES = 100_000
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_SYMLINKS = 4_096
MAX_PATH_LENGTH = 4_096
MAX_FILE_LIST_BYTES = 16 * 1024 * 1024
MAX_REHOST_RUNTIME_PATHS = 4_096
REQUIRED_ARTIFACTS = (
    "image.raw", "fileList", "architecture", "brand", "ip",
    "kernelVersion", "run.sh",
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_REHOST_REPORT_SCHEMAS = {
    "shrs": SHRS_REPORT_SCHEMA,
    "squashfs": SQUASHFS_REPORT_SCHEMA,
    "greenhouse": GREENHOUSE_REPORT_SCHEMA,
    "firmwell": FIRMWELL_REPORT_SCHEMA,
}
_REHOST_RUNTIME_PATH_PART_NAMES = {
    "greenhouse",
    "ghetc", "gh_nvram", "ghdev", "ghproc", "ghtmp",
}
_REHOST_RUNTIME_FILE_NAMES = {
    "qemu-mips-static", "qemu_run.sh", "run.sh", "run_background.sh",
    "run_clean.sh", "run_debug.sh", "run_setup.sh", "fw.sh", "init.sh",
    "wrap_init", "nvram.ini", "target_urls", "target_ports", "cwd.log",
    "qemu.final.serial.log", "EXECVE_TRACE", "execve_debug",
}


def _read_json(path: Path, label: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RepairError("preparation_failed",
                          f"Cannot read {label} {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise RepairError("preparation_failed", f"{label} must be a JSON object")
    return value


def _safe_archive_path(value: Any, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or "\\" in value or "\x00" in value:
        raise RepairError("preparation_failed",
                          f"Unsafe archive path encoding: {value!r}")
    path = PurePosixPath(value)
    parts = path.parts
    if not parts or path.is_absolute() or any(part in {"", ".", ".."} for part in parts):
        if not allow_empty or parts:
            raise RepairError("preparation_failed",
                              f"Unsafe archive path: {value!r}")
    if len(value) > MAX_PATH_LENGTH:
        raise RepairError("preparation_failed", "Archive path exceeds length limit")
    return path.as_posix()


def _run_seven_zip(arguments: list[str], *, timeout: int) -> str:
    if not SEVEN_ZIP.is_file():
        raise RepairError("preparation_failed",
                          f"Route-A intake requires {SEVEN_ZIP} in Ubuntu")
    try:
        completed = subprocess.run(
            [str(SEVEN_ZIP), *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={
                "PATH": "/usr/bin:/bin",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
            },
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RepairError("preparation_failed", f"Cannot execute 7z: {exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout)[-1000:].strip()
        raise RepairError("preparation_failed",
                          f"7z failed with exit {completed.returncode}: {detail}")
    return completed.stdout


def _run_seven_zip_extract(image: Path, stage: Path,
                           symlink_count: int) -> None:
    """Extract without hiding 7z's conservative symlink behavior.

    Ubuntu 23.01 refuses some in-image relative symlinks such as
    ``usr/bin/[ -> ../../bin/busybox`` even though they remain below the
    extraction root.  The only tolerated failures are those declared symlink
    records; all other diagnostics remain fatal.
    """
    if not SEVEN_ZIP.is_file():
        raise RepairError("preparation_failed",
                          f"Route-A intake requires {SEVEN_ZIP} in Ubuntu")
    try:
        completed = subprocess.run(
            [str(SEVEN_ZIP), "x", "-y", f"-o{stage}", str(image)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=SEVEN_ZIP_TIMEOUT_SECONDS,
            check=False,
            env={
                "PATH": "/usr/bin:/bin",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
            },
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RepairError("preparation_failed", f"Cannot execute 7z: {exc}") from exc
    if completed.returncode == 0:
        return
    errors = [line for line in completed.stderr.splitlines() if line.strip()]
    ignored = [line for line in errors
               if line.startswith("ERROR: Dangerous symbolic link path was ignored : ")]
    if (completed.returncode != 2 or len(errors) != len(ignored)
            or not ignored or len(ignored) > symlink_count):
        detail = "\n".join(errors[-10:]).strip()
        raise RepairError("preparation_failed",
                          f"7z extraction failed with exit {completed.returncode}: {detail}")


def parse_seven_zip_listing(text: str) -> dict[str, dict]:
    """Parse `7z l -ba -slt` records without trusting paths."""
    records: dict[str, dict] = {}
    current: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            if current:
                _add_listing_record(records, current)
                current = {}
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        current[key.strip()] = value.strip()
    if current:
        _add_listing_record(records, current)
    return records


def _add_listing_record(records: dict[str, dict], values: dict[str, str]) -> None:
    if "Path" not in values:
        return
    path = _safe_archive_path(values["Path"])
    if path in records:
        raise RepairError("preparation_failed", f"Duplicate archive path: {path}")
    size_text = values.get("Size", "0") or "0"
    try:
        size = int(size_text)
    except (TypeError, ValueError) as exc:
        raise RepairError("preparation_failed",
                          f"Invalid archive size for {path}: {size_text!r}") from exc
    if size < 0:
        raise RepairError("preparation_failed", f"Negative archive size for {path}")
    records[path] = {"size": size, "attributes": values.get("Attributes", "")}
    link = values.get("Symbolic Link", "")
    if link:
        records[path]["symbolic_link"] = link


def _validate_archive_limits(records: dict[str, dict]) -> int:
    if not 1 <= len(records) <= MAX_FILES:
        raise RepairError("preparation_failed",
                          f"Archive entry count must be 1..{MAX_FILES}")
    total = sum(item["size"] for item in records.values())
    if total > MAX_TOTAL_BYTES:
        raise RepairError("preparation_failed",
                          f"Archive logical size exceeds {MAX_TOTAL_BYTES} bytes")
    return total


def _file_list_paths(path: Path) -> set[str]:
    try:
        raw = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise RepairError("preparation_failed",
                          f"Cannot read FirmAE fileList: {exc}") from exc
    if len(raw.encode("utf-8")) > MAX_FILE_LIST_BYTES:
        raise RepairError("preparation_failed", "FirmAE fileList exceeds size limit")
    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    if len(lines) > MAX_FILES:
        raise RepairError("preparation_failed", "FirmAE fileList exceeds entry limit")
    result: set[str] = set()
    for line in lines:
        if line == ".":
            continue
        result.add(_safe_archive_path(line))
    return result


def _scan_materialized(root: Path, *, enforce_hardlink_limit: bool = True) -> dict:
    file_count = 0
    total_bytes = 0
    symlink_count = 0
    directory_count = 0

    def visit(directory: Path) -> None:
        nonlocal file_count, total_bytes, symlink_count, directory_count
        try:
            entries = list(os.scandir(directory))
        except OSError as exc:
            raise RepairError("preparation_failed",
                              f"Cannot scan materialized rootfs: {exc}") from exc
        for entry in entries:
            relative = (Path(entry.path).relative_to(root)).as_posix()
            _safe_archive_path(relative)
            if entry.is_symlink():
                symlink_count += 1
                if symlink_count > MAX_SYMLINKS:
                    raise RepairError("preparation_failed",
                                      f"Materialized symlink count exceeds {MAX_SYMLINKS}")
                target = os.readlink(entry.path)
                target_path = Path(target)
                if target_path.is_absolute():
                    raise RepairError("preparation_failed",
                                      f"Absolute symlink is not allowed: {relative}")
                resolved = Path(os.path.abspath(Path(entry.path) / target_path))
                if root.resolve() not in resolved.parents and resolved != root.resolve():
                    raise RepairError("preparation_failed",
                                      f"Symlink escapes materialized rootfs: {relative}")
                continue
            if entry.is_dir(follow_symlinks=False):
                directory_count += 1
                visit(Path(entry.path))
                continue
            if not entry.is_file(follow_symlinks=False):
                raise RepairError("preparation_failed",
                                  f"Unsupported non-regular archive entry: {relative}")
            metadata = entry.stat(follow_symlinks=False)
            mode = stat.S_IMODE(metadata.st_mode)
            if mode & (stat.S_ISUID | stat.S_ISGID):
                raise RepairError("preparation_failed",
                                  f"Setuid/setgid mode is not allowed: {relative}")
            if enforce_hardlink_limit and metadata.st_nlink != 1:
                raise RepairError("preparation_failed",
                                  f"Hard-linked archive entry is not allowed: {relative}")
            file_count += 1
            total_bytes += metadata.st_size
            if file_count > MAX_FILES or total_bytes > MAX_TOTAL_BYTES:
                raise RepairError("preparation_failed",
                                  "Materialized rootfs exceeds file or byte limit")

    visit(root)
    return {
        "file_count": file_count,
        "directory_count": directory_count,
        "symlink_count": symlink_count,
        "total_bytes": total_bytes,
    }


def _recreate_declared_symlinks(root: Path,
                                records: dict[str, dict]) -> list[dict]:
    normalizations: list[dict] = []
    for relative, item in records.items():
        target = item.get("symbolic_link")
        if target is None:
            continue
        if not isinstance(target, str) or not target or "\x00" in target:
            raise RepairError("preparation_failed",
                              f"Unsafe symlink target for {relative}")
        original_target = target
        target_path = Path(target)
        if target_path.is_absolute():
            inside = _safe_archive_path(target.lstrip("/"))
            target = os.path.relpath(root.resolve() / inside,
                                     (root / relative).parent.resolve())
            target_path = Path(target)
            normalizations.append({
                "path": relative,
                "original": original_target,
                "materialized": target,
                "reason": "chroot-equivalent-relative-link",
            })
        link = root / relative
        resolved = (link.parent / target_path).resolve(strict=False)
        if root.resolve() not in resolved.parents and resolved != root.resolve():
            raise RepairError("preparation_failed",
                              f"Archive symlink escapes rootfs: {relative}")
        if link.is_symlink():
            existing = os.readlink(link)
            if existing == target:
                continue
            if Path(existing).is_absolute():
                resolved_existing = link.resolve(strict=False)
                if root.resolve() not in resolved_existing.parents:
                    raise RepairError("preparation_failed",
                                      f"Extracted symlink escapes rootfs: {relative}")
                link.unlink()
            else:
                if existing != original_target:
                    raise RepairError("preparation_failed",
                                      f"Unexpected extracted symlink: {relative}")
                link.unlink()
        if link.exists():
            raise RepairError("preparation_failed",
                              f"Symlink destination is not a link: {relative}")
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, link)
    return normalizations


def _validate_target(root: Path, target: str) -> tuple[str, dict]:
    relative = _safe_archive_path(target)
    path = root / relative
    if path.is_symlink() or not path.is_file():
        raise RepairError("preparation_failed",
                          "Materialized target must be a regular file")
    facts = architecture_facts(path)
    candidate = facts.get("candidate")
    if candidate not in architecture_names():
        reason = facts.get("reason") or "target is not registered MIPS32 o32"
        raise RepairError("unsupported_architecture",
                          f"Materialized target is unsupported: {reason}")
    return _sha256(path), facts["elf"]


def materialize_rootfs(image: Path, file_list: Path, target: str | None,
                       output_root: Path) -> tuple[Path, dict]:
    """Validate the archive and extract it into a newly owned directory.

    Returns:
        The materialized path and its inventory.

    Raises:
        RepairError: Archive entries or the requested target fail validation."""
    with ExitStack() as cleanup:
        output_root.mkdir(parents=True, exist_ok=False)
        cleanup.callback(shutil.rmtree, output_root, ignore_errors=True)
        stage = Path(mkdtemp(prefix=f".{output_root.name}.stage-", dir=output_root.parent))
        cleanup.callback(shutil.rmtree, stage, ignore_errors=True)
        listing_text = _run_seven_zip(
            ["l", "-ba", "-slt", str(image)], timeout=120)
        records = parse_seven_zip_listing(listing_text)
        archive_bytes = _validate_archive_limits(records)
        file_paths = _file_list_paths(file_list)
        if target is None:
            target_path = None
        else:
            target_path = _safe_archive_path(target)
            if target_path not in records:
                raise RepairError("preparation_failed",
                                  "image.raw does not contain the configured target")
            if target_path not in file_paths:
                raise RepairError("preparation_failed",
                                  "FirmAE fileList does not contain the configured target")
        symlink_count = sum(1 for item in records.values()
                            if "symbolic_link" in item)
        _run_seven_zip_extract(image, stage, symlink_count)
        normalized_symlinks = _recreate_declared_symlinks(stage, records)
        facts = _scan_materialized(stage)
        if facts["file_count"] + facts["directory_count"] + facts["symlink_count"] \
                != len(records):
            raise RepairError("preparation_failed",
                              "Materialized entry count does not match 7z listing")
        target_sha256, _ = (_validate_target(stage, target_path)
                            if target_path is not None else ("", {}))
        os.replace(stage, output_root)
        result = {
            **facts,
            "archive_logical_bytes": archive_bytes,
            "target_sha256": target_sha256,
            "normalized_absolute_symlinks": normalized_symlinks,
        }
        cleanup.pop_all()
        return output_root, result


def _validate_triage_run(cfg: dict, triage_run: Path) -> tuple[dict, dict, Path, Path]:
    if not triage_run.is_dir():
        raise RepairError("preparation_failed",
                          f"FirmAE triage run not found: {triage_run}")
    report = _read_json(triage_run / "report.json", "FirmAE triage report")
    if report.get("schema") != "triage-report-v1" or \
            report.get("kind") != "firmware-triage":
        raise RepairError("preparation_failed", "Unexpected FirmAE triage report schema")
    if report.get("backend") != "firmae":
        raise RepairError("preparation_failed", "Route-A intake requires backend=firmae")
    if report.get("mode") != "analysis":
        raise RepairError("preparation_failed", "Route-A intake requires mode=analysis")
    if report.get("status") != "diagnostics_generated":
        raise RepairError("preparation_failed",
                          f"FirmAE triage run is not successful: {report.get('status')!r}")
    execution = report.get("execution")
    firmware_info = report.get("firmware")
    if not isinstance(execution, dict) or execution.get("returncode") != 0:
        raise RepairError("preparation_failed", "FirmAE triage execution did not succeed")
    if not isinstance(firmware_info, dict) or firmware_info.get("original_unchanged") is not True:
        raise RepairError("preparation_failed",
                          "FirmAE input changed during triage; refuse intake")
    run_id = report.get("run_id")
    if not isinstance(run_id, str) or not run_id or Path(run_id).name != run_id:
        raise RepairError("preparation_failed", "FirmAE triage run_id is invalid")
    configured_output = Path(cfg["triage"]["output_root"]).resolve()
    if triage_run.parent != configured_output or triage_run.name != run_id:
        raise RepairError("preparation_failed",
                          "FirmAE triage run is outside triage.output_root")
    raw_path = triage_run / "raw" / "firmae-report-v1.json"
    raw = _read_json(raw_path, "FirmAE raw report")
    if raw.get("schema") != FIRMAE_REPORT_SCHEMA:
        raise RepairError("preparation_failed", "Unexpected FirmAE raw report schema")
    work_root = Path(cfg["triage"]["firmae"]["work_root"]).resolve()
    expected_work_run = work_root / run_id
    firmware_copy = execution.get("firmware_copy")
    if not isinstance(firmware_copy, str):
        raise RepairError("preparation_failed", "FirmAE execution lacks firmware_copy")
    if Path(firmware_copy).resolve().parent != expected_work_run:
        raise RepairError("preparation_failed",
                          "FirmAE artifacts are not in the configured work run")
    return report, raw, raw_path, expected_work_run / "artifacts"


def _validate_artifacts(raw: dict, artifact_root: Path) -> tuple[dict, Path]:
    manifest_path = artifact_root / "artifact-manifest.json"
    manifest = _read_json(manifest_path, "FirmAE artifact manifest")
    if manifest.get("schema") != ARTIFACT_SCHEMA:
        raise RepairError("preparation_failed", "Unexpected FirmAE artifact schema")
    if manifest.get("transformed_image") is not True or \
            not isinstance(manifest.get("firmware_iid"), int):
        raise RepairError("preparation_failed", "Invalid FirmAE artifact identity")
    entries = manifest.get("artifacts")
    if not isinstance(entries, dict) or set(entries) != set(REQUIRED_ARTIFACTS):
        raise RepairError("preparation_failed",
                          "FirmAE artifact manifest has an unexpected file set")
    expected_names = set(REQUIRED_ARTIFACTS) | {"artifact-manifest.json"}
    try:
        actual_names = {entry.name for entry in artifact_root.iterdir()}
    except OSError as exc:
        raise RepairError("preparation_failed",
                          f"Cannot inspect FirmAE artifacts: {exc}") from exc
    if actual_names != expected_names:
        raise RepairError("preparation_failed",
                          "FirmAE artifact directory contains unexpected entries")
    for name in REQUIRED_ARTIFACTS:
        item = entries[name]
        if not isinstance(item, dict):
            raise RepairError("preparation_failed", f"Invalid artifact entry: {name}")
        digest = item.get("sha256")
        size = item.get("size")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise RepairError("preparation_failed", f"Invalid artifact SHA256: {name}")
        if type(size) is not int or size < 0:
            raise RepairError("preparation_failed", f"Invalid artifact size: {name}")
        path = artifact_root / name
        if path.is_symlink() or not path.is_file():
            raise RepairError("preparation_failed", f"Unsafe artifact: {name}")
        metadata = path.stat()
        if metadata.st_size != size or _sha256(path) != digest:
            raise RepairError("preparation_failed",
                              f"FirmAE artifact identity mismatch: {name}")
    raw_artifacts = raw.get("artifacts")
    if not isinstance(raw_artifacts, dict) or \
            raw_artifacts.get("schema") != ARTIFACT_SCHEMA or \
            raw_artifacts.get("files") != entries or \
            raw_artifacts.get("firmware_iid") != manifest["firmware_iid"]:
        raise RepairError("preparation_failed",
                          "FirmAE report and artifact manifest disagree")
    image = artifact_root / "image.raw"
    if image.stat().st_size > MAX_IMAGE_BYTES:
        raise RepairError("preparation_failed", "FirmAE image.raw exceeds size limit")
    return manifest, image


def _text_artifact(artifact_root: Path, name: str) -> str:
    try:
        value = (artifact_root / name).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise RepairError("preparation_failed",
                          f"Cannot read FirmAE artifact {name}: {exc}") from exc
    if not value:
        raise RepairError("preparation_failed", f"FirmAE artifact {name} is empty")
    return value


def _validate_generated_case(path: Path) -> dict:
    try:
        return load_config(path)
    except RepairError:
        raise
    except (OSError, ValueError, KeyError) as exc:
        raise RepairError("preparation_failed",
                          f"Generated case is invalid: {exc}") from exc


def _write_generated_case(cfg: dict, output_root: Path, rootfs: Path,
                          raw_report: Path, run_id: str,
                          backend: str = "firmae") -> Path:
    generated = copy.deepcopy({key: value for key, value in cfg.items()
                               if key in {"project", "poc", "tests", "firmware",
                                          "build", "model", "repair",
                                          "validation", "execution", "output"}})
    generated["firmware"]["rootfs"] = str(rootfs)
    generated["output"]["directory"] = str(output_root / "repair-results")
    triage_overrides = case_triage_overrides(cfg)
    if triage_overrides:
        generated["triage"] = triage_overrides
    # Never persist a key in the generated case.  Omitting the key (instead of
    # writing null) also lets the software-level model layer keep supplying it.
    generated["model"].pop("api_key", None)
    diagnostics = generated["firmware"].setdefault("diagnostics", {})
    imports = diagnostics.setdefault("imports", [])
    item = {
        "id": f"{backend}-intake-{run_id}",
        "path": str(raw_report),
        "backend": backend,
        "format": (FIRMAE_REPORT_SCHEMA if backend == "firmae"
                   else _REHOST_REPORT_SCHEMAS[backend]),
        "required": True,
    }
    if not any(isinstance(existing, dict) and existing.get("path") == item["path"]
               for existing in imports):
        imports.append(item)
    case_path = output_root / "case.generated.yaml"
    case_path.write_text(yaml.safe_dump(generated, sort_keys=False, allow_unicode=True),
                         encoding="utf-8")
    _validate_generated_case(case_path)
    return case_path


def _prepare_output_root(value: Path | str, protected: tuple[Path, ...]) -> Path:
    output_root = Path(value).resolve()
    for path in protected:
        if contains_or_equals(output_root, path):
            raise RepairError("preparation_failed",
                              "Intake output root must not contain triage/work inputs")
    if output_root.exists():
        if not output_root.is_dir():
            raise RepairError("preparation_failed",
                              f"Intake output root is not a directory: {output_root}")
        if any(output_root.iterdir()):
            raise RepairError("preparation_failed",
                              f"Intake output root must be empty: {output_root}")
    else:
        output_root.mkdir(parents=True)
    return output_root


def _retarget_auto_profile(rootfs: Path, artifact_path: Path, cfg: dict,
                           boot_plan: dict | None = None) -> dict:
    """Bind a verified process profile to a case-selected patch target.

    Three bindings share one profile shape: the resident daemon itself, a
    lighttpd ``mod_*.so`` it loads in-process, and a CGI executable that the
    daemon re-executes per request.  The CGI case keeps the vendor web
    server in the loop; only the patched file and the lifecycle differ.
    """
    patch_target = cfg["firmware"].get("target")
    if not patch_target:
        return load_auto_profile(artifact_path)
    profile = load_auto_profile(artifact_path)
    process_target = profile.get("process_target", profile["target"])
    safe_patch_target = _safe_archive_path(patch_target)
    module_sha256, module_elf = _validate_target(rootfs, safe_patch_target)
    module_architecture = architecture_for_elf_bytes(
        (rootfs / safe_patch_target).read_bytes()[:64], strict_abi=False)
    if module_architecture != profile["architecture"]:
        raise RepairError("unsupported_architecture",
                          "Case patch target architecture differs from the "
                          "verified process target")
    process_sha256, _ = _validate_target(rootfs, _safe_archive_path(process_target))
    if safe_patch_target == process_target:
        profile["process_target"] = process_target
        profile["process_target_sha256"] = process_sha256
        profile["target"] = safe_patch_target
        profile["target_sha256"] = module_sha256
        declared = cfg["firmware"].get("protocol")
        extra = tuple(
            item for item in (declared,)
            if item and item != profile["protocol"])
        profile["protocols"] = tuple(
            dict.fromkeys((*profile.get("protocols", ()), *extra)))
        profile["supervisor_config"]["runtime_state"] = copy.deepcopy(
            _merge_runtime_state(
                profile["supervisor_config"].get("runtime_state", []),
                cfg["firmware"].get("runtime_state", [])))
        save_auto_profile(profile, artifact_path)
        return load_auto_profile(artifact_path)
    cgi_binding = _cgi_binding(boot_plan, safe_patch_target, process_target)
    if cgi_binding is not None:
        profile["process_target"] = process_target
        profile["process_target_sha256"] = process_sha256
        profile["target"] = safe_patch_target
        profile["target_sha256"] = module_sha256
        profile["target_lifecycle"] = "per-request-cgi"
        # The daemon keeps serving plain HTTP for readiness and fixed
        # checks; the CGI entry additionally speaks the case protocol.
        declared = cfg["firmware"].get("protocol")
        extra = tuple(item for item in (declared,) if item and item != profile["protocol"])
        profile["protocols"] = tuple(dict.fromkeys((*profile.get("protocols", ()), *extra)))
        profile["cgi_binding"] = cgi_binding
        profile["supervisor_config"]["target_lifecycle"] = "per-request-cgi"
        profile["supervisor_config"]["cgi_target"] = "/" + safe_patch_target
        exec_aliases = [
            "/" + str(alias).lstrip("/")
            for alias in cgi_binding.get("exec_aliases", ())
            if isinstance(alias, str) and _safe_archive_path(
                alias.lstrip("/")) != safe_patch_target]
        if exec_aliases:
            profile["supervisor_config"]["cgi_aliases"] = exec_aliases
        profile["supervisor_config"]["runtime_state"] = _merge_runtime_state(
            profile["supervisor_config"].get("runtime_state", []),
            cfg["firmware"].get("runtime_state", []))
        if profile["supervisor_config"].get("read_only_paths"):
            filtered_ro = filter_writable_target_read_only_paths(
                profile["supervisor_config"]["read_only_paths"],
                safe_patch_target,
                process_target,
            )
            if filtered_ro:
                profile["supervisor_config"]["read_only_paths"] = filtered_ro
            else:
                profile["supervisor_config"].pop("read_only_paths", None)
        save_auto_profile(profile, artifact_path)
        return load_auto_profile(artifact_path)
    module_name = PurePosixPath(safe_patch_target).name
    if not module_name.startswith("mod_") or not module_name.endswith(".so"):
        raise RepairError("adaptation_required",
                          "Automatic split-process targets currently require a "
                          "lighttpd mod_*.so module")
    module_config_name = module_name[:-3]
    config_prefix = module_config_name.removeprefix("mod_") + "."
    directives: list[str] = []
    for path in sorted(rootfs.glob("etc/**/*.conf")):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        directives.extend(line.strip() for line in lines
                          if line.strip().startswith(config_prefix)
                          and "=" in line and "(" not in line
                          and "=>" not in line)
    if not directives:
        raise RepairError("adaptation_required",
                          f"No lighttpd directives found for {module_config_name}")
    profile["process_target"] = process_target
    profile["process_target_sha256"] = process_sha256
    profile["target"] = safe_patch_target
    profile["target_sha256"] = module_sha256
    profile["supervisor_config"]["runtime_config"] = {
        "modules": [module_config_name],
        "directives": directives,
    }
    profile["supervisor_config"]["runtime_state"] = copy.deepcopy(
        _merge_runtime_state(
            profile["supervisor_config"].get("runtime_state", []),
            cfg["firmware"].get("runtime_state", [])))
    save_auto_profile(profile, artifact_path)
    return load_auto_profile(artifact_path)


def _merge_runtime_state(inferred: list, declared: list) -> list:
    """Keep controller-rendered state and let the case override by path."""
    merged: dict[str, str] = {}
    for item in (*inferred, *declared):
        if isinstance(item, dict) and isinstance(item.get("path"), str) \
                and isinstance(item.get("content"), str):
            merged[item["path"]] = item["content"]
    return [{"path": path, "content": content}
            for path, content in merged.items()]


def _cgi_binding(boot_plan: dict | None, patch_target: str,
                 process_target: str) -> dict | None:
    """Describe a CGI patch target served by the verified resident daemon.

    ``boot_plan`` records, per candidate, which daemon re-executes it (the
    ``served_by`` edge inferred from the firmware's own url map).  A binding
    is only accepted when that daemon is the one the boot trial verified.
    """
    if not isinstance(boot_plan, dict):
        return None
    for item in boot_plan.get("targets", ()):
        if not isinstance(item, dict) or item.get("path") != patch_target:
            continue
        served_by = item.get("served_by")
        if served_by != process_target:
            return None
        reasons = [str(reason) for reason in item.get("reasons", ())]
        if not any("CGI spawned per request" in reason for reason in reasons):
            return None
        exec_aliases = [
            str(alias) for alias in item.get("served_as", ())
            if isinstance(alias, str)]
        return {
            "kind": "per-request-cgi",
            "served_by": served_by,
            "evidence": reasons,
            "exec_aliases": exec_aliases,
        }
    return None


def _boot_target_hints(cfg: dict) -> tuple[str, ...]:
    """Targets declared by the intake template, tried before the common list."""
    firmware = cfg.get("firmware") if isinstance(cfg, dict) else None
    if not isinstance(firmware, dict):
        return ()
    hints: list[str] = []
    for key in ("target", "process_target"):
        value = firmware.get(key)
        if isinstance(value, str) and value.strip() and value not in hints:
            hints.append(value)
    return tuple(hints)


def _boot_declared_protocols(cfg: dict) -> dict[str, str]:
    """Bind the intake protocol to the declared target before boot planning.

    A CGI target is only eligible for the automatic boot trial when its
    protocol is registered; without this binding the planner cannot know
    which driver serves ``htdocs/cgibin`` and falls back to the daemon
    candidate alone.
    """
    firmware = cfg.get("firmware") if isinstance(cfg, dict) else None
    if not isinstance(firmware, dict):
        return {}
    protocol = firmware.get("protocol")
    target = firmware.get("target")
    if not isinstance(protocol, str) or not protocol.strip() \
            or not isinstance(target, str) or not target.strip():
        return {}
    return {target.strip(): protocol.strip()}


def run_firmae_intake(cfg: dict, triage_run: Path | str,
                      output_root: Path | str) -> dict:
    """Materialize one successful FirmAE analysis run and generate a case."""
    triage_run = Path(triage_run).resolve()
    report, raw, raw_report, artifact_root = _validate_triage_run(cfg, triage_run)
    manifest, image = _validate_artifacts(raw, artifact_root)
    architecture = _text_artifact(artifact_root, "architecture")
    brand = _text_artifact(artifact_root, "brand")
    results = raw.get("results")
    firmware_sha256 = raw.get("input", {}).get("firmware_sha256")
    iid = raw.get("runs", {}).get("firmware_iid")
    result_architecture = (results.get("architecture")
                           if isinstance(results, dict) else None)
    if architecture not in {"mipseb", "mipsel"} or (
            result_architecture is not None
            and result_architecture != architecture):
        raise RepairError("unsupported_architecture",
                          "FirmAE architecture must be mipseb or mipsel")
    adapter = cfg["firmware"]["adapter"]
    if adapter != "auto":
        expected_brand = resolve_profile(adapter).brand
        if brand != expected_brand:
            raise RepairError("preparation_failed",
                              f"Route-A phase 1 only supports brand {expected_brand}")
    if not isinstance(firmware_sha256, str) or not _SHA256.fullmatch(firmware_sha256):
        raise RepairError("preparation_failed", "FirmAE raw report lacks firmware SHA256")
    if iid != manifest["firmware_iid"]:
        raise RepairError("preparation_failed", "FirmAE IID identity mismatch")
    if report.get("firmware", {}).get("sha256") != firmware_sha256:
        raise RepairError("preparation_failed", "FirmAE firmware SHA mismatch")

    work_root = Path(cfg["triage"]["firmae"]["work_root"]).resolve()
    output_root = _prepare_output_root(
        output_root, (triage_run, work_root, artifact_root))
    with ExitStack() as cleanup:
        work = output_root / "work"
        work.mkdir()
        auto_onboarding = cfg["firmware"]["adapter"] == "auto"
        configured_target = None if auto_onboarding else cfg["firmware"]["target"]
        rootfs, materialized = materialize_rootfs(
            image, artifact_root / "fileList", configured_target,
            work / "rootfs-firmae")
        cleanup.callback(shutil.rmtree, rootfs, ignore_errors=True)
        if auto_onboarding:
            boot_plan = infer_boot_plan(
                rootfs, _boot_target_hints(cfg), _boot_declared_protocols(cfg))
            artifact_path = output_root / "auto-profile.json"
            trial_selection = run_boot_trial_candidates(
                rootfs, boot_plan,
                firmware_sha256=firmware_sha256,
                rehost_run_id=report["run_id"],
                brand=brand,
                profile_artifact=artifact_path,
                output=work / "boot-trial")
            boot_plan_path = output_root / "boot-plan.json"
            boot_plan_path.write_text(
                json.dumps(boot_plan, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")
            (work / "boot-trial.json").write_text(
                json.dumps(trial_selection, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")
            if trial_selection.get("status") != "booted":
                raise RepairError(
                    "adaptation_required",
                    "Automatic FirmAE boot trial failed for every supported candidate")
            if cfg["firmware"].get("target"):
                _retarget_auto_profile(rootfs, artifact_path, cfg, boot_plan)
                run_boot_trial(artifact_path, rootfs, work / "module-boot-trial")
            generated_cfg = copy.deepcopy(cfg)
            generated_cfg["firmware"]["adapter"] = "auto:" + str(artifact_path)
            generated_profile = resolve_profile(generated_cfg["firmware"]["adapter"])
            generated_cfg["firmware"]["target"] = generated_profile.target
            generated_cfg["firmware"]["process_target"] = generated_profile.process_target
        else:
            artifact_path = None
            boot_plan_path = None
            generated_cfg = cfg
        profile = resolve_profile(generated_cfg["firmware"]["adapter"])
        target_sha256, elf = _validate_target(rootfs, profile.target)
        if configured_target is not None and target_sha256 != materialized["target_sha256"]:
            raise RepairError("preparation_failed", "Target SHA changed during intake")
        case_path = _write_generated_case(
            generated_cfg, output_root, rootfs, raw_report, report["run_id"])
        image_entry = manifest["artifacts"]["image.raw"]
        result = {
            "schema": INTAKE_SCHEMA,
            "status": "intake_ready",
            "source_firmware": {"sha256": firmware_sha256, "brand": brand},
            "firmae": {
                "triage_run": str(triage_run),
                "run_id": report["run_id"],
                "iid": iid,
                "architecture": architecture,
                "image": {
                    "sha256": image_entry["sha256"],
                    "size": image_entry["size"],
                    "origin": "firmae-transformed-image",
                },
            },
            "materialized_rootfs": {
                "path": str(rootfs),
                "origin": "firmae-transformed-image",
                "not_original_pristine_rootfs": True,
                **{key: value for key, value in materialized.items()
                   if key != "target_sha256"},
            },
            "target": {
                "path": profile.target,
                "sha256": target_sha256,
                "elf": elf,
                "architecture": profile.architecture,
            },
            "runtime": {
                "name": profile.runtime,
                "authoritative_verification": True,
                "architecture": profile.architecture,
                "protocol": cfg["firmware"].get(
                    "protocol", profile.protocol),
                "supported_protocols": list(profile.supported_protocols()),
                "capabilities": runtime_capability_report(
                    profile.runtime)["capabilities"],
            },
            "generated_case": str(case_path),
            "auto_profile": None if artifact_path is None else {
                "artifact": str(artifact_path),
                "status": "verified",
                "boot_plan": str(boot_plan_path),
                "boot_trial": str(work / "boot-trial.json"),
            },
            "diagnostic_import": str(raw_report),
            "execution_policy": "no image scripts executed",
        }
        save_json(work / "intake-manifest.json", result)
        cleanup.pop_all()
        return result


def _validate_rehost_run(cfg: dict, triage_run: Path) -> tuple[dict, dict, Path, Path]:
    if not triage_run.is_dir():
        raise RepairError("preparation_failed",
                          f"Rehost triage run not found: {triage_run}")
    report = _read_json(triage_run / "report.json", "Rehost triage report")
    backend = report.get("backend")
    if report.get("schema") != "triage-report-v1" or \
            report.get("kind") != "firmware-triage" or \
            backend not in _REHOST_REPORT_SCHEMAS:
        raise RepairError("preparation_failed",
                          "Unexpected rehost triage report schema/backend")
    if report.get("mode") != "rehost":
        raise RepairError("preparation_failed",
                          "Rehost intake requires mode=rehost")
    if report.get("status") != "diagnostics_generated":
        raise RepairError("preparation_failed",
                          f"Rehost triage run is not successful: "
                          f"{report.get('status')!r}")
    execution = report.get("execution")
    firmware_info = report.get("firmware")
    if not isinstance(execution, dict) or \
            execution.get("returncode") not in (0, 1):
        raise RepairError("preparation_failed",
                          "Rehost triage execution did not produce a usable result")
    if not isinstance(firmware_info, dict) or \
            firmware_info.get("original_unchanged") is not True or \
            (firmware_info.get("copy_unchanged") is not True and
             firmware_info.get("copy_integrity") is not True):
        raise RepairError("preparation_failed",
                          "Firmware input or controller copy changed during rehost")
    run_id = report.get("run_id")
    if not isinstance(run_id, str) or not run_id or Path(run_id).name != run_id:
        raise RepairError("preparation_failed", "Rehost triage run_id is invalid")
    configured_output = Path(cfg["triage"]["output_root"]).resolve()
    if triage_run.parent != configured_output or triage_run.name != run_id:
        raise RepairError("preparation_failed",
                          "Rehost triage run is outside triage.output_root")
    if backend == "shrs":
        # The built-in extractor resolves its own work root (it has no
        # installation), so ask it rather than requiring a configured path.
        from .triage_adapters.shrs import ShrsAdapter
        work_root = ShrsAdapter.from_config(cfg).work_root.resolve()
    elif backend == "squashfs":
        from .triage_adapters.squashfs import SquashfsAdapter
        work_root = SquashfsAdapter.from_config(cfg).work_root.resolve()
    else:
        work_root = Path(cfg["triage"][backend]["work_root"]).resolve()
    expected_work_run = work_root / run_id
    if not expected_work_run.is_dir():
        raise RepairError("preparation_failed",
                          f"Rehost work run is missing: {expected_work_run}")
    raw_path = triage_run / "raw" / (_REHOST_REPORT_SCHEMAS[backend] + ".json")
    raw = _read_json(raw_path, "Rehost raw report")
    if raw.get("schema") != _REHOST_REPORT_SCHEMAS[backend]:
        raise RepairError("preparation_failed",
                          f"Unexpected {backend} raw report schema")
    claimed = raw.get("input", {}).get("firmware_sha256")
    firmware_sha256 = firmware_info.get("sha256")
    if claimed != firmware_sha256 or not isinstance(firmware_sha256, str) or \
            not _SHA256.fullmatch(firmware_sha256):
        raise RepairError("preparation_failed",
                          "Rehost report firmware identity mismatch")
    raw_results = raw.get("results")
    if not isinstance(raw_results, dict) or raw_results.get("rehost") != "success" \
            or raw_results.get("exported") is not True:
        raise RepairError("preparation_failed",
                          "Rehost raw report does not confirm exported success")
    return report, raw, raw_path, expected_work_run / "export"


def _rehost_runtime_paths(root: Path) -> list[dict]:
    known: list[dict] = []
    for path in root.rglob("*"):
        relative = path.relative_to(root).as_posix()
        parts = path.relative_to(root).parts
        if (any(part in _REHOST_RUNTIME_PATH_PART_NAMES for part in parts)
                or path.name in _REHOST_RUNTIME_FILE_NAMES):
            try:
                metadata = path.lstat()
            except OSError as exc:
                raise RepairError("preparation_failed",
                                  f"Cannot inspect rehost runtime path {relative}: {exc}")
            known.append({"path": relative,
                          "type": "directory" if path.is_dir() else
                          "symlink" if path.is_symlink() else "file",
                          "size": 0 if path.is_dir() else metadata.st_size})
        if len(known) > MAX_REHOST_RUNTIME_PATHS:
            raise RepairError("preparation_failed",
                              "Too many recognized rehost runtime paths")
    return sorted(known, key=lambda item: item["path"])


def _normalize_export_symlinks(root: Path) -> list[dict]:
    """Convert absolute guest links to chroot-equivalent relative links."""
    normalizations: list[dict] = []
    for path in root.rglob("*"):
        if not path.is_symlink():
            continue
        target = os.readlink(path)
        target_path = Path(target)
        if not target_path.is_absolute():
            continue
        relative = path.relative_to(root).as_posix()
        inside = _safe_archive_path(target.lstrip("/"))
        destination = root / inside
        # A symlink's relative target is resolved from the directory that
        # contains the link, never from the link file itself.
        normalized = os.path.relpath(destination, path.parent)
        resolved = Path(os.path.abspath(path.parent / normalized))
        if root.resolve() not in resolved.parents and resolved != root.resolve():
                raise RepairError("preparation_failed",
                                  f"Export symlink escapes rootfs: {relative}")
        path.unlink()
        os.symlink(normalized, path)
        normalizations.append({
            "path": relative,
            "original": target,
            "materialized": normalized,
            "reason": "chroot-equivalent-relative-link",
        })
        if len(normalizations) > MAX_SYMLINKS:
            raise RepairError("preparation_failed",
                              f"Export symlink count exceeds {MAX_SYMLINKS}")
    return normalizations


def _materialize_rehost_rootfs(source_root: Path, export_root: Path,
                               target: str | None, output_root: Path) -> tuple[Path, dict]:
    if not source_root.is_dir() or source_root.is_symlink() or \
            export_root.resolve() not in source_root.resolve().parents:
        raise RepairError("preparation_failed",
                          "Rehost rootfs must be a real directory below its export")
    with ExitStack() as cleanup:
        output_root.mkdir(parents=True, exist_ok=False)
        cleanup.callback(shutil.rmtree, output_root, ignore_errors=True)
        stage = Path(mkdtemp(prefix=f".{output_root.name}.stage-", dir=output_root.parent))
        cleanup.callback(shutil.rmtree, stage, ignore_errors=True)
        shutil.copytree(source_root, stage, symlinks=True, dirs_exist_ok=True)
        normalized_symlinks = _normalize_export_symlinks(stage)
        facts = _scan_materialized(stage, enforce_hardlink_limit=False)
        target_sha256, elf = (
            _validate_target(stage, _safe_archive_path(target))
            if target is not None else ("", {})
        )
        os.replace(stage, output_root)
        result = {
            **facts,
            "target_sha256": target_sha256,
            "normalized_absolute_symlinks": normalized_symlinks,
            "rehost_runtime_paths": _rehost_runtime_paths(output_root),
        }
        cleanup.pop_all()
        return output_root, result


def run_rehost_intake(cfg: dict, triage_run: Path | str,
                      output_root: Path | str) -> dict:
    """Materialize one successful Greenhouse/Firmwell rehost and generate a case."""
    triage_run = Path(triage_run).resolve()
    report, raw, raw_report, export_root = _validate_rehost_run(cfg, triage_run)
    backend = report["backend"]
    firmware_sha256 = report["firmware"]["sha256"]
    auto_onboarding = cfg["firmware"]["adapter"] == "auto"
    if not auto_onboarding:
        profile = resolve_profile(cfg["firmware"]["adapter"])
        if raw.get("input", {}).get("brand") not in (None, "", profile.brand):
            raise RepairError("preparation_failed",
                              f"Rehost brand does not match profile {profile.name}")
        target = cfg["firmware"]["target"]
    else:
        target = None
    if backend == "shrs":
        from .triage_adapters.shrs import ShrsAdapter
        work_root = ShrsAdapter.from_config(cfg).work_root.resolve()
    elif backend == "squashfs":
        from .triage_adapters.squashfs import SquashfsAdapter
        work_root = SquashfsAdapter.from_config(cfg).work_root.resolve()
    else:
        work_root = Path(cfg["triage"][backend]["work_root"]).resolve()
    output_root = _prepare_output_root(
        output_root, (triage_run, work_root, export_root))
    with ExitStack() as cleanup:
        work = output_root / "work"
        work.mkdir()
        source_root = export_root / "firmware" / "minimal" / "fs"
        if not source_root.is_dir():
            matches = [path for path in export_root.glob("*/minimal/fs")
                       if path.is_dir() and not path.is_symlink()]
            if len(matches) != 1:
                raise RepairError("preparation_failed",
                                  "Rehost export does not contain one minimal/fs rootfs")
            source_root = matches[0]
        rootfs, materialized = _materialize_rehost_rootfs(
            source_root, export_root, target,
            work / f"rootfs-{backend}")
        cleanup.callback(shutil.rmtree, rootfs, ignore_errors=True)
        if auto_onboarding:
            boot_plan = infer_boot_plan(
                rootfs, _boot_target_hints(cfg), _boot_declared_protocols(cfg))
            artifact_path = output_root / "auto-profile.json"
            trial_selection = run_boot_trial_candidates(
                rootfs, boot_plan,
                firmware_sha256=firmware_sha256,
                rehost_run_id=report["run_id"],
                brand=str(raw.get("input", {}).get("brand") or "unknown"),
                profile_artifact=artifact_path,
                output=work / "boot-trial")
            boot_plan_path = output_root / "boot-plan.json"
            boot_plan_path.write_text(
                json.dumps(boot_plan, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")
            (work / "boot-trial.json").write_text(
                json.dumps(trial_selection, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")
            if trial_selection.get("status") != "booted":
                raise RepairError(
                    "adaptation_required",
                    f"Automatic {backend} boot trial failed for every supported candidate")
            if cfg["firmware"].get("target"):
                _retarget_auto_profile(rootfs, artifact_path, cfg, boot_plan)
                run_boot_trial(artifact_path, rootfs, work / "module-boot-trial")
            generated_cfg = copy.deepcopy(cfg)
            generated_cfg["firmware"]["adapter"] = "auto:" + str(artifact_path)
            generated_profile = resolve_profile(generated_cfg["firmware"]["adapter"])
            generated_cfg["firmware"]["target"] = generated_profile.target
            generated_cfg["firmware"]["process_target"] = generated_profile.process_target
            profile = resolve_profile(generated_cfg["firmware"]["adapter"])
        else:
            artifact_path = None
            boot_plan_path = None
            boot_trial = None
            generated_cfg = cfg
        target_sha256, elf = _validate_target(rootfs, profile.target)
        if auto_onboarding and load_auto_profile(
                artifact_path, require_boot_trial=False)["target_sha256"] != target_sha256:
            raise RepairError("integrity_failed",
                              "Automatic profile target identity changed")
        case_path = _write_generated_case(
            generated_cfg, output_root, rootfs, raw_report, report["run_id"], backend)
        result = {
            "schema": INTAKE_SCHEMA,
            "status": "intake_ready",
            "source_firmware": {
                "sha256": firmware_sha256,
                "brand": raw.get("input", {}).get("brand"),
            },
            backend: {
                "triage_run": str(triage_run),
                "run_id": report["run_id"],
                "export": str(export_root),
                "rootfs_variant": "minimal",
                "official_returncode": report.get("execution", {}).get("returncode"),
            },
            "materialized_rootfs": {
                "path": str(rootfs),
                "origin": f"{backend}-rehost-export",
                "not_original_pristine_rootfs": True,
                **{key: value for key, value in materialized.items()
                   if key != "target_sha256"},
            },
            "target": {
                "path": profile.target,
                "sha256": target_sha256,
                "elf": elf,
                "architecture": profile.architecture,
            },
            "runtime": {
                "name": profile.runtime,
                "authoritative_verification": True,
                "architecture": profile.architecture,
                "protocol": cfg["firmware"].get(
                    "protocol", profile.protocol),
                "supported_protocols": list(profile.supported_protocols()),
                "capabilities": runtime_capability_report(
                    profile.runtime)["capabilities"],
            },
            "generated_case": str(case_path),
            "auto_profile": ({
                "artifact": str(artifact_path),
                "status": "verified",
                "boot_plan": str(boot_plan_path),
                "boot_trial": str(work / "boot-trial.json"),
            } if artifact_path is not None else None),
            "diagnostic_import": str(raw_report),
            "execution_policy": "rehost runtime files inventoried; no export scripts executed",
        }
        save_json(work / "intake-manifest.json", result)
        cleanup.pop_all()
        return result


def run_intake(cfg: dict, triage_run: Path | str,
               output_root: Path | str) -> dict:
    """Dispatch intake by the successful triage report backend."""
    report_path = Path(triage_run).resolve() / "report.json"
    report = _read_json(report_path, "Triage report")
    backend = report.get("backend")
    if backend == "firmae":
        return run_firmae_intake(cfg, triage_run, output_root)
    if backend in _REHOST_REPORT_SCHEMAS:
        return run_rehost_intake(cfg, triage_run, output_root)
    raise RepairError("preparation_failed",
                      f"Intake does not support backend {backend!r}")
