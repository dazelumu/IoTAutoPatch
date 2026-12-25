"""Schema, validation, and builder helpers for automatic device profiles."""
from __future__ import annotations

import copy
import json
import os
import re
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from ...arch.platforms import ARCHITECTURE_PLATFORMS, runtime_architectures
from ...errors import RepairError
from ...storage import sha as _sha256
from ..protocol import protocol_names
from .boot_plan_extensions import filter_writable_target_read_only_paths

BOOT_PLAN_SCHEMA = "candidate-boot-plan-v1"
AUTO_PROFILE_SCHEMA = "auto-device-profile-v1"
BOOT_TRIAL_SCHEMA = "boot-trial-v1"
SUPPORTED_ARCHITECTURES = set(ARCHITECTURE_PLATFORMS)
SUPPORTED_RUNTIMES = runtime_architectures()
SUPPORTED_PROTOCOLS = frozenset(protocol_names())
DEFAULT_FAULT_DEBUG_PORT = 12345
MAX_AUTO_CANDIDATES = 3


def by_path_target(boot_plan: dict, path: str) -> dict | None:
    """Find a target entry by its path in a boot plan, or return None."""
    for item in boot_plan.get("targets", []):
        if isinstance(item, dict) and item.get("path") == path:
            return item
    return None


def auto_profile_candidates(boot_plan: dict) -> list[dict]:
    """Return a bounded list of locally supported resident-daemon candidates."""
    if boot_plan.get("schema") != BOOT_PLAN_SCHEMA:
        raise RepairError("preparation_failed", "Unexpected boot-plan schema")
    targets = boot_plan.get("targets")
    if not isinstance(targets, list) or not targets:
        raise RepairError("adaptation_required",
                          "Automatic onboarding found no boot target")
    # A CGI that a resident daemon spawns per request is served through
    # that daemon's launch.  Attach the daemon candidate so the profile
    # builder can express the per-request lifecycle.
    by_path = {item.get("path"): item for item in targets if isinstance(item, dict)}
    for item in targets:
        if not isinstance(item, dict) or \
                (isinstance(item.get("launch"), dict) and item["launch"].get("argv")):
            continue
        daemon = by_path.get(item.get("served_by"))
        if isinstance(daemon, dict) and isinstance(daemon.get("launch"), dict) \
                and daemon["launch"].get("port") == 80:
            item["launch"] = copy.deepcopy(daemon["launch"])
            item["served_by_launch"] = daemon["path"]
    eligible = [
        item for item in targets
        if isinstance(item, dict)
        and item.get("architecture", {}).get("registered") is True
        and item.get("protocol_registered") is True
        and isinstance(item.get("launch"), dict)
        and isinstance(item["launch"].get("port"), int)
        and 1 <= item["launch"]["port"] <= 65535
    ]
    if not eligible:
        raise RepairError(
            "adaptation_required",
            "No static boot target is both registered MIPS32 and an HTTP daemon")
    eligible.sort(key=lambda item: (
        -float(item.get("confidence", 0.0)),
        str(item.get("path", "")),
    ))
    return eligible[:MAX_AUTO_CANDIDATES]


def build_auto_profile(rootfs: Path, boot_plan: dict, *,
                       firmware_sha256: str, rehost_run_id: str,
                       brand: str,
                       candidate: dict | None = None) -> dict:
    """Turn one static candidate into a draft profile without executing it."""
    eligible = auto_profile_candidates(boot_plan)
    if candidate is None:
        target = eligible[0]
    else:
        target = next((item for item in eligible
                       if isinstance(item, dict) and item.get("path") == candidate.get("path")),
                      None)
        if target is None:
            raise RepairError("adaptation_required",
                              "Candidate is not authorized for automatic boot trial")
    rootfs = Path(rootfs)
    target_path = rootfs / target["path"]
    if target_path.is_symlink() or not target_path.is_file():
        raise RepairError("adaptation_required",
                          "Selected automatic boot target is not a regular file")
    launch = target["launch"]
    protocol = target.get("protocol")
    if protocol not in SUPPORTED_PROTOCOLS:
        raise RepairError("protocol_unsupported",
                          f"Automatic onboarding cannot serve protocol {protocol!r}")
    architecture = target.get("architecture", {}).get("candidate")
    if architecture not in SUPPORTED_ARCHITECTURES:
        raise RepairError("unsupported_architecture",
                          f"Automatic onboarding cannot serve architecture {architecture!r}")
    served_by = target.get("served_by_launch")
    if served_by is not None:
        daemon = by_path_target(boot_plan, served_by)
        if daemon is None:
            raise RepairError("adaptation_required",
                              "Serving daemon candidate is missing")
        launch = daemon["launch"]
    ro_paths = filter_writable_target_read_only_paths(
        [str(item) for item in launch.get("read_only_paths", ())],
        target["path"],
        served_by,
    )
    profile = {
        "schema": AUTO_PROFILE_SCHEMA,
        "profile_name": f"auto/{brand}/{_sha256(target_path)[:12]}",
        "status": "draft",
        "brand": brand,
        "runtime": SUPPORTED_RUNTIMES[architecture],
        "architecture": architecture,
        "protocol": protocol,
        "protocols": (),
        "target": target["path"],
        "target_sha256": _sha256(target_path),
        "firmware_sha256": firmware_sha256,
        "rehost_run_id": rehost_run_id,
        "supervisor_template": "generic-resident-http-daemon",
        "supervisor_config": {
            "argv": [str(item) for item in launch.get("argv", ())],
            **({"process_target": served_by} if served_by else {}),
            **({"target_lifecycle": "per-request-cgi"} if served_by else {}),
            **({"cgi_target": "/" + target["path"]} if served_by else {}),
            **({"cwd": str(launch["cwd"])} if launch.get("cwd") else {}),
            "port": int(launch.get("port", 80)),
            **({"transport": str(launch["transport"])} if launch.get("transport") else {}),
            "readiness_path": str(launch.get("readiness_path", "/")),
            "readiness_statuses": [200, 301, 302, 307, 401, 403, 404],
            "fault_debug": False,
            "fault_debug_port": 0,
            **({"prestart": [str(item) for item in launch["prestart"]]}
               if launch.get("prestart") else {}),
            **({"prestart_args": {
                str(k): [str(arg) for arg in v]
                for k, v in launch["prestart_args"].items()}}
               if launch.get("prestart_args") else {}),
            **({"read_only_paths": ro_paths} if ro_paths else {}),
            **({"library_path": [str(item) for item in launch["library_path"]]}
               if launch.get("library_path") else {}),
            **({"nvram_shim": True} if launch.get("nvram_shim") else {}),
            **({"csman_shim": True} if launch.get("csman_shim") else {}),
            **({"sched_shim": True} if launch.get("sched_shim") else {}),
            **({"nor_shim": True} if launch.get("nor_shim") else {}),
            **({"ipv6_disable_shim": True} if launch.get("ipv6_disable_shim") else {}),
            **({"ppp_shim": True} if launch.get("ppp_shim") else {}),
            **({"client_mode": True} if launch.get("client_mode") else {}),
            **({"base_rootfs": str(launch["base_rootfs"])} if launch.get("base_rootfs") else {}),
            **({"runtime_config": launch["runtime_config"]}
               if launch.get("runtime_config") else {}),
            **({"runtime_state": [
                {"path": str(item["path"]), "content": str(item["content"])}
                for item in launch["runtime_state"]]}
               if launch.get("runtime_state") else {}),
            **({"runtime_symlinks": [
                {"link": str(item["link"]), "target": str(item["target"])}
                for item in launch["runtime_symlinks"]]}
               if launch.get("runtime_symlinks") else {}),
            **({"runtime_dirs": [str(item) for item in launch["runtime_dirs"]]}
               if launch.get("runtime_dirs") else {}),
            **({"vendor_service": copy.deepcopy(launch["vendor_service"])}
               if launch.get("vendor_service") else {}),
        },
        **({"process_target": served_by,
            "target_lifecycle": "per-request-cgi",
            "cgi_binding": {"kind": "per-request-cgi", "served_by": served_by}}
           if served_by else {}),
        "boot_plan": {
            "target_confidence": target.get("confidence"),
            "reasons": target.get("reasons", []),
            "launch_evidence": target.get("launch_evidence", []),
        },
        "verification": {
            "boot_trial": None,
            "ready_observed": False,
        },
    }
    validate_auto_profile(profile, require_boot_trial=False)
    return profile


def safe_profile_path(value: str) -> str:
    """Validate and normalize a relative POSIX path inside the firmware rootfs."""
    if (not isinstance(value, str) or not value or value.startswith("/")
            or "\\" in value or "\x00" in value):
        raise RepairError("preparation_failed", "Unsafe profile path")
    path = PurePosixPath(value)
    if any(part in {"", ".", ".."} for part in path.parts):
        raise RepairError("preparation_failed", "Unsafe profile path")
    return path.as_posix()


def safe_guest_paths(value: Any) -> bool:
    """Return whether *value* is a list of safe guest-absolute paths inside rootfs."""
    if not isinstance(value, list):
        return False
    for item in value:
        if not isinstance(item, str) or not item.startswith("/"):
            return False
        try:
            safe_profile_path(item[1:])
        except RepairError:
            return False
    return True


_safe_profile_path = safe_profile_path
_safe_guest_paths = safe_guest_paths


def validate_auto_profile(value: Any, *, require_boot_trial: bool = True) -> dict:
    """Check the profile schema and optionally require completed trial evidence."""
    if not isinstance(value, dict) or value.get("schema") != AUTO_PROFILE_SCHEMA:
        raise RepairError("preparation_failed", "Invalid automatic profile schema")
    required = (
        "profile_name", "brand", "runtime", "architecture", "protocol", "target",
        "target_sha256", "firmware_sha256", "rehost_run_id",
        "supervisor_template", "supervisor_config",
    )
    missing = [key for key in required if value.get(key) in (None, "", ())]
    if missing:
        raise RepairError("preparation_failed",
                          f"Automatic profile lacks fields: {missing}")
    if value["runtime"] != SUPPORTED_RUNTIMES.get(value["architecture"]):
        raise RepairError("unsupported_runtime",
                          "Automatic profile architecture/runtime mismatch")
    if value["architecture"] not in SUPPORTED_ARCHITECTURES:
        raise RepairError("unsupported_architecture",
                          f"Automatic profile architecture is unsupported: {value['architecture']}")
    if value["protocol"] not in SUPPORTED_PROTOCOLS:
        raise RepairError("protocol_unsupported",
                          f"Automatic profile protocol is unsupported: {value['protocol']}")
    extra_protocols = value.get("protocols", ())
    if not isinstance(extra_protocols, (list, tuple)) or any(
            not isinstance(item, str) or item not in SUPPORTED_PROTOCOLS
            for item in extra_protocols):
        raise RepairError("protocol_unsupported",
                          "Automatic profile lists an unsupported extra protocol")
    if value["supervisor_template"] != "generic-resident-http-daemon":
        raise RepairError("adaptation_required",
                          "Automatic profile requires an implemented supervisor template")
    config = value.get("supervisor_config")
    if not isinstance(config, dict):
        raise RepairError("preparation_failed", "Invalid supervisor configuration")
    argv = config.get("argv")
    if (not isinstance(argv, list) or not argv
            or not all(isinstance(item, str) and item and not item.startswith("..")
                       for item in argv)
            or not argv[0].startswith("/")):
        raise RepairError("preparation_failed", "Invalid daemon argv")
    target = safe_profile_path(value["target"])
    process_target = safe_profile_path(
        value.get("process_target", target))
    if argv[0] != "/" + process_target:
        raise RepairError("preparation_failed",
                          "Daemon argv[0] must select the process target")
    lifecycle = value.get("target_lifecycle", "resident-daemon")
    config_lifecycle = config.get("target_lifecycle", "resident-daemon")
    if lifecycle not in {"resident-daemon", "per-request-cgi"}:
        raise RepairError("preparation_failed", "Invalid target lifecycle")
    if config_lifecycle != lifecycle:
        raise RepairError("preparation_failed",
                          "Profile and supervisor lifecycle disagree")
    if lifecycle == "per-request-cgi":
        configured_cgi = config.get("cgi_target")
        if (not isinstance(configured_cgi, str) or not configured_cgi.startswith("/")):
            raise RepairError("preparation_failed", "CGI target must be a guest path")
        cgi_target = safe_profile_path(configured_cgi[1:])
        if cgi_target != target or target == process_target:
            raise RepairError("preparation_failed",
                              "CGI binding must patch a distinct served file")
        binding = value.get("cgi_binding")
        if (not isinstance(binding, dict)
                or binding.get("kind") != "per-request-cgi"
                or binding.get("served_by") != process_target):
            raise RepairError("preparation_failed",
                              "CGI binding does not name the resident daemon")
    if any(argument.startswith("/") and not safe_profile_path(argument[1:])
           for argument in argv[1:]):
        raise RepairError("preparation_failed",
                          "Daemon argument paths must stay inside the rootfs")
    cwd = config.get("cwd")
    if cwd is not None and (not isinstance(cwd, str) or not cwd.startswith("/")
                            or not safe_profile_path(cwd[1:])):
        raise RepairError("preparation_failed", "Invalid daemon working directory")
    readiness = config.get("readiness_path")
    rtsp_asterisk = value.get("protocol") == "rtsp-ascii-port554" and readiness == "*"
    if not isinstance(readiness, str) or (not rtsp_asterisk and not readiness.startswith("/")):
        raise RepairError("preparation_failed", "Invalid readiness path")
    if not rtsp_asterisk:
        parsed = urlsplit(readiness)
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or \
                any(part in {"", ".."} for part in PurePosixPath(parsed.path).parts[1:]):
            raise RepairError("preparation_failed", "Unsafe readiness path")
    transport = config.get("transport")
    if transport is not None and transport not in {"tcp", "udp"}:
        raise RepairError("preparation_failed", "Invalid daemon transport")
    if config.get("port") != 80:
        port = config.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise RepairError("preparation_failed", "Invalid automatic daemon port")
    prestart = config.get("prestart", [])
    if not isinstance(prestart, list) or not all(
            isinstance(item, str) and item.startswith("/")
            and safe_profile_path(item[1:])
            for item in prestart):
        raise RepairError("preparation_failed",
                          "Invalid prestart dependency paths")
    prestart_args = config.get("prestart_args", {})
    if (not isinstance(prestart_args, dict)
            or not set(prestart_args) <= set(prestart)):
        raise RepairError("preparation_failed",
                          "Invalid prestart_args configuration")
    for arg_prog, arg_list in prestart_args.items():
        if (not isinstance(arg_list, list) or not 1 <= len(arg_list) <= 16
                or not all(isinstance(arg, str) and 1 <= len(arg) <= 128
                           and "\x00" not in arg and "\r" not in arg
                           and "\n" not in arg
                           and (not arg.startswith("/") or safe_profile_path(arg[1:]))
                           for arg in arg_list)):
            raise RepairError(
                "preparation_failed",
                f"Invalid prestart_args entries for {arg_prog!r}")
    nvram_shim = config.get("nvram_shim", False)
    if not isinstance(nvram_shim, bool):
        raise RepairError("preparation_failed",
                          "Invalid nvram_shim configuration")
    csman_shim = config.get("csman_shim", False)
    if not isinstance(csman_shim, bool):
        raise RepairError("preparation_failed",
                          "Invalid csman_shim configuration")
    sched_shim = config.get("sched_shim", False)
    if not isinstance(sched_shim, bool):
        raise RepairError("preparation_failed",
                          "Invalid sched_shim configuration")
    nor_shim = config.get("nor_shim", False)
    if not isinstance(nor_shim, bool):
        raise RepairError("preparation_failed",
                          "Invalid nor_shim configuration")
    ipv6_disable_shim = config.get("ipv6_disable_shim", False)
    if not isinstance(ipv6_disable_shim, bool):
        raise RepairError("preparation_failed",
                          "Invalid ipv6_disable_shim configuration")
    ppp_shim = config.get("ppp_shim", False)
    if not isinstance(ppp_shim, bool):
        raise RepairError("preparation_failed",
                          "Invalid ppp_shim configuration")
    client_mode = config.get("client_mode", False)
    if not isinstance(client_mode, bool):
        raise RepairError("preparation_failed",
                          "Invalid client_mode configuration")
    base_rootfs = config.get("base_rootfs")
    if base_rootfs is not None and (not isinstance(base_rootfs, str) or not base_rootfs.strip()):
        raise RepairError("preparation_failed",
                          "Invalid base_rootfs configuration")
    fault_debug = config.get("fault_debug", True)
    if not isinstance(fault_debug, bool):
        raise RepairError("preparation_failed",
                          "Invalid fault_debug configuration")
    fault_debug_port = config.get("fault_debug_port", 0)
    if (type(fault_debug_port) is not int
            or not 0 <= fault_debug_port <= 65535):
        raise RepairError("preparation_failed",
                          "Invalid fault_debug_port configuration")
    read_only_paths = config.get("read_only_paths", [])
    if not safe_guest_paths(read_only_paths):
        raise RepairError("preparation_failed",
                          "Invalid read-only content paths")
    library_path = config.get("library_path", [])
    if not safe_guest_paths(library_path):
        raise RepairError("preparation_failed",
                          "Invalid guest library paths")
    runtime_config = config.get("runtime_config")
    if runtime_config not in (None, "lighttpd-minimal") and not isinstance(
            runtime_config, dict):
        raise RepairError("preparation_failed",
                          "Unsupported automatic runtime configuration")
    if isinstance(runtime_config, dict) and "vendor_config" in runtime_config:
        vendor = runtime_config["vendor_config"]
        if (not isinstance(vendor, str) or not vendor.startswith("/")
                or "\\" in vendor or "\x00" in vendor
                or any(part in {"", ".", ".."}
                       for part in vendor.strip("/").split("/"))):
            raise RepairError("preparation_failed",
                              "Unsafe vendor lighttpd configuration path")
    runtime_state = config.get("runtime_state", [])
    if not isinstance(runtime_state, list) or not all(
            isinstance(item, dict)
            and set(item) == {"path", "content"}
            and isinstance(item["path"], str)
            and isinstance(item["content"], str)
            for item in runtime_state):
        raise RepairError("preparation_failed",
                          "Automatic runtime state entries must be path/content objects")
    for item in runtime_state:
        safe_profile_path(item["path"])
    runtime_symlinks = config.get("runtime_symlinks", [])
    if not isinstance(runtime_symlinks, list):
        raise RepairError("preparation_failed",
                          "Automatic runtime symlinks must be a list")
    for item in runtime_symlinks:
        if not isinstance(item, dict) or set(item) != {"link", "target"}:
            raise RepairError("preparation_failed",
                              "Automatic runtime symlinks must be link/target objects")
        for side in ("link", "target"):
            link_side = item[side]
            if (not isinstance(link_side, str) or not link_side.startswith("/")
                    or "\\" in link_side or "\x00" in link_side):
                raise RepairError("preparation_failed",
                                  "Unsafe runtime symlink path")
            safe_profile_path(link_side[1:])
    vendor_service = config.get("vendor_service")
    if vendor_service is not None:
        vendor_keys = {
                "database", "default_value", "name", "start_script",
                "stop_script", "console_log"}
        if not isinstance(vendor_service, dict) or not vendor_keys <= set(vendor_service) \
                or set(vendor_service) - vendor_keys - {"prerequisites", "runtime_seed"}:
            raise RepairError("preparation_failed",
                              "Invalid vendor_service in automatic profile")
        if not isinstance(vendor_service["database"], dict) or set(
                vendor_service["database"]) != {
                "program", "argv", "root_name_file"}:
            raise RepairError("preparation_failed",
                              "Invalid vendor_service database")
        if (not isinstance(vendor_service["name"], str)
                or not re.fullmatch(r"[A-Za-z0-9_.-]+", vendor_service["name"])):
            raise RepairError("preparation_failed",
                              "Invalid vendor_service name")
        prerequisites = vendor_service.get("prerequisites", [])
        if not isinstance(prerequisites, list) or not all(
                isinstance(item, str)
                and re.fullmatch(r"[A-Za-z0-9_.-]+", item)
                for item in prerequisites):
            raise RepairError("preparation_failed", "Invalid vendor prerequisites")
        runtime_seed = vendor_service.get("runtime_seed")
        if runtime_seed is not None and not (
                isinstance(runtime_seed, dict)
                and set(runtime_seed) == {"interface", "phyinf", "address", "nodes"}
                and isinstance(runtime_seed["interface"], str)
                and isinstance(runtime_seed["phyinf"], str)
                and isinstance(runtime_seed["nodes"], list)
                and all(isinstance(node, dict) and set(node) == {"path", "value"}
                        and isinstance(node["path"], str)
                        and node["path"].startswith("/")
                        and isinstance(node["value"], str)
                        for node in runtime_seed["nodes"])):
            raise RepairError("preparation_failed", "Invalid vendor runtime seed")
        paths = [vendor_service[key] for key in (
            "default_value", "start_script", "stop_script", "console_log")]
        paths += [vendor_service["database"][key] for key in (
            "program", "root_name_file")]
        paths += [item for item in vendor_service["database"]["argv"]
                  if isinstance(item, str) and item.startswith("/")]
        for vendor_path in paths:
            if not isinstance(vendor_path, str) or not vendor_path.startswith("/"):
                raise RepairError("preparation_failed",
                                  "Unsafe vendor_service path")
            safe_profile_path(vendor_path[1:])
    runtime_dirs = config.get("runtime_dirs", [])
    if not isinstance(runtime_dirs, list):
        raise RepairError("preparation_failed",
                          "Automatic runtime directories must be a list")
    for item in runtime_dirs:
        if not isinstance(item, str) or not item.startswith("/"):
            raise RepairError("preparation_failed",
                              "Unsafe runtime directory path")
        safe_profile_path(item[1:])
    statuses = config.get("readiness_statuses")
    if (not isinstance(statuses, list) or not statuses
            or not all(type(item) is int and 100 <= item <= 599 for item in statuses)):
        raise RepairError("preparation_failed", "Invalid readiness statuses")
    if require_boot_trial:
        verification = value.get("verification")
        if not isinstance(verification, dict) or verification.get("ready_observed") is not True:
            raise RepairError("preparation_failed",
                              "Automatic profile has no verified boot trial")
    return value


def load_auto_profile(path: Path | str, *,
                      require_boot_trial: bool = True) -> dict:
    """Read and validate a saved profile, honoring the trial requirement."""
    path = Path(path)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RepairError("preparation_failed",
                          f"Cannot read automatic profile: {path}") from exc
    return validate_auto_profile(value, require_boot_trial=require_boot_trial)


def save_auto_profile(profile: dict, path: Path) -> Path:
    """Persist the profile and return the destination path."""
    validate_auto_profile(profile, require_boot_trial=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(profile, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)
    return path


def mark_boot_trial(profile: dict, trial: dict) -> dict:
    """Attach the trial result and validate the resulting profile."""
    if trial.get("schema") != BOOT_TRIAL_SCHEMA or trial.get("status") != "booted":
        raise RepairError("adaptation_required",
                          "Automatic profile boot trial did not succeed")
    profile = json.loads(json.dumps(profile))
    profile["status"] = "verified"
    profile["verification"] = {
        "boot_trial": trial,
        "ready_observed": True,
    }
    return validate_auto_profile(profile, require_boot_trial=True)
