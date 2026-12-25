"""Firmware-mode configuration schema, validation and doctor checks.

Config parsing owns types, paths and mode constraints only. Environment
checks (tools, rehost support) belong to firmware_doctor, never here.
"""
from __future__ import annotations

from pathlib import Path

from ..arch.platforms import (ARCHITECTURE_PLATFORMS, ELF_MACHINE_NAMES,
                              classify_elf_identity,
                              platform as architecture_platform)
from ..credentials import model_secret
from ..errors import RepairError
from ..storage import sha as _file_sha256
from .protocol import (HTTP_ASCII_GET_HEAD_PORT80,
                       HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80, protocol_names)
from .profiles.registry import resolve_profile
from .reporting import software_lineage
from .scope_diagnosis import diagnose_firmware_boundary

CHECK_LIMIT = 100
CURRENT_PROTOCOL = HTTP_ASCII_GET_HEAD_PORT80


def _validate_text_policy(policy: object) -> None:
    import re
    if not isinstance(policy, dict) or set(policy) - {"must_not_match", "must_match"}:
        raise RepairError(
            "preparation_failed",
            "firmware.text_policy must be a mapping with must_not_match and optional must_match")
    forbidden = policy.get("must_not_match")
    required = policy.get("must_match", [])
    if (not isinstance(forbidden, list) or not forbidden
            or not all(isinstance(p, str) and p for p in forbidden)):
        raise RepairError(
            "preparation_failed",
            "firmware.text_policy.must_not_match must be a nonempty list of regex strings")
    if (not isinstance(required, list)
            or not all(isinstance(p, str) and p for p in required)):
        raise RepairError(
            "preparation_failed",
            "firmware.text_policy.must_match must be a list of regex strings")
    for pat in [*forbidden, *required]:
        try:
            re.compile(pat)
        except re.error as exc:
            raise RepairError(
                "preparation_failed",
                f"Invalid regex in firmware.text_policy ({pat!r}): {exc}") from exc


def validate_firmware_config(cfg: dict, config_path: Path) -> None:
    """Validate the firmware section after generic defaults are merged."""
    fw = cfg["firmware"]
    if not fw["mode"]:
        return
    target_kind = fw.get("target_kind", "elf")
    if target_kind not in {"elf", "text_file"}:
        raise RepairError("preparation_failed", "firmware.target_kind must be 'elf' or 'text_file'")
    for key in ("rootfs", "adapter", "target"):
        value = fw[key]
        if not isinstance(value, str) or not value.strip():
            raise RepairError("preparation_failed", f"firmware.{key} is required in firmware mode")
    text_policy_mode = target_kind == "text_file" and fw["adapter"] == "text-policy"
    profile = None
    if not text_policy_mode:
        try:
            profile = resolve_profile(fw["adapter"])
        except (ValueError, RepairError) as exc:
            raise RepairError("preparation_failed", str(exc)) from exc
    rootfs = Path(fw["rootfs"])
    if not rootfs.is_dir():
        raise RepairError("preparation_failed", f"firmware.rootfs is not a directory: {rootfs}")
    output = Path(cfg["output"]["directory"])
    if output == rootfs or output in rootfs.parents or rootfs in output.parents:
        raise RepairError("preparation_failed",
                          "firmware.rootfs and output.directory must not contain "
                          "each other; run results must not mutate the source rootfs")
    base_rootfs_raw = fw.get("base_rootfs")
    if base_rootfs_raw is not None:
        if not isinstance(base_rootfs_raw, str) or not base_rootfs_raw.strip():
            raise RepairError("preparation_failed", "firmware.base_rootfs must be a directory path when set")
        base_rootfs = Path(base_rootfs_raw)
        if not base_rootfs.is_dir():
            raise RepairError("preparation_failed", f"firmware.base_rootfs is not a directory: {base_rootfs}")
        if output == base_rootfs or output in base_rootfs.parents or base_rootfs in output.parents:
            raise RepairError("preparation_failed", "firmware.base_rootfs and output.directory must not contain each other")
    target = fw["target"]
    if target.startswith("/") or ".." in Path(target).parts or not (rootfs / target).is_file():
        raise RepairError("preparation_failed",
                          "firmware.target must be a rootfs-relative path to an existing file")
    if target_kind == "elf" and profile is not None and target != profile.target:
        raise RepairError("preparation_failed",
                          f"The {profile.name} profile requires "
                          f"firmware.target={profile.target}")
    target_path = rootfs / target
    components = [target_path, *target_path.parents]
    if any(path.is_symlink() for path in components if path != rootfs
           and rootfs in path.parents) or not target_path.resolve().is_relative_to(rootfs.resolve()):
        raise RepairError("preparation_failed",
                          "firmware.target must be a regular file inside the rootfs, "
                          "not a symbolic link")
    if target_kind == "text_file":
        if target_path.stat().st_size > 512 * 1024:
            raise RepairError("preparation_failed",
                              "firmware.target text file exceeds 512 KiB limit")
    if text_policy_mode:
        _validate_text_policy(fw.get("text_policy"))
        if cfg["project"]["path"] is not None:
            raise RepairError("preparation_failed",
                              "firmware.mode excludes project.path; the rehosted firmware is the target")
        poc_raw = cfg["poc"]["path"]
        if poc_raw is not None and not Path(poc_raw).is_file():
            raise RepairError("preparation_failed",
                              f"firmware.mode poc.path must be an existing file: {poc_raw}")
        return
    if fw.get("text_policy") is not None:
        raise RepairError("preparation_failed",
                          "firmware.text_policy requires target_kind=text_file and adapter=text-policy")
    process_target = fw.get("process_target")
    if process_target is not None:
        if (not isinstance(process_target, str) or process_target.startswith("/")
                or ".." in Path(process_target).parts
                or not (rootfs / process_target).is_file()):
            raise RepairError("preparation_failed",
                              "firmware.process_target must be a rootfs-relative "
                              "path to an existing file")
        if profile.process_target and process_target != profile.process_target:
            raise RepairError("preparation_failed",
                              f"The {profile.name} profile process target is "
                              f"{profile.process_target}")
    configured_protocol = fw.get("protocol", CURRENT_PROTOCOL)
    if configured_protocol not in protocol_names():
        raise RepairError("protocol_unsupported",
                          f"Unsupported firmware.protocol: {configured_protocol}")
    if configured_protocol not in profile.supported_protocols():
        raise RepairError(
            "protocol_unsupported",
            f"The {profile.name} profile does not support protocol "
            f"{configured_protocol}")
    validate_checks(fw.get("checks"), configured_protocol,
                    supported_protocols=profile.supported_protocols(),
                    allow_empty=True)
    runtime_state = fw.get("runtime_state", [])
    if not isinstance(runtime_state, list) or not all(
            isinstance(item, dict) and set(item) == {"path", "content"}
            and isinstance(item["path"], str) and isinstance(item["content"], str)
            for item in runtime_state):
        raise RepairError("preparation_failed",
                          "firmware.runtime_state entries must contain path/content text")
    for item in runtime_state:
        state_path = item["path"]
        if state_path.startswith("/") or ".." in Path(state_path).parts:
            raise RepairError("preparation_failed",
                              "firmware.runtime_state paths must stay inside the rootfs")
    if cfg["project"]["path"] is not None:
        raise RepairError("preparation_failed",
                          "firmware.mode excludes project.path; the rehosted firmware is the target")
    poc = Path(cfg["poc"]["path"]) if cfg["poc"]["path"] is not None else None
    if poc is None:
        raise RepairError("preparation_failed",
                          "firmware.mode requires poc.path (the original PoC script, analyzed read-only)")
    if not poc.is_file():
        raise RepairError("preparation_failed",
                          f"firmware.mode poc.path must be an existing file: {poc}")


def validate_checks(checks, protocol: str = CURRENT_PROTOCOL,
                    supported_protocols: tuple[str, ...] | None = None,
                    *, allow_empty: bool = False) -> None:
    """Validate fixed functional acceptance checks (empty allowed only when controller auto-records)."""
    from .protocol import protocol_driver

    min_checks = 0 if allow_empty else 1
    if not isinstance(checks, list) or not min_checks <= len(checks) <= CHECK_LIMIT:
        raise RepairError("preparation_failed",
                          f"firmware.checks must contain {min_checks}..{CHECK_LIMIT} fixed checks")
    if supported_protocols is not None and protocol not in supported_protocols:
        raise RepairError("protocol_unsupported",
                          f"The selected profile does not support {protocol}")
    if not checks:
        return
    for check in checks:
        if not isinstance(check, dict) or set(check) - {
                "protocol", "request", "steps", "statuses", "contains"}:
            raise RepairError("preparation_failed", "Invalid fixed check fields")
        check_protocol = check.get("protocol", protocol)
        if check_protocol not in protocol_names():
            raise RepairError("protocol_unsupported",
                              f"Unsupported fixed-check protocol: {check_protocol}")
        if (supported_protocols is not None
                and check_protocol not in supported_protocols):
            raise RepairError(
                "protocol_unsupported",
                f"Fixed check protocol {check_protocol} is not supported by "
                "the selected profile")
        if ("request" in check) == ("steps" in check):
            raise RepairError("preparation_failed",
                              "Fixed check requires exactly one of request or steps")
        request = check.get("request")
        driver = protocol_driver(check_protocol)
        if request is not None:
            if not isinstance(request, dict):
                raise RepairError("preparation_failed",
                                  "Fixed check requires a request object")
            driver.validate_request(request)
        else:
            from .http_multi_step import validate_steps
            validate_steps(check.get("steps"), protocol=check_protocol)
        statuses = check.get("statuses")
        if not isinstance(statuses, list) or not statuses or \
                not all(type(code) is int and 100 <= code <= 599 for code in statuses):
            raise RepairError("preparation_failed", "Fixed check requires expected HTTP statuses")
        if not isinstance(check.get("contains", ""), str):
            raise RepairError("preparation_failed", "Fixed check contains must be text")


_validate_checks = validate_checks


def architecture_facts(target: Path) -> dict:
    """Read only the neutral ELF identity needed by the capability gate."""
    try:
        with target.open("rb") as stream:
            data = stream.read(64)
    except OSError as exc:
        return {"candidate": None, "elf": {},
                "reason": f"cannot read target: {exc}"}
    if len(data) < 40 or data[:4] != b"\x7fELF":
        return {"candidate": None, "elf": {},
                "reason": "target is not a readable ELF image"}
    elf_class = {1: "ELF32", 2: "ELF64"}.get(data[4])
    endianness = {1: "little", 2: "big"}.get(data[5])
    if elf_class is None or endianness is None:
        return {"candidate": None,
                "elf": {"class_code": data[4], "data_code": data[5]},
                "reason": "target has an unsupported ELF identity encoding"}
    machine_code = int.from_bytes(data[18:20], "big" if endianness == "big"
                                  else "little")
    machine = ELF_MACHINE_NAMES.get(machine_code, str(machine_code))
    flags_offset = 36 if elf_class == "ELF32" else 48
    if len(data) < flags_offset + 4:
        return {"candidate": None,
                "elf": {"class": elf_class, "endianness": endianness,
                        "machine": machine},
                "reason": "target has a truncated ELF header"}
    e_flags = int.from_bytes(data[flags_offset:flags_offset + 4],
                             "big" if endianness == "big" else "little")
    classified = classify_elf_identity(
        elf_class=elf_class, endianness=endianness,
        machine_code=machine_code, e_flags=e_flags)
    candidate = classified["candidate"]
    abi = classified["abi"]
    micromips = classified["micromips"]
    reason = classified["family_reason"]
    return {"candidate": candidate,
            "elf": {"class": elf_class, "endianness": endianness,
                    "machine": machine, "machine_code": machine_code,
                    "abi": abi, "e_flags": e_flags, "micromips": micromips},
            "reason": None if candidate is not None else (
                reason if reason is not None else
                f"unregistered ELF identity {elf_class}/{endianness}/{machine}")}


_architecture_facts = architecture_facts


def _protocol_support(fw: dict,
                      supported_protocols: tuple[str, ...] | None = None) -> dict:
    from .protocol import protocol_driver
    from .http_multi_step import validate_steps

    selected = fw.get("protocol", CURRENT_PROTOCOL)
    configured_checks = fw.get("checks")
    if not isinstance(configured_checks, list):
        return {"supported": False,
                "reason": "firmware.checks must be a list"}
    if not configured_checks:
        if selected not in protocol_names() or (
                supported_protocols is not None
                and selected not in supported_protocols):
            return {"supported": False,
                    "reason": f"protocol {selected} is not supported by the selected profile"}
        return {"supported": True, "validated_checks": 0,
                "checks_mode": "controller_auto"}
    invalid = []
    try:
        for index, check in enumerate(configured_checks):
            # Each check may name another registered protocol (for example a
            # plain GET liveness check beside an HNAP repair case); dispatch
            # on that protocol instead of the case-level default.
            check_protocol = (check.get("protocol", selected)
                              if isinstance(check, dict) else selected)
            if (supported_protocols is not None
                    and check_protocol not in supported_protocols):
                invalid.append({
                    "check": index,
                    "error": f"fixed check protocol {check_protocol} is not "
                             "supported by the selected profile"})
                continue
            request = check.get("request") if isinstance(check, dict) else None
            try:
                driver = protocol_driver(check_protocol)
                if request is not None:
                    driver.validate_request(request)
                else:
                    validate_steps(check.get("steps"), protocol=check_protocol)
            except RepairError as exc:
                invalid.append({"check": index, "error": str(exc)[:300]})
    except (TypeError, ValueError) as exc:
        return {"supported": False, "reason": f"invalid checks: {exc}"}
    if invalid:
        return {"supported": False, "invalid_checks": invalid,
                "reason": "one or more requests exceed the registered protocol capability"}
    return {"supported": True, "validated_checks": len(configured_checks)}


def _capability_diagnosis(fw: dict, target: Path, *,
                          target_elf_valid: bool) -> dict:
    """Compose registry facts without changing the DIR-825 execution path."""
    try:
        from ..arch.registry import architecture_names
    except (ImportError, OSError):
        architecture_names = lambda: tuple(ARCHITECTURE_PLATFORMS)
    from .protocol import protocol_names
    from .runtime import (capability_report, is_authoritative,
                          runtime_names, supports_architecture,
                          supports_protocol)

    runtimes = []
    for name in runtime_names():
        report = capability_report(name)
        runtimes.append({
            "runtime": name,
            "authoritative_verification": is_authoritative(name),
            "supported_architectures": report["supported_architectures"],
            "supported_protocols": report["supported_protocols"],
        })

    profile = resolve_profile(fw["adapter"])
    selected_runtime = profile.runtime
    architecture = architecture_facts(target)
    selected_architecture = (architecture["candidate"]
                             if target_elf_valid
                             and architecture["candidate"] is not None else None)
    protocol = _protocol_support(fw, profile.supported_protocols())
    registered_architectures = tuple(architecture_names())
    registered_protocols = tuple(protocol_names())

    runtime_registered = selected_runtime in runtime_names()
    runtime_architecture = bool(
        runtime_registered and supports_architecture(selected_runtime,
                                                     selected_architecture))
    runtime_protocol = bool(
        runtime_registered and supports_protocol(
            selected_runtime, fw.get("protocol", CURRENT_PROTOCOL)))
    architecture_registered = selected_architecture in registered_architectures
    protocol_registered = fw.get("protocol", CURRENT_PROTOCOL) in registered_protocols
    profile_protocol_supported = fw.get("protocol", CURRENT_PROTOCOL) in profile.supported_protocols()
    selected_protocol_supported = bool(
        protocol_registered
        and protocol.get("supported", False)
        and runtime_protocol)

    unsupported = []
    if not runtime_registered:
        unsupported.append("runtime")
    if not (architecture_registered and runtime_architecture):
        unsupported.append("architecture")
    if not (selected_protocol_supported and profile_protocol_supported):
        unsupported.append("protocol")

    runtime_view = {
        "selected": selected_runtime,
        "registered": runtime_registered,
        "supports_architecture": runtime_architecture,
        "supports_protocol": runtime_protocol,
        "authoritative_verification": (
            is_authoritative(selected_runtime) if runtime_registered else False),
    }
    if not runtime_registered:
        runtime_view["reason"] = (
            f"adapter {fw['adapter']!r} is not bound to a registered runtime")
    architecture_view = {
        "selected": selected_architecture,
        "detected": architecture["elf"],
        "registered": architecture_registered,
        "runtime_supported": runtime_architecture,
        "supported": architecture_registered and runtime_architecture,
    }
    if not target_elf_valid:
        reasons = ["target ELF validation failed"]
        if architecture["reason"]:
            reasons.append(architecture["reason"])
        architecture_view["reason"] = "; ".join(reasons)
    elif architecture["reason"]:
        architecture_view["reason"] = architecture["reason"]
    protocol_view = {
        "selected": fw.get("protocol", CURRENT_PROTOCOL),
        "profile_supported": fw.get("protocol", CURRENT_PROTOCOL)
        in profile.supported_protocols(),
        "registered": protocol_registered,
        "runtime_supported": runtime_protocol,
        **protocol,
    }
    supported = not unsupported
    return {
        "registered_runtimes": runtimes,
        "registered_architectures": list(registered_architectures),
        "registered_protocols": list(registered_protocols),
        "case": {
            "runtime": runtime_view,
            "architecture": architecture_view,
            "protocol": protocol_view,
            "status": "supported" if supported else "unsupported",
            "unsupported": unsupported,
        },
        "note": ("Capability support is a repair prerequisite, not a repair "
                 "or verification result."),
    }


def firmware_doctor(cfg: dict) -> dict:
    """Firmware-mode readiness: WSL tools, materials and adapter support.

    Reports facts; never mutates state. A not_ready result must stop run.
    """
    import platform
    import shutil
    import subprocess
    import sys

    from ..execution import child_env

    checks: dict = {"platform": platform.platform(),
                    "linux": sys.platform.startswith("linux"),
                    "model": cfg["model"]["name"],
                    "firmware": {}}
    status = "ready"
    checks["software_lineage"] = software_lineage()
    if checks["software_lineage"]["source_mode"] != "installed":
        checks["loaded_module_outside_install_directory"] = True
        status = "not_ready"
    if not checks["linux"]:
        checks["firmware"]["linux"] = False
        status = "not_ready"
    fw = cfg["firmware"]
    target_kind = fw.get("target_kind", "elf")
    rootfs = Path(fw["rootfs"])
    if target_kind == "text_file" and fw["adapter"] == "text-policy":
        target_path = rootfs / fw["target"]
        checks["firmware"].update({
            "adapter": "text-policy",
            "target_kind": "text_file",
            "rootfs": str(rootfs),
            "rootfs_present": rootfs.is_dir(),
            "target": fw["target"],
            "target_present": target_path.is_file(),
            "target_text_valid": False,
        })
        if target_path.is_file():
            try:
                _validate_text_policy(fw.get("text_policy"))
                target_path.read_text(encoding="utf-8", errors="strict")
                checks["firmware"]["target_text_valid"] = True
            except (OSError, UnicodeDecodeError, RepairError) as exc:
                checks["firmware"]["target_text_error"] = str(exc)[:500]
                status = "not_ready"
        else:
            status = "not_ready"
        key_present = bool(model_secret(cfg))
        checks["api_key_present"] = key_present
        if not key_present:
            checks["missing"] = checks.get("missing", []) + ["model credential (api_key or api_key_env)"]
            status = "not_ready"
        checks["status"] = status
        return checks
    try:
        profile = resolve_profile(fw["adapter"])
    except (ValueError, RepairError) as exc:
        raise RepairError("preparation_failed", str(exc)) from exc
    exec_rel = profile.target if target_kind == "text_file" else fw["target"]
    checks["firmware"].update({
        "adapter": fw["adapter"],
        "target_kind": target_kind,
        "profile": profile.name,
        "profile_source": profile.source,
        "supervisor_module": profile.supervisor_module,
        "supervisor_import": False,
        "rootfs": str(rootfs),
        "rootfs_present": rootfs.is_dir(),
        "target": fw["target"],
        "process_target": fw.get("process_target"),
        "target_present": (rootfs / fw["target"]).is_file(),
        "target_elf_valid": False,
    })
    try:
        import importlib
        if profile.source == "auto":
            from .profiles.auto_profile import load_auto_profile
            artifact = load_auto_profile(profile.profile_artifact)
            if artifact["target"] != exec_rel or \
                    artifact["target_sha256"] != _file_sha256(rootfs / exec_rel):
                raise ValueError("automatic profile target mismatch")
            if (artifact.get("process_target") or artifact["target"]) != (
                    fw.get("process_target") or exec_rel):
                raise ValueError("automatic profile process-target mismatch")
            if "process_target_sha256" in artifact and artifact[
                    "process_target_sha256"] != _file_sha256(
                        rootfs / (fw.get("process_target") or exec_rel)):
                raise ValueError("automatic profile process-target identity mismatch")
        importlib.import_module(profile.supervisor_module)
        checks["firmware"]["supervisor_import"] = True
    except (ImportError, AttributeError, TypeError, ValueError) as exc:
        checks["firmware"]["supervisor_import_error"] = str(exc)[:500]
        status = "not_ready"
    if not checks["firmware"]["rootfs_present"] or not checks["firmware"]["target_present"]:
        status = "not_ready"
    else:
        try:
            from .runtimes.native_proot_mips32be.loader import executable_mappings
            executable_mappings(rootfs / exec_rel)
            if fw.get("process_target"):
                executable_mappings(rootfs / fw["process_target"])
            checks["firmware"]["target_elf_valid"] = True
        except (OSError, RuntimeError, ValueError) as exc:
            checks["firmware"]["target_elf_valid"] = False
            checks["firmware"]["target_elf_error"] = str(exc)[:500]
            status = "not_ready"
    checks["capabilities"] = _capability_diagnosis(
        fw, rootfs / exec_rel,
        target_elf_valid=checks["firmware"]["target_elf_valid"])
    if checks["capabilities"]["case"]["status"] != "supported":
        status = "not_ready"
    poc_raw = cfg.get("poc", {}).get("path")
    base_raw = fw.get("base_rootfs")
    checks["boundary"] = diagnose_firmware_boundary(
        rootfs,
        fw["target"],
        target_kind=target_kind,
        base_rootfs=Path(base_raw) if isinstance(base_raw, str) and base_raw else None,
        poc_path=Path(poc_raw) if isinstance(poc_raw, str) and poc_raw else None,
    )
    if not checks["boundary"]["supported"]:
        status = "not_ready"
    arch_platform = architecture_platform(profile.architecture)
    required_qemu = arch_platform.qemu_user
    required_tools = (
        (required_qemu, "proot", "unshare", "ip")
        if target_kind == "text_file"
        else (required_qemu, "proot", "unshare", "ip", "clang", "llvm-objdump")
    )
    tools = {name: shutil.which(name) for name in required_tools}
    checks["tools"] = tools
    if not all(tools.values()):
        checks["missing_tools"] = [name for name, path in tools.items() if not path]
        status = "not_ready"
    # The architecture cross target is required for ELF binary candidate generation.
    if target_kind == "elf" and tools.get("clang"):
        try:
            probe = subprocess.run([tools["clang"], "--print-targets"], capture_output=True,
                                   text=True, timeout=10, env=child_env(cfg["model"]["api_key_env"], sanitizer=False))
            checks["clang_backend"] = (
                probe.returncode == 0
                and arch_platform.clang_backend in probe.stdout.lower()
            )
        except (OSError, subprocess.TimeoutExpired):
            checks["clang_backend"] = False
        if arch_platform.clang_backend == "mips":
            checks["mips_backend"] = checks["clang_backend"]
        if not checks.get("clang_backend"):
            status = "not_ready"
    if checks["linux"] and tools["unshare"]:
        try:
            probe = subprocess.run([
                tools["unshare"], "--user", "--map-root-user", "--net",
                "--pid", "--fork", "--mount-proc", "true"],
                capture_output=True, text=True, timeout=10,
                env=child_env(cfg["model"]["api_key_env"], sanitizer=False))
            checks["unshare_namespaces"] = probe.returncode == 0
            if probe.returncode != 0:
                checks["unshare_error"] = (probe.stderr or probe.stdout)[-500:]
        except (OSError, subprocess.TimeoutExpired) as exc:
            checks["unshare_namespaces"] = False
            checks["unshare_error"] = str(exc)[:500]
        if not checks["unshare_namespaces"]:
            status = "not_ready"
    key_present = bool(model_secret(cfg))
    checks["api_key_present"] = key_present
    if not key_present:
        checks["missing"] = checks.get("missing", []) + ["model credential (api_key or api_key_env)"]
        status = "not_ready"
    checks["status"] = status
    return checks
