"""Data-only automatic device-profile generation and verification.

The controller creates a profile artifact from static boot evidence.  A draft
is never authoritative; ``verify_boot_trial`` must observe the isolated
resident daemon before the artifact can be consumed by doctor/repair.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
from pathlib import Path

from ...errors import RepairError
from ...storage import sha as _sha256
from ..protocol import (
    HTTP_ASCII_SOAP_MULTI_PORT,
    RTSP_ASCII_PORT554,
    UDP_DHCP_PORT67,
    UDP_L2TP_PORT1701,
    UDP_NETBIOS_PORT137,
    UDP_SNMP_V2C_GET_PORT161,
)
from .env_synthesis import (
    synthesize_boot_failure_recovery,
    synthesize_preboot_profile_env,
)
from .auto_profile_schema import (
    AUTO_PROFILE_SCHEMA,
    BOOT_PLAN_SCHEMA,
    BOOT_TRIAL_SCHEMA,
    DEFAULT_FAULT_DEBUG_PORT,
    MAX_AUTO_CANDIDATES,
    SUPPORTED_ARCHITECTURES,
    SUPPORTED_PROTOCOLS,
    SUPPORTED_RUNTIMES,
    auto_profile_candidates,
    build_auto_profile,
    by_path_target,
    load_auto_profile,
    mark_boot_trial,
    safe_guest_paths,
    safe_profile_path,
    save_auto_profile,
    validate_auto_profile,
)

_safe_profile_path = safe_profile_path
_safe_guest_paths = safe_guest_paths


def _collect_trial_diagnostics(session_dir: Path, error: BaseException) -> str:
    chunks = [str(error)]
    for log_name in ("supervisor.log", "target.stderr", "target.stdout", "boot.log"):
        log_path = session_dir / log_name
        if log_path.is_file():
            try:
                chunks.append(log_path.read_text(encoding="utf-8", errors="replace")[-8192:])
            except OSError:
                pass
    return "\n".join(chunks)


def _readiness_request_for_protocol(profile: dict, readiness_path: str, readiness_port: int) -> dict:
    protocol = profile["protocol"]
    if protocol == HTTP_ASCII_SOAP_MULTI_PORT:
        return {
            "method": "POST", "path": readiness_path, "port": readiness_port,
            "soap_action": '"urn:schemas-upnp-org:device:InternetGatewayDevice:1#Readiness"',
            "xml_body": '<?xml version="1.0"?><readiness/>',
        }
    if protocol == RTSP_ASCII_PORT554:
        return {"method": "OPTIONS", "path": readiness_path or "*", "port": readiness_port}
    if protocol == UDP_SNMP_V2C_GET_PORT161:
        return {"method": "GET", "oids": ["1.3.6.1.2.1.1.1.0"], "port": readiness_port}
    if protocol == UDP_DHCP_PORT67:
        return {"method": "INFORM", "port": readiness_port}
    if protocol == UDP_L2TP_PORT1701:
        return {"method": "HELLO", "port": readiness_port}
    if protocol == UDP_NETBIOS_PORT137:
        return {"method": "QUERY", "name": "ROUTER", "port": readiness_port}
    return {"method": "GET", "path": readiness_path}


def _execute_boot_trial_attempt(
    artifact: Path,
    profile: dict,
    rootfs: Path,
    output: Path,
    *,
    timeout: float,
    readiness_request: dict | None,
) -> tuple[dict, str]:
    from ..rehost import SessionControl, SessionSupervisor

    session = output / "session"
    actual_session = _session_launch_dir(session)
    started = time.time()
    launcher = None
    try:
        launcher = SessionSupervisor(rootfs, actual_session, adapter="auto:" + str(artifact))
        launcher.start(deadline=time.monotonic() + timeout)
        control = SessionControl(actual_session, timeout=max(5.0, timeout / 5))
        readiness_path = profile["supervisor_config"]["readiness_path"]
        readiness_port = int(profile["supervisor_config"].get("port") or 80)
        report_path = actual_session / "report.json"
        try:
            session_report = json.loads(report_path.read_text(encoding="utf-8"))
            readiness_path = session_report.get("readiness_path", readiness_path)
            if isinstance(session_report.get("readiness_port"), int):
                readiness_port = session_report["readiness_port"]
        except (OSError, json.JSONDecodeError):
            pass
        request = (
            readiness_request
            if readiness_request is not None
            else _readiness_request_for_protocol(profile, readiness_path, readiness_port)
        )
        delivery = control.deliver(request, timeout=max(5.0, timeout / 10), protocol=profile["protocol"])
        if not delivery.get("http_complete"):
            (output / "failed-delivery.json").write_text(
                json.dumps(delivery, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            raise RepairError("adaptation_required", "Automatic daemon did not return complete response")
        target = control.current_target()
        trial = {
            "schema": BOOT_TRIAL_SCHEMA,
            "status": "booted",
            "started_at": started,
            "duration_seconds": time.time() - started,
            "readiness": delivery,
            "target": target,
            "profile_artifact": str(artifact),
        }
        verified = mark_boot_trial(profile, trial)
        save_auto_profile(verified, artifact)
        return trial, ""
    except (RepairError, OSError) as exc:
        diag = _collect_trial_diagnostics(actual_session, exc)
        raise exc.__class__(*(exc.args)) if isinstance(exc, OSError) else RepairError(
            exc.status, f"{exc}",
        ) from None
    finally:
        if launcher is not None:
            launcher.stop()
        _restore_boot_trial_session(actual_session, session)


def run_boot_trial(profile_artifact: Path | str, rootfs: Path | str,
                   output: Path | str, *, timeout: float = 150.0,
                   readiness_request: dict | None = None) -> dict:
    """Start a generic daemon session and record bounded readiness evidence.

    Pre-populates static DT_NEEDED library paths and seed overlays without
    mutating source rootfs, and retries once when initial failure diagnostics
    identify recoverable missing files or directories.
    """
    artifact = Path(profile_artifact).resolve()
    rootfs_path = Path(rootfs)
    profile = load_auto_profile(artifact, require_boot_trial=False)
    if profile["target_sha256"] != _sha256(rootfs_path / profile["target"]):
        raise RepairError("integrity_failed",
                          "Rootfs target no longer matches automatic profile")
    profile = synthesize_preboot_profile_env(rootfs_path, profile)
    save_auto_profile(profile, artifact)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    try:
        trial, _ = _execute_boot_trial_attempt(
            artifact, profile, rootfs_path, output,
            timeout=timeout, readiness_request=readiness_request,
        )
        return trial
    except (RepairError, OSError) as first_exc:
        diag = _collect_trial_diagnostics(output / "session", first_exc)
        recovered_profile, actions = synthesize_boot_failure_recovery(
            rootfs_path, profile, diag,
        )
        if not actions:
            raise
        save_auto_profile(recovered_profile, artifact)
        retry_output = output / "recovery-attempt"
        retry_output.mkdir(parents=True, exist_ok=True)
        trial, _ = _execute_boot_trial_attempt(
            artifact, recovered_profile, rootfs_path, retry_output,
            timeout=timeout, readiness_request=readiness_request,
        )
        return trial


def _session_launch_dir(session: Path) -> Path:
    """Keep AF_UNIX endpoints inside the kernel sun_path limit."""
    if len(os.fsencode(session / "admin.sock")) < 104:
        return session
    return Path(tempfile.mkdtemp(prefix="repair-boot-", dir="/tmp"))


def _restore_boot_trial_session(actual: Path, destination: Path) -> None:
    if actual == destination:
        return
    if destination.exists():
        shutil.rmtree(destination)
    shutil.move(str(actual), str(destination))


def run_boot_trial_candidates(rootfs: Path | str, boot_plan: dict, *,
                              firmware_sha256: str, rehost_run_id: str,
                              brand: str, profile_artifact: Path | str,
                              output: Path | str,
                              timeout: float = 150.0) -> dict:
    """Try up to three static candidates and keep evidence for each failure."""
    candidates = auto_profile_candidates(boot_plan)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    attempts: list[dict] = []
    started = time.time()
    for index, candidate in enumerate(candidates, start=1):
        draft = build_auto_profile(
            Path(rootfs), boot_plan,
            firmware_sha256=firmware_sha256,
            rehost_run_id=rehost_run_id,
            brand=brand,
            candidate=candidate,
        )
        artifact = Path(profile_artifact).resolve()
        save_auto_profile(draft, artifact)
        candidate_output = output / f"candidate-{index:02d}"
        trial_path = candidate_output / "boot-trial.json"
        try:
            trial = run_boot_trial(artifact, rootfs, candidate_output,
                                   timeout=timeout)
        except (RepairError, OSError) as exc:
            trial = {
                "schema": BOOT_TRIAL_SCHEMA,
                "status": "boot_failed",
                "error": str(exc),
                "error_status": getattr(exc, "status", "infrastructure_failed"),
            }
        trial["candidate"] = candidate.get("path")
        trial["candidate_confidence"] = candidate.get("confidence")
        trial["profile_artifact"] = str(artifact)
        candidate_output.mkdir(parents=True, exist_ok=True)
        trial_path.write_text(
            json.dumps(trial, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
        attempts.append({
            "candidate": candidate.get("path"),
            "status": trial.get("status"),
            "report": str(trial_path),
            "error": trial.get("error"),
        })
        if trial.get("status") == "booted":
            return {
                "schema": "boot-trial-selection-v1",
                "status": "booted",
                "selected_candidate": candidate.get("path"),
                "attempt_count": index,
                "duration_seconds": time.time() - started,
                "attempts": attempts,
            }
    return {
        "schema": "boot-trial-selection-v1",
        "status": "all_candidates_failed",
        "selected_candidate": None,
        "attempt_count": len(attempts),
        "duration_seconds": time.time() - started,
        "attempts": attempts,
        "next_action": "review reports; add a supported adapter instead of inventing shell commands",
    }
