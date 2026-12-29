"""Uniform identity verification for firmware target replacements."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import TYPE_CHECKING

from ..errors import RepairError
from ..storage import sha

if TYPE_CHECKING:
    from .rehost import SessionControl


def _target_sha(target: object) -> str | None:
    if not isinstance(target, dict):
        return None
    value = target.get("sha256")
    return value if isinstance(value, str) and value else None


def replacement_failure(
        kind: str, message: str, *, expected_sha256: str,
        phase: str, layer: str | None = None, **details) -> RepairError:
    """Build a structured error describing which replacement check failed."""
    exc = RepairError("infrastructure_failed", message)
    exc.failure = {
        "kind": kind,
        "phase": phase,
        **({"layer": layer} if layer else {}),
        "expected_sha256": expected_sha256,
        **details,
    }
    return exc


def verify_replacement(
        *, source: Path, expected_sha256: str, rpc_result: dict,
        control: "SessionControl", target_rel: str, phase: str,
        layer: str | None = None,
        require_live_and_disk: bool = True) -> dict:
    """Verify source, RPC, live process and session disk identities."""
    source_sha = sha(source)
    if source_sha != expected_sha256:
        raise replacement_failure(
            "source_hash_mismatch", "Replacement source changed before identity check",
            expected_sha256=expected_sha256, phase=phase, layer=layer,
            source_sha256=source_sha)
    rpc_target = rpc_result.get("target")
    rpc_sha = _target_sha(rpc_target)
    if rpc_target is None:
        raise replacement_failure(
            "rpc_target_missing", "Replacement RPC returned no target",
            expected_sha256=expected_sha256, phase=phase, layer=layer,
            rpc_target=None)
    if rpc_sha is None:
        raise replacement_failure(
            "rpc_target_invalid", "Replacement RPC target has no SHA-256",
            expected_sha256=expected_sha256, phase=phase, layer=layer,
            rpc_target=rpc_target)
    if rpc_sha != expected_sha256:
        raise replacement_failure(
            "rpc_hash_mismatch", "Replacement RPC target hash differs from candidate",
            expected_sha256=expected_sha256, phase=phase, layer=layer,
            rpc_target=rpc_target)
    live_target = None
    disk_sha = None
    if require_live_and_disk:
        try:
            live_target = control.current_target()
            last_exits = getattr(control, "target_exits", lambda: [])()
        except RepairError as exc:
            try:
                last_exits = getattr(control, "target_exits", lambda: [])()
            except (OSError, RepairError, RuntimeError, ValueError):
                last_exits = []
            last_exit = last_exits[-1] if last_exits else None
            raise replacement_failure(
                ("candidate_exited_after_deploy" if last_exit else
                 "live_target_missing"),
                ("Deployed replacement exited before identity verification"
                 if last_exit else "Deployed replacement has no live target"),
                expected_sha256=expected_sha256, phase=phase, layer=layer,
                rpc_target=rpc_target,
                **({"last_target_exit": last_exit} if last_exit else {}),
                status_error=str(exc)[:500]) from exc
        live_sha = _target_sha(live_target)
        if live_sha is None:
            raise replacement_failure(
                "live_target_invalid", "Live replacement target has no SHA-256",
                expected_sha256=expected_sha256, phase=phase, layer=layer,
                rpc_target=rpc_target, live_target=live_target)
        if live_sha != expected_sha256:
            raise replacement_failure(
                "live_hash_mismatch", "Live target hash differs from candidate",
                expected_sha256=expected_sha256, phase=phase, layer=layer,
                rpc_target=rpc_target, live_target=live_target)
        disk_path = Path(control.session) / "rootfs" / target_rel
        if not disk_path.is_file():
            raise replacement_failure(
                "disk_target_missing", "Session replacement target is missing",
                expected_sha256=expected_sha256, phase=phase, layer=layer,
                rpc_target=rpc_target, live_target=live_target,
                disk_target_path=target_rel)
        disk_sha = sha(disk_path)
        if disk_sha != expected_sha256:
            raise replacement_failure(
                "disk_hash_mismatch",
                "Session disk target hash differs from candidate",
                expected_sha256=expected_sha256, phase=phase, layer=layer,
                rpc_target=rpc_target, live_target=live_target,
                disk_target_sha256=disk_sha)
    return {
        "status": "verified",
        "phase": phase,
        **({"layer": layer} if layer else {}),
        "source_sha256": source_sha,
        "expected_sha256": expected_sha256,
        "rpc_target": rpc_target,
        **({"live_target": live_target} if live_target is not None else {}),
        **({"disk_target_sha256": disk_sha}
           if disk_sha is not None else {}),
        "verified_at": time.time(),
    }


def append_deployment_audit(path: Path, event: dict) -> None:
    """Append the deployment event to the audit log at the specified path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, ensure_ascii=False,
                                sort_keys=True) + "\n")
