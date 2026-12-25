"""Universal sandbox probe request sender and runtime site tracer (Design-2).

Provides one shared observation helper (``deliver_sandbox_observation``) used
by both the agent's ``send_probe_request`` tool and KLAUS evolutionary fuzzing
so multi-step ``execute_steps`` and single-step ``deliver_request`` /
``observe_exits`` signatures are defined in exactly one place.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING, Any

from ..errors import RepairError
from .http import http_status
from .http_multi_step import execute_steps
from .rehost import FATAL_SIGNALS, deliver_request, observe_exits
from .semantic_oracle import is_semantic_violation_outcome

if TYPE_CHECKING:
    from .rehost import SessionControl


def deliver_sandbox_observation(
    control: SessionControl,
    *,
    request: dict[str, Any] | None = None,
    protocol: str = "http-generic",
    pre_steps: Sequence[dict[str, Any]] = (),
    post_steps: Sequence[dict[str, Any]] = (),
    steps: Sequence[dict[str, Any]] | None = None,
    marker: str | None = None,
    outcome_kind: str = "",
    payload_text: str = "",
    exit_timeout: float = 5.0,
) -> dict[str, Any]:
    """Execute one single- or multi-step request against *control* and normalize outcomes."""
    full_steps: list[dict[str, Any]] = []
    if steps:
        full_steps = list(steps)
    elif pre_steps or post_steps:
        full_steps = [*pre_steps, *([request] if request else []), *post_steps]

    if full_steps:
        res = execute_steps(
            control,
            full_steps,
            protocol=protocol,
            phase="candidate",
            exit_timeout=exit_timeout,
            marker=marker,
            allow_fatal_exit=True,
        )
        step_results = [r for r in (res.get("results") or []) if isinstance(r, dict)]
        last_step = step_results[-1] if step_results else {}
        exits = [
            ex
            for r in step_results
            for ex in (r.get("exits") or r.get("new_exits") or ())
            if isinstance(ex, dict)
        ]
        fatal = (
            any(r.get("status") == "fault_confirmed" or r.get("reason") == "target_exited" for r in step_results)
            or any(e.get("signal_name") in FATAL_SIGNALS or e.get("intentional") is False for e in exits)
        )
        marker_hit = any(
            bool((r.get("marker_after") or {}).get("exists")) or r.get("reason") == "unexpected_marker"
            for r in step_results
        )
        violation = bool(
            is_semantic_violation_outcome(outcome_kind)
            and any(r.get("reason") == "violation_persisted" for r in step_results)
        )
        raw_val = last_step.get("response") or res.get("last_response") or b""
        raw_resp = bytes(raw_val) if isinstance(raw_val, (bytes, bytearray)) else str(raw_val).encode("latin-1", "ignore")
        status_code = last_step.get("http_status") or res.get("last_status") or http_status(raw_resp)
        return {
            "protocol": protocol,
            "status_code": status_code,
            "raw_response": raw_resp,
            "fatal_exit": fatal,
            "marker_created": marker_hit,
            "violation": violation,
            "exits": exits,
        }

    req = request or {}
    exits_before = len(control.target_exits())
    delivery = deliver_request(control, req, protocol=protocol)
    exits = observe_exits(control, exits_before, exit_timeout)
    fatal = any(e.get("signal_name") in FATAL_SIGNALS or e.get("intentional") is False for e in exits)
    raw_resp = bytes(delivery.get("response") or b"")
    status_code = http_status(raw_resp)
    violation = bool(
        is_semantic_violation_outcome(outcome_kind)
        and status_code == 200
        and payload_text
        and payload_text.encode("latin-1", errors="ignore") in raw_resp
    )
    return {
        "protocol": protocol,
        "status_code": status_code,
        "raw_response": raw_resp,
        "fatal_exit": fatal,
        "marker_created": False,
        "violation": violation,
        "exits": exits,
    }


def send_sandbox_probe_request(
    control: SessionControl | None,
    request_spec: dict[str, Any],
    *,
    default_protocol: str = "http-generic",
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Send a diagnostic request into the isolated rehosted service and summarize outcomes."""
    if control is None:
        return {
            "ok": True,
            "mode": "offline_unavailable",
            "status_code": None,
            "fatal_exit": False,
            "body_preview": "",
        }
    protocol = str(request_spec.get("protocol") or default_protocol)
    raw_steps = request_spec.get("steps")
    req = request_spec.get("request") if isinstance(request_spec.get("request"), dict) else request_spec
    try:
        obs = deliver_sandbox_observation(
            control,
            request=req,
            protocol=protocol,
            steps=raw_steps if isinstance(raw_steps, list) and raw_steps else None,
            marker=request_spec.get("marker"),
            exit_timeout=timeout,
        )
        raw_resp = obs["raw_response"]
        if obs["fatal_exit"]:
            try:
                control.restart()
            except RepairError:
                pass
        return {
            "ok": True,
            "protocol": protocol,
            "status_code": obs["status_code"],
            "response_bytes": len(raw_resp),
            "fatal_exit": obs["fatal_exit"],
            "marker_created": obs["marker_created"],
            "exits": obs["exits"][:4],
            "body_preview": raw_resp[:600].decode("latin-1", errors="replace"),
        }
    except RepairError as exc:
        return {"ok": False, "status": exc.status, "error": str(exc)}


def trace_runtime_sites(
    probe_fn: Callable[[list[int]], dict[str, Any]] | None,
    sites: list[int],
    *,
    max_sites: int = 6,
) -> dict[str, Any]:
    """Batch-probe up to ``max_sites`` candidate instruction addresses for live hits."""
    clean_sites = [int(s) for s in sites if isinstance(s, int) and s > 0][:max_sites]
    if not clean_sites:
        return {"ok": False, "error": "trace_runtime_sites requires positive integer sites"}
    if probe_fn is None:
        return {
            "ok": True,
            "mode": "offline_unavailable",
            "probed_sites": clean_sites,
            "hit_sites": [],
        }
    outcome = probe_fn(clean_sites)
    hits = [int(s) for s in outcome.get("hit_sites", []) if isinstance(s, int) and s > 0]
    return {"ok": True, **outcome, "probed_sites": clean_sites, "hit_sites": hits}
