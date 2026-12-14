"""Opt-in oracle and repair guidance for non-crash HTTP semantic violations."""
from __future__ import annotations

from ..errors import RepairError

SEMANTIC_RESPONSE_VIOLATION = "semantic_response_violation"
SEMANTIC_STEP_EXPECTATION = "violation_observed"
SEMANTIC_STEP_KEYS = frozenset({
    "violation_statuses",
    "violation_contains",
    "violation_headers_contains",
    "safe_statuses",
})
MAX_VIOLATION_PATTERNS = 8
MAX_VIOLATION_PATTERN_BYTES = 1024


def _normalize_patterns(raw: object, field: str) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, list) and 1 <= len(raw) <= MAX_VIOLATION_PATTERNS:
        items = list(raw)
    else:
        raise RepairError(
            "preparation_failed",
            f"{field} must be a non-empty string or list of 1..{MAX_VIOLATION_PATTERNS} strings",
        )
    for item in items:
        if not isinstance(item, str) or not item:
            raise RepairError("preparation_failed", f"{field} entries must be non-empty strings")
        if len(item.encode("utf-8")) > MAX_VIOLATION_PATTERN_BYTES:
            raise RepairError(
                "preparation_failed",
                f"{field} entry exceeds {MAX_VIOLATION_PATTERN_BYTES} UTF-8 bytes",
            )
    return items


def _normalize_status_list(raw: object, field: str) -> list[int] | None:
    if raw is None:
        return None
    if (not isinstance(raw, list) or not raw or len(raw) > 20
            or any(type(code) is not int or not 100 <= code <= 599 for code in raw)):
        raise RepairError(
            "preparation_failed",
            f"{field} must be a non-empty list of 1..20 HTTP status integers (100..599)",
        )
    return list(raw)


def validate_violation_step_fields(step: dict) -> dict:
    """Validate semantic violation expectations and return normalized matcher fields."""
    expect = step.get("expect", "response")
    has_criteria = any(step.get(key) is not None for key in SEMANTIC_STEP_KEYS)
    if expect != SEMANTIC_STEP_EXPECTATION:
        if has_criteria:
            raise RepairError(
                "preparation_failed",
                f"Semantic violation fields require expect={SEMANTIC_STEP_EXPECTATION!r}",
            )
        return {}
    violation_statuses = _normalize_status_list(
        step.get("violation_statuses"), "violation_statuses")
    violation_contains = _normalize_patterns(
        step.get("violation_contains"), "violation_contains")
    violation_headers_contains = _normalize_patterns(
        step.get("violation_headers_contains"), "violation_headers_contains")
    safe_statuses = _normalize_status_list(
        step.get("safe_statuses"), "safe_statuses")
    if violation_statuses is None and not violation_contains and not violation_headers_contains:
        raise RepairError(
            "preparation_failed",
            "violation_observed steps require violation_statuses, violation_contains, "
            "or violation_headers_contains",
        )
    normalized: dict = {}
    if violation_statuses is not None:
        normalized["violation_statuses"] = violation_statuses
    if violation_contains:
        normalized["violation_contains"] = violation_contains
    if violation_headers_contains:
        normalized["violation_headers_contains"] = violation_headers_contains
    if safe_statuses is not None:
        normalized["safe_statuses"] = safe_statuses
    return normalized


def evaluate_semantic_violation(raw_response: bytes, parsed, step: dict) -> dict:
    """Evaluate whether an HTTP response exhibits the declared semantic violation."""
    headers_raw = (
        bytes(raw_response).split(b"\r\n\r\n", 1)[0]
        if isinstance(raw_response, (bytes, bytearray)) else b""
    )
    status = parsed.status if parsed is not None else None
    body = (
        bytes(parsed.body)
        if parsed is not None and isinstance(getattr(parsed, "body", None), (bytes, bytearray))
        else b""
    )
    v_statuses = step.get("violation_statuses")
    status_hit = True if v_statuses is None else (status in v_statuses)

    v_body = step.get("violation_contains") or []
    matched_body = [p for p in v_body if p.encode("utf-8") in body]
    body_hit = True if not v_body else (len(matched_body) == len(v_body))

    v_headers = step.get("violation_headers_contains") or []
    matched_headers = [p for p in v_headers if p.encode("utf-8") in headers_raw]
    header_hit = True if not v_headers else (len(matched_headers) == len(v_headers))

    observed = bool(parsed is not None and status_hit and body_hit and header_hit)
    return {
        "observed": observed,
        "status": status,
        "status_hit": status_hit,
        "matched_body": matched_body,
        "matched_headers": matched_headers,
    }


def semantic_scenario_passed(report: dict, *, phase: str) -> bool:
    """Verify semantic violation behavior matches baseline (present) or candidate (absent)."""
    if not isinstance(report, dict) or not report.get("passed"):
        return False
    if report.get("stable_identity") is not True:
        return False
    results = [item for item in (report.get("results") or []) if isinstance(item, dict)]
    viol_steps = [item for item in results if item.get("expect") == SEMANTIC_STEP_EXPECTATION]
    if not viol_steps:
        return False
    if phase == "baseline":
        return all(item.get("violation_observed") is True for item in viol_steps)
    return all(item.get("violation_observed") is False for item in viol_steps)


def is_semantic_violation_outcome(outcome: object) -> bool:
    """Return True when the fault outcome represents a non-crash semantic violation."""
    return outcome == SEMANTIC_RESPONSE_VIOLATION


def semantic_repair_guidance(fault: dict | None) -> dict | None:
    """Return bounded repair guidance when repairing a non-crash semantic HTTP defect."""
    if not isinstance(fault, dict) or fault.get("outcome") != SEMANTIC_RESPONSE_VIOLATION:
        return None
    return {
        "outcome": SEMANTIC_RESPONSE_VIOLATION,
        "objective": (
            "Eliminate the declared HTTP semantic violation on the trigger input while keeping "
            "all benign/normal control requests returning valid HTTP responses."
        ),
        "recommended_c_trampoline_guards": [
            "Missing authentication: check auth/session gate before handler output and skip or "
            "redirect/fail with 401/302 on unauthenticated access.",
            "Reflected XSS / header injection: inspect the user-controlled string before render/echo/"
            "Location formatting and reject or strip dangerous bytes (<, >, \", ', \\r, \\n).",
            "SQL injection: reject inputs containing unescaped SQL metacharacters (', \", ;, --) or "
            "block malicious login queries before sprintf/exec_sql while allowing normal credentials.",
            "CSRF: validate expected Referer/Origin or anti-CSRF state on state-changing handlers.",
        ],
    }
