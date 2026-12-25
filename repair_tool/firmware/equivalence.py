"""Equivalence-class generation, differential denoising, and bounded mutation."""
from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import random
import statistics
import time

from ..config import RepairError
from ..storage import save_json, sha
from .equivalence_cases import (
    MAX_EQUIVALENCE_PAYLOAD_BYTES,
    TriggerInfo,
    build_equivalence_case,
    equivalence_evidence_from_run,
    extract_co_occurring_fields,
    extract_trigger_info,
    generate_equivalence_cases,
    mutate_request_field,
    protocol_allows_payload,
    protocol_field_cap,
)
from .http import http_status, parse_response
from .http_multi_step import execute_steps
from .protocol import HTTP_ASCII_GET_HEAD_PORT80, protocol_driver
from .semantic_oracle import is_semantic_violation_outcome
from .rehost import FATAL_SIGNALS, SessionControl, deliver_request, observe_exits, restore
from .tests import delivery_complete

DEFAULT_MUTATION_BUDGET_SECONDS = 300.0
DEFAULT_MUTATION_MAX_REQUESTS = 200
DEFAULT_MUTATION_BATCH_SIZE = 20
DEFAULT_LENGTH_TOLERANCE = 0.10
DEFAULT_BASELINE_REPEATS = 3

_DYNAMIC_HEADERS = frozenset({
    b"date",
    b"etag",
    b"expires",
    b"last-modified",
    b"x-request-id",
    b"x-runtime",
    b"age",
    b"connection",
    b"keep-alive",
    b"content-length",
    b"transfer-encoding",
})
_STATIC_KEY_HEADERS = frozenset({b"content-type", b"location", b"www-authenticate"})
_COOKIE_FLAGS = frozenset({"httponly", "secure"})
_COOKIE_ATTRS = frozenset({"path", "domain", "samesite", "max-age"})

_PLAN_ONLY_REQUEST_KEYS = frozenset({
    "id", "expect", "confirm", "name", "note", "description",
    "marker", "outcome",
})


def _cookie_signature(values: tuple[bytes, ...]) -> tuple[tuple[str, tuple[str, ...]], ...]:
    signatures: list[tuple[str, tuple[str, ...]]] = []
    for raw in values:
        text = raw.decode("latin-1", errors="replace")
        parts = [part.strip() for part in text.split(";") if part.strip()]
        if not parts:
            continue
        # Set-Cookie: <name>=<value>; Path=/; HttpOnly  ->  the value is a
        # per-session token and must never take part in the comparison.
        name, _, _value = parts[0].partition("=")
        name = name.strip().lower()
        attrs: list[str] = []
        for attr in parts[1:]:
            attr_name, _, attr_val = attr.partition("=")
            key = attr_name.strip().lower()
            if key in _COOKIE_FLAGS:
                attrs.append(key)
            elif key in _COOKIE_ATTRS:
                attrs.append(f"{key}={attr_val.strip().lower()}")
        signatures.append((name, tuple(sorted(attrs))))
    return tuple(sorted(signatures))


def extract_response_signature(raw_response: bytes, method: str = "GET") -> dict:
    """Extract status code, body length, and denoised key headers from raw HTTP bytes."""
    parsed = parse_response(raw_response, method)
    if parsed is None:
        return {
            "status": http_status(raw_response),
            "body_length": len(raw_response),
            "static_headers": {},
            "cookies": (),
            "parsed": False,
        }
    static_headers = {
        key.decode("latin-1"): [val.decode("latin-1", errors="replace") for val in values]
        for key, values in parsed.headers.items()
        if key in _STATIC_KEY_HEADERS and key not in _DYNAMIC_HEADERS
    }
    cookies = _cookie_signature(parsed.headers.get(b"set-cookie", ()))
    return {
        "status": parsed.status,
        "body_length": len(parsed.body),
        "static_headers": static_headers,
        "cookies": cookies,
        "parsed": True,
    }


def compare_normal_responses(
    baseline_signatures: list[dict],
    candidate_signature: dict,
    *,
    length_tolerance: float = DEFAULT_LENGTH_TOLERANCE,
) -> dict:
    """Compare candidate response against repeated baseline samples with denoising."""
    if not baseline_signatures:
        return {"passed": True, "reason": "no_baseline_samples"}

    baseline_statuses = [item.get("status") for item in baseline_signatures]
    cand_status = candidate_signature.get("status")
    if cand_status not in baseline_statuses:
        return {
            "passed": False,
            "reason": "status_mismatch",
            "baseline_statuses": baseline_statuses,
            "candidate_status": cand_status,
        }

    baseline_lengths = [
        int(item.get("body_length", 0)) for item in baseline_signatures
    ]
    median_len = float(statistics.median(baseline_lengths))
    cand_len = int(candidate_signature.get("body_length", 0))
    allowed_delta = max(1.0, median_len * float(length_tolerance))
    if abs(cand_len - median_len) > allowed_delta:
        return {
            "passed": False,
            "reason": "body_length_out_of_tolerance",
            "baseline_median_length": median_len,
            "candidate_length": cand_len,
            "allowed_delta": allowed_delta,
        }

    cand_static = candidate_signature.get("static_headers", {})
    base_statics = [_stable_json(item.get("static_headers", {})) for item in baseline_signatures]
    if _stable_json(cand_static) not in base_statics:
        return {
            "passed": False,
            "reason": "key_header_mismatch",
            "baseline_headers": baseline_signatures[0].get("static_headers", {}),
            "candidate_headers": cand_static,
        }

    cand_cookies = tuple(candidate_signature.get("cookies", ()))
    base_cookie_sigs = [tuple(item.get("cookies", ())) for item in baseline_signatures]
    if cand_cookies not in base_cookie_sigs:
        return {
            "passed": False,
            "reason": "cookie_attribute_mismatch",
            "baseline_cookies": base_cookie_sigs[0],
            "candidate_cookies": cand_cookies,
        }

    base_steps = [
        tuple(item["step_statuses"])
        for item in baseline_signatures
        if isinstance(item.get("step_statuses"), (list, tuple))
        and any(code is not None for code in item["step_statuses"])
    ]
    cand_steps = candidate_signature.get("step_statuses")
    if base_steps and isinstance(cand_steps, (list, tuple)) and tuple(cand_steps) not in base_steps:
        return {
            "passed": False,
            "reason": "step_status_mismatch",
            "baseline_step_statuses": list(base_steps[0]),
            "candidate_step_statuses": list(cand_steps),
        }

    return {
        "passed": True,
        "baseline_median_length": median_len,
        "candidate_length": cand_len,
    }


def _stable_json(value) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def _wire_request(request: dict, protocol: str) -> dict:
    """Strip plan-only keys so the protocol driver validates a wire request."""
    return {
        key: value for key, value in request.items()
        if key not in _PLAN_ONLY_REQUEST_KEYS
    }


def _invalid_request_result(case: dict, exc: RepairError) -> dict:
    return {
        "id": case["id"],
        "crashed": False,
        "marker_created": False,
        "transport_error": False,
        "invalid_request": True,
        "invalid_reason": str(exc)[:200],
        "stable_identity": True,
        "signature": {
            "status": None,
            "body_length": 0,
            "static_headers": {},
            "cookies": (),
            "parsed": False,
        },
        "exits": [],
    }


def _execute_case(
    control: SessionControl,
    case: dict,
    *,
    phase: str,
    exit_timeout: float,
    deadline: float | None,
) -> dict:
    protocol = case["protocol"]
    if case.get("steps") is not None:
        step_kwargs = {
            "post_response_exit_timeout": min(float(exit_timeout), 1.0),
        }
        try:
            execution = execute_steps(
                control,
                case["steps"],
                protocol=protocol,
                phase=phase,
                marker=case.get("marker"),
                exit_timeout=exit_timeout,
                deadline=deadline,
                **step_kwargs,
            )
        except RepairError as exc:
            if exc.status != "preparation_failed":
                raise
            return _invalid_request_result(case, exc)
        crashed = any(
            item.get("status") == "fault_confirmed"
            or item.get("reason") == "target_exited"
            for item in execution.get("results", [])
        )
        marker_hit = bool(case.get("marker")) and any(
            isinstance(item.get("marker_after"), dict)
            and bool(item["marker_after"].get("exists"))
            for item in execution.get("results", [])
        )
        violation_observed = any(
            isinstance(item, dict) and item.get("violation_observed") is True
            for item in execution.get("results", [])
        )
        last_res = execution.get("results", [{}])[-1]
        raw_resp = (
            bytes.fromhex(last_res.get("response_hex", ""))
            if last_res.get("response_hex") else b""
        )
        sig = extract_response_signature(
            raw_resp, case.get("trigger_request", {}).get("method", "GET"),
        ) if raw_resp else {
            "status": last_res.get("http_status"),
            "body_length": 0,
            "static_headers": {},
            "cookies": (),
            "parsed": last_res.get("http_status") is not None,
        }
        sig["step_statuses"] = [
            item.get("http_status")
            for item in execution.get("results", [])
            if isinstance(item, dict)
        ]
        return {
            "id": case["id"],
            "crashed": crashed,
            "target_exited": crashed,
            "marker_created": marker_hit,
            "violation_observed": violation_observed,
            "transport_error": (
                not execution.get("passed") and not crashed
                and not marker_hit and not violation_observed
            ),
            "stable_identity": execution.get("stable_identity", True),
            "signature": sig,
        }

    target = control.current_target()
    before = len(control.target_exits())
    request_timeout = getattr(control, "timeout", None)
    kwargs = (
        {}
        if not isinstance(request_timeout, (int, float))
        or isinstance(request_timeout, bool)
        or request_timeout <= 0
        else {"timeout": request_timeout}
    )
    wire_request = _wire_request(case["request"], protocol)
    try:
        delivery = deliver_request(control, wire_request, protocol=protocol, **kwargs)
    except RepairError as exc:
        if exc.status != "preparation_failed":
            raise
        return _invalid_request_result(case, exc)
    new_exits = observe_exits(control, before, exit_timeout, deadline=deadline)
    attributable_crash = any(
        ex.get("pid") == target.get("pid")
        and ex.get("sha256") == target.get("sha256")
        and not ex.get("intentional")
        and ex.get("signal_name") in FATAL_SIGNALS
        for ex in new_exits
    )
    raw_resp = bytes.fromhex(delivery.get("response_hex", "")) if delivery.get("response_hex") else b""
    method = case["request"].get("method", "GET")
    signature = extract_response_signature(raw_resp, method)
    transport_error = (not attributable_crash) and (
        not delivery_complete(delivery) and not raw_resp
    )
    try:
        after = control.current_target()
    except RepairError:
        after = None
    target_exited = (after is None) or bool(new_exits)
    return {
        "id": case["id"],
        "crashed": attributable_crash,
        "target_exited": target_exited,
        "marker_created": False,
        "violation_observed": False,
        "transport_error": transport_error,
        "stable_identity": (
            isinstance(after, dict)
            and after.get("sha256") == target.get("sha256")
        ),
        "signature": signature,
        "exits": new_exits,
    }


def _restart_and_verify_sha(
    control: SessionControl,
    expected_sha: str,
    *,
    transaction: str | None = None,
) -> None:
    control.restart(transaction=transaction)
    after = control.current_target()
    if after.get("sha256") != expected_sha:
        raise RepairError(
            "infrastructure_failed",
            "Target identity/SHA-256 changed after mutation batch restart",
        )


def _ensure_live_target(
    control: SessionControl,
    expected_sha: str,
    *,
    transaction: str | None = None,
) -> None:
    """Restart the target once if a prior probe left no valid live instance."""
    try:
        control.current_target()
    except RepairError as exc:
        if (exc.status != "infrastructure_failed"
                or "no valid target instance" not in str(exc).lower()):
            raise
        _restart_and_verify_sha(control, expected_sha, transaction=transaction)


@contextmanager
def _baseline_phase(
    control: SessionControl,
    baseline: Path,
    candidate: Path | None,
    target_rel: str,
    *,
    transaction: str | None = None,
):
    """Temporarily run the unpatched baseline for differential checks."""
    restore(control, baseline, target_rel, transaction=transaction)
    control.restart(transaction=transaction)
    if control.target_sha() != sha(baseline):
        raise RepairError(
            "infrastructure_failed",
            "Baseline identity could not be established for differential check",
        )
    try:
        yield
    finally:
        if candidate is not None:
            restore(control, candidate, target_rel, transaction=transaction)
            control.restart(transaction=transaction)


def _split_chunks(value: str, n: int) -> list[str]:
    if n <= 1 or len(value) <= 1:
        return [value]
    size = max(1, -(-len(value) // n))
    return [value[i:i + size] for i in range(0, len(value), size)]


def minimize_trigger_request(
    control: SessionControl,
    info: TriggerInfo,
    failing_field: str,
    failing_value: str,
    *,
    expected_sha: str,
    transaction: str | None = None,
    exit_timeout: float = 10.0,
    deadline: float | None = None,
    max_probes: int = 32,
    budget_seconds: float = 60.0,
) -> tuple[str, dict]:
    """Delta-debug shrink the crashing payload while preserving the failure."""
    start = time.monotonic()
    probes = 0
    reserve = 30.0 if (deadline is not None and (deadline - start) > 60.0) else 0.0

    def time_left() -> bool:
        if probes >= max_probes:
            return False
        if (time.monotonic() - start) >= budget_seconds:
            return False
        return deadline is None or (deadline - time.monotonic()) > reserve

    def still_crashes(value: str) -> bool:
        nonlocal probes
        probes += 1
        _ensure_live_target(control, expected_sha, transaction=transaction)
        req = mutate_request_field(
            info,
            field_name=failing_field,
            value=value,
            replace_original_with_sibling=(failing_field != info.field_name),
        )
        case = build_equivalence_case("minimize-probe", "mutation", "minimized", info, req)
        res = _execute_case(
            control, case, phase="candidate", exit_timeout=exit_timeout, deadline=deadline,
        )
        hit = bool(res["crashed"] or res["marker_created"])
        if not hit and res.get("target_exited"):
            _restart_and_verify_sha(control, expected_sha, transaction=transaction)
        return hit

    low = 1
    high = len(failing_value)
    minimal_value = failing_value
    while low < high and time_left():
        mid = (low + high) // 2
        candidate_val = failing_value[:mid]
        if still_crashes(candidate_val):
            minimal_value = candidate_val
            high = mid
            _restart_and_verify_sha(control, expected_sha, transaction=transaction)
        else:
            low = mid + 1

    n = 2
    while len(minimal_value) >= 2 and time_left():
        chunks = _split_chunks(minimal_value, n)
        reduced = False
        for index in range(len(chunks)):
            if not time_left():
                break
            candidate_val = "".join(
                chunk for idx, chunk in enumerate(chunks) if idx != index
            )
            if candidate_val and still_crashes(candidate_val):
                minimal_value = candidate_val
                n = max(n - 1, 2)
                reduced = True
                _restart_and_verify_sha(control, expected_sha, transaction=transaction)
                break
        if not reduced:
            if n >= len(minimal_value):
                break
            n = min(len(minimal_value), n * 2)

    min_req = mutate_request_field(
        info,
        field_name=failing_field,
        value=minimal_value,
        replace_original_with_sibling=(failing_field != info.field_name),
    )
    return minimal_value, build_equivalence_case(
        "minimized-trigger", "mutation", "minimized", info, min_req,
    )


def _check_command_injection_crash(
    control: SessionControl,
    *,
    case: dict,
    eq_class: str,
    info: TriggerInfo,
    expected_sha: str,
    baseline: Path | None,
    candidate: Path | None,
    target_rel: str | None,
    transaction: str | None,
    exit_timeout: float,
    deadline: float | None,
) -> dict | None:
    """Distinguish unrelated baseline crashes from true command/semantic regressions."""
    if info.outcome != "command_injection_marker" and not is_semantic_violation_outcome(info.outcome):
        return None
    if baseline is None or target_rel is None:
        return None
    with _baseline_phase(
        control, baseline, candidate, target_rel, transaction=transaction,
    ):
        base_res = _execute_case(
            control,
            case,
            phase="baseline",
            exit_timeout=exit_timeout,
            deadline=deadline,
        )
    if base_res["crashed"] and not base_res["marker_created"] and not base_res.get("violation_observed"):
        if control.target_sha() != expected_sha:
            _restart_and_verify_sha(control, expected_sha, transaction=transaction)
        return {
            "id": case["id"],
            "equivalence_class": eq_class,
            "baseline_crashed": True,
            "marker_created": False,
            "violation_observed": False,
        }
    return None


def _check_renamed_field_baseline_crash(
    control: SessionControl,
    *,
    case: dict,
    eq_class: str,
    failing_field: str,
    info: TriggerInfo,
    expected_sha: str,
    baseline: Path | None,
    candidate: Path | None,
    target_rel: str | None,
    transaction: str | None,
    exit_timeout: float,
    deadline: float | None,
) -> dict | None:
    """Detect baseline faults caused solely by renaming/omitting the trigger field."""
    if baseline is None or target_rel is None:
        return None
    benign_req = mutate_request_field(
        info,
        field_name=failing_field,
        value="1",
    )
    benign_case = build_equivalence_case(
        f"{case['id']}-benign-check",
        "attack",
        eq_class,
        info,
        benign_req,
    )
    with _baseline_phase(
        control, baseline, candidate, target_rel, transaction=transaction,
    ):
        base_res = _execute_case(
            control,
            benign_case,
            phase="baseline",
            exit_timeout=exit_timeout,
            deadline=deadline,
        )
    if base_res["crashed"] and not base_res["marker_created"]:
        if control.target_sha() != expected_sha:
            _restart_and_verify_sha(control, expected_sha, transaction=transaction)
        return {
            "id": case["id"],
            "equivalence_class": eq_class,
            "field": failing_field,
            "reason": "omitted_field_baseline_crash",
            "baseline_crashed": True,
            "marker_created": False,
        }
    return None


def _raise_validation_error(
    verification_class: str,
    message: str,
    *,
    details: dict,
) -> None:
    exc = RepairError("verification_failed", message)
    exc.verification_class = verification_class
    exc.details = details
    raise exc


def _extract_case_field_and_value(case: dict, info: TriggerInfo) -> tuple[str, str]:
    eq_class = str(case.get("equivalence_class") or "")
    if eq_class.startswith("sibling:"):
        target_field = eq_class.split(":", 1)[1]
    elif eq_class == "encoding:field_upper":
        target_field = info.field_name.upper()
    elif eq_class == "encoding:field_mixed":
        target_field = "".join(
            ch.upper() if idx % 2 == 0 else ch.lower()
            for idx, ch in enumerate(info.field_name)
        )
    else:
        target_field = info.field_name
    req = case.get("trigger_request") or case.get("request") or {}
    if info.field_kind == "soap_action":
        soap = req.get("soap_action", "")
        if isinstance(soap, str) and info.value_prefix and soap.startswith(info.value_prefix):
            return target_field, soap[len(info.value_prefix):]
        return target_field, str(soap)
    if info.field_kind == "ssdp_st":
        st_val = str(req.get("st", ""))
        if info.value_prefix and st_val.startswith(info.value_prefix):
            return target_field, st_val[len(info.value_prefix):]
        return target_field, st_val
    if info.field_kind == "dhcp_hostname":
        return target_field, str(req.get("hostname", ""))
    if info.field_kind == "netbios_extra_payload":
        raw_hex = str(req.get("extra_payload_hex", ""))
        if not raw_hex or len(raw_hex) % 2 != 0:
            return target_field, ""
        try:
            return target_field, bytes.fromhex(raw_hex).decode("latin-1")
        except ValueError:
            return target_field, ""
    if info.field_kind == "l2tp_avp":
        return target_field, str(req.get(info.field_name, ""))
    if info.field_kind == "form_dict":
        form = req.get("form") or {}
        if info.json_key:
            raw = form.get(target_field)
            if not isinstance(raw, str):
                raw = form.get(info.field_name)
            if isinstance(raw, str) and raw.lstrip().startswith("{"):
                try:
                    parsed_obj = json.loads(raw)
                except ValueError:
                    parsed_obj = None
                if isinstance(parsed_obj, dict):
                    jkey = target_field if isinstance(parsed_obj.get(target_field), str) else info.json_key
                    if isinstance(parsed_obj.get(jkey), str):
                        return target_field, parsed_obj[jkey]
        if target_field in form and isinstance(form[target_field], str):
            val = form[target_field]
            if info.value_prefix and val.startswith(info.value_prefix):
                val = val[len(info.value_prefix):]
            return target_field, val
    if info.field_kind == "query":
        extracted = extract_trigger_info(
            {
                "protocol": info.protocol,
                "outcome": info.outcome,
                "marker": info.marker,
                "requests": [req],
            },
            trigger_field=target_field,
        )
        if extracted is not None:
            return target_field, extracted.original_value
    return target_field, info.original_value


def _triage_candidate_failure(
    control: SessionControl,
    *,
    info: TriggerInfo,
    eq_class: str,
    failing_field: str,
    failing_value: str | None,
    fallback_case: dict,
    expected_sha: str,
    logs: Path,
    archive_filename: str,
    baseline: Path | None,
    candidate: Path | None,
    target_rel: str | None,
    transaction: str | None,
    exit_timeout: float,
    deadline: float | None,
    extra_report: dict | None = None,
) -> None:
    _restart_and_verify_sha(control, expected_sha, transaction=transaction)
    if failing_value and info.field_kind != "xml_tag_name":
        min_val, min_case = minimize_trigger_request(
            control,
            info,
            failing_field,
            failing_value,
            expected_sha=expected_sha,
            transaction=transaction,
            exit_timeout=exit_timeout,
            deadline=deadline,
        )
    else:
        min_val = failing_value or info.original_value
        min_case = fallback_case

    def _encoded_wire_len(raw_req: dict) -> int | None:
        try:
            wire_req = _wire_request(raw_req, info.protocol)
            if info.protocol.startswith("udp-"):
                for drop_k in ("form", "capture_fields", "capture_cookies",
                               "capture_xml", "accept_timeout", "statuses", "contains"):
                    wire_req.pop(drop_k, None)
            return len(protocol_driver(info.protocol).encode_request(wire_req))
        except (RepairError, KeyError, TypeError, ValueError):
            return None

    raw_min_req = min_case.get("trigger_request") or min_case.get("request") or {}
    minimized_wire_bytes = _encoded_wire_len(raw_min_req)
    control_wire_bytes: int | None = None
    for pre_step in (info.pre_steps or ()):
        if isinstance(pre_step, dict) and pre_step.get("expect") == "response":
            control_wire_bytes = _encoded_wire_len(pre_step)
            if control_wire_bytes is not None:
                break
    wire_meta: dict = {"minimized_length_scope": "extracted_field_only"}
    if isinstance(minimized_wire_bytes, int):
        wire_meta["minimized_wire_bytes"] = minimized_wire_bytes
    if isinstance(control_wire_bytes, int):
        wire_meta["control_wire_bytes"] = control_wire_bytes

    archived_entry = {
        "equivalence_class": eq_class,
        "field": failing_field,
        "minimized_length": len(min_val),
        **wire_meta,
        "minimized_request": min_case.get("trigger_request"),
    }
    save_json(logs / archive_filename, [archived_entry])

    verification_class = "validation_failed_equivalence"
    baseline_check: dict | None = None
    if baseline is not None and target_rel is not None:
        with _baseline_phase(
            control, baseline, candidate, target_rel, transaction=transaction,
        ):
            base_res = _execute_case(
                control,
                min_case,
                phase="baseline",
                exit_timeout=exit_timeout,
                deadline=deadline,
            )
        baseline_check = {
            "crashed": base_res["crashed"],
            "marker_created": base_res["marker_created"],
        }
        if not (base_res["crashed"] or base_res["marker_created"]):
            verification_class = "validation_failed_regression"

    report_payload = {
        "status": verification_class,
        "failed_case": fallback_case.get("id"),
        "equivalence_class": eq_class,
        "minimized_request": min_case.get("trigger_request"),
        "minimized_length": len(min_val),
        **wire_meta,
        "baseline_check": baseline_check,
    }
    if extra_report:
        report_payload.update(extra_report)
    save_json(logs / "equivalence-report.json", report_payload)

    _raise_validation_error(
        verification_class,
        f"Equivalence check triggered failure in {eq_class} ({verification_class})",
        details={
            "verification_class": verification_class,
            "equivalence_class": eq_class,
            "minimized_request": min_case.get("trigger_request"),
            "minimized_length": len(min_val),
            **wire_meta,
            "baseline_check": baseline_check,
        },
    )


def _longest_survived_seed(
    equivalence_bundle: dict,
    attack_results: list[dict],
    info: TriggerInfo,
    field_cap: int,
) -> str:
    longest_len = 0
    longest_val = ""
    for case, res in zip(equivalence_bundle.get("attack", []), attack_results):
        if not res.get("crashed") and not res.get("marker_created"):
            req = case.get("trigger_request", {})
            raw_size = len(
                str(req.get("body") or req.get("xml_body")
                    or req.get("path") or req.get("form") or "")
            )
            if raw_size > longest_len:
                longest_len = raw_size
                longest_val = "A" * min(field_cap, max(64, raw_size))
    return longest_val


def run_bounded_mutation(
    control: SessionControl,
    *,
    plan: dict,
    equivalence_bundle: dict,
    attack_results: list[dict],
    logs: Path,
    baseline: Path | None = None,
    candidate: Path | None = None,
    target_rel: str | None = None,
    transaction: str | None = None,
    exit_timeout: float = 10.0,
    deadline: float | None = None,
    budget_seconds: float = DEFAULT_MUTATION_BUDGET_SECONDS,
    max_requests: int = DEFAULT_MUTATION_MAX_REQUESTS,
    batch_size: int = DEFAULT_MUTATION_BATCH_SIZE,
    sibling_fields: list[str] | tuple[str, ...] | None = None,
    seed: int | None = None,
) -> dict:
    """Run time/request-bounded mutation testing with batched restarts and triage."""
    info: TriggerInfo | None = equivalence_bundle.get("trigger_info")
    if info is None:
        return {"executed": 0, "passed": True, "skipped": "no_trigger_info"}

    rng = random.Random(seed)
    expected_sha = control.target_sha()
    field_cap = max(1, protocol_field_cap(info))
    siblings = [
        item for item in (sibling_fields or [])
        if isinstance(item, str) and item and item != info.field_name
    ]

    seed_cases: list[tuple[str, str]] = [
        (info.field_name, (info.original_value or ("A" * 128))[:field_cap]),
    ]
    longest_survived = _longest_survived_seed(
        equivalence_bundle, attack_results, info, field_cap,
    )
    if longest_survived:
        seed_cases.append((info.field_name, longest_survived))

    start = time.monotonic()
    executed = 0
    since_restart = 0
    restarts = 0
    effective_budget = float(budget_seconds)
    effective_max = int(max_requests)
    adaptive_applied = False
    deadline_reserve = (
        90.0 if (deadline is not None and (deadline - start) > 180.0) else 0.0
    )
    tokens = ["\x00", "%s", "%n", "<", ">", "&", "\""]
    marker = info.marker or "/tmp/eq_cmd_marker"
    shell_payloads = [
        f";>{marker};#",
        f"|>{marker}",
        f"&&>{marker}",
        f"`>{marker}`",
        f"$(>{marker})",
        f"\n>{marker}\n",
        f";${{IFS}}>{marker};",
    ]

    unrelated_baseline_crashes: list[dict] = []

    while executed < effective_max and (time.monotonic() - start) < effective_budget:
        if deadline is not None and (deadline - time.monotonic()) <= deadline_reserve:
            break
        base_field, base_val = seed_cases[executed % len(seed_cases)]
        target_field = base_field
        if info.outcome == "command_injection_marker":
            mutated = (base_val or "1")[:min(field_cap, 64)]
            ops = ["inject_shell_meta", "inject_token", "sibling_shift"]
        else:
            power = min(field_cap, 2 ** rng.randint(4, 11))
            mutated = base_val or "A"
            if len(mutated) < power:
                mutated = (mutated * ((power // max(1, len(mutated))) + 1))[:power]
            else:
                mutated = mutated[:power]
            ops = ["power_len", "inject_token", "sibling_shift"]
        op = rng.choice(ops)
        if op == "inject_shell_meta":
            inject = rng.choice(shell_payloads)
            candidate_mut = ("1" + inject)[:field_cap]
            if protocol_allows_payload(info, candidate_mut):
                mutated = candidate_mut
        elif op == "inject_token":
            tok = rng.choice(tokens)
            pos = rng.randint(0, len(mutated))
            candidate_mut = (mutated[:pos] + tok + mutated[pos:])[:field_cap]
            if protocol_allows_payload(info, candidate_mut):
                mutated = candidate_mut
        elif op == "sibling_shift" and siblings and info.field_kind not in {
            "xml_tag_name", "path_segment", "ssdp_st",
            "dhcp_hostname", "netbios_extra_payload", "l2tp_avp",
        }:
            target_field = rng.choice(siblings)
            if info.outcome == "command_injection_marker":
                inject = rng.choice(shell_payloads)
                candidate_mut = ("1" + inject)[:field_cap]
                if protocol_allows_payload(info, candidate_mut):
                    mutated = candidate_mut

        if not protocol_allows_payload(info, mutated):
            mutated = "1"
        req = mutate_request_field(
            info,
            field_name=target_field,
            value=mutated,
            replace_original_with_sibling=(target_field != info.field_name),
        )
        case = build_equivalence_case(
            f"mut-{executed + 1}", "mutation", f"mutation:{op}", info, req,
        )
        res = _execute_case(
            control, case, phase="candidate", exit_timeout=exit_timeout, deadline=deadline,
        )
        executed += 1
        since_restart += 1
        if not adaptive_applied and executed >= 2:
            avg_req = (time.monotonic() - start) / executed
            if avg_req > 3.0:
                effective_budget = min(effective_budget, 60.0)
                cap = max(1, min(batch_size - 1, 16)) if batch_size > 1 else 16
                effective_max = min(effective_max, cap)
            elif avg_req > 1.5:
                effective_budget = min(effective_budget, 90.0)
                effective_max = min(effective_max, 40)
            adaptive_applied = True

        if (res["marker_created"]
                or (is_semantic_violation_outcome(info.outcome)
                    and res.get("violation_observed"))
                or (res["crashed"]
                    and info.outcome != "command_injection_marker"
                    and not is_semantic_violation_outcome(info.outcome))):
            _triage_candidate_failure(
                control,
                info=info,
                eq_class=f"mutation:{op}",
                failing_field=target_field,
                failing_value=mutated,
                fallback_case=case,
                expected_sha=expected_sha,
                logs=logs,
                archive_filename="archived-mutations.json",
                baseline=baseline,
                candidate=candidate,
                target_rel=target_rel,
                transaction=transaction,
                exit_timeout=exit_timeout,
                deadline=deadline,
            )
        elif res["crashed"]:
            unrelated = _check_command_injection_crash(
                control,
                case=case,
                eq_class=f"mutation:{op}",
                info=info,
                expected_sha=expected_sha,
                baseline=baseline,
                candidate=candidate,
                target_rel=target_rel,
                transaction=transaction,
                exit_timeout=exit_timeout,
                deadline=deadline,
            )
            if unrelated is not None:
                unrelated_baseline_crashes.append(unrelated)
                since_restart = 0
                continue
            _triage_candidate_failure(
                control,
                info=info,
                eq_class=f"mutation:{op}",
                failing_field=target_field,
                failing_value=mutated,
                fallback_case=case,
                expected_sha=expected_sha,
                logs=logs,
                archive_filename="archived-mutations.json",
                baseline=baseline,
                candidate=candidate,
                target_rel=target_rel,
                transaction=transaction,
                exit_timeout=exit_timeout,
                deadline=deadline,
            )

        if res["transport_error"] or res.get("target_exited") or since_restart >= batch_size:
            _restart_and_verify_sha(control, expected_sha, transaction=transaction)
            restarts += 1
            since_restart = 0

    return {
        "executed": executed,
        "restarts": restarts,
        "elapsed_seconds": round(time.monotonic() - start, 3),
        "effective_budget_seconds": effective_budget,
        "effective_max_requests": effective_max,
        "unrelated_baseline_crashes": unrelated_baseline_crashes,
        "passed": True,
        "archived": [],
    }


def _normal_oracle_quality(
    normal_cases: list[dict],
    baseline_sigs: dict[str, list[dict]],
    baseline_unanswerable: list[str],
) -> str:
    if not normal_cases:
        return "none"
    unans_set = set(baseline_unanswerable)
    if len(unans_set) >= len(normal_cases):
        return "unanswerable"
    answered = [
        sample
        for case in normal_cases
        if case["id"] not in unans_set
        for sample in baseline_sigs.get(case["id"], [])
        if sample.get("status") is not None
    ]
    if not answered:
        return "none"
    if any(
        int(sample.get("body_length") or 0) > 0
        or sample.get("static_headers")
        or sample.get("cookies")
        for sample in answered
    ):
        return "strong"
    return "weak_empty_body"


def _probe_co_occurring_fields(
    control: SessionControl,
    *,
    info: TriggerInfo | None,
    sibling_fields: list[str] | tuple[str, ...] | None,
    capacity: int | None,
    candidate_sha: str,
    logs: Path,
    baseline: Path | None,
    candidate: Path | None,
    target_rel: str | None,
    transaction: str | None,
    exit_timeout: float,
    deadline: float | None,
) -> tuple[list[dict], list[dict]]:
    if info is None or info.field_kind in {
        "xml_tag_name", "path_segment", "ssdp_st",
        "dhcp_hostname", "netbios_extra_payload", "l2tp_avp",
    }:
        return [], []
    co_fields = extract_co_occurring_fields(
        info,
        exclude=set(sibling_fields or ()) | {info.field_name},
        limit=2,
    )
    if not co_fields:
        return [], []
    field_cap = max(1, protocol_field_cap(info))
    probe_payload = (info.original_value or ("A" * max(64, (capacity or 64) * 2)))[:field_cap]
    if not protocol_allows_payload(info, probe_payload):
        return [], []

    probes: list[dict] = []
    unrelated: list[dict] = []
    for co_field in co_fields:
        req = mutate_request_field(
            info,
            field_name=co_field,
            value=probe_payload,
            replace_original_with_sibling=True,
        )
        case = build_equivalence_case(
            f"eq-co-field-{co_field}", "attack", f"co_field:{co_field}", info, req,
        )
        res = _execute_case(
            control, case, phase="candidate", exit_timeout=exit_timeout, deadline=deadline,
        )
        if not res["crashed"] and not res["marker_created"]:
            probes.append({"field": co_field, "status": "safe"})
            if res.get("target_exited"):
                _restart_and_verify_sha(control, candidate_sha, transaction=transaction)
            continue

        baseline_also_failed = False
        if baseline is not None and target_rel is not None:
            with _baseline_phase(
                control, baseline, candidate, target_rel, transaction=transaction,
            ):
                base_res = _execute_case(
                    control, case, phase="baseline", exit_timeout=exit_timeout, deadline=deadline,
                )
            baseline_also_failed = (
                (res["marker_created"] and base_res["marker_created"])
                or (res["crashed"] and base_res["crashed"])
            )
        if baseline_also_failed:
            entry = {
                "field": co_field,
                "status": "unrelated_baseline_vuln",
                "crashed": bool(res["crashed"]),
                "marker_created": bool(res["marker_created"]),
            }
            probes.append(entry)
            unrelated.append(entry)
            continue

        save_json(logs / "equivalence-report.json", {
            "status": "validation_failed_regression",
            "failed_case": case["id"],
            "equivalence_class": case["equivalence_class"],
            "field": co_field,
        })
        _raise_validation_error(
            "validation_failed_regression",
            f"Co-occurring sibling field probe failed on candidate: {co_field}",
            details={
                "verification_class": "validation_failed_regression",
                "equivalence_class": case["equivalence_class"],
                "field": co_field,
            },
        )
    return probes, unrelated


def run_equivalence_validation(
    control: SessionControl,
    *,
    plan: dict,
    logs: Path,
    capacity: int | None = None,
    capacity_status: str | None = None,
    sibling_fields: list[str] | tuple[str, ...] | None = None,
    trigger_field: str | None = None,
    baseline: Path | None = None,
    candidate: Path | None = None,
    target_rel: str | None = None,
    transaction: str | None = None,
    exit_timeout: float = 10.0,
    deadline: float | None = None,
    length_tolerance: float = DEFAULT_LENGTH_TOLERANCE,
    baseline_repeats: int = DEFAULT_BASELINE_REPEATS,
    mutation_budget_seconds: float = DEFAULT_MUTATION_BUDGET_SECONDS,
    mutation_max_requests: int = DEFAULT_MUTATION_MAX_REQUESTS,
    mutation_batch_size: int = DEFAULT_MUTATION_BATCH_SIZE,
    baseline_normal_signatures: dict[str, list[dict]] | None = None,
    skip_mutation: bool = False,
) -> dict:
    """Execute equivalence generation, normal differential denoising, and bounded mutation."""
    logs.mkdir(parents=True, exist_ok=True)
    bundle = generate_equivalence_cases(
        plan,
        capacity=capacity,
        capacity_status=capacity_status,
        sibling_fields=sibling_fields,
        trigger_field=trigger_field,
    )
    info: TriggerInfo | None = bundle.get("trigger_info")
    candidate_sha = control.target_sha()

    attack_results: list[dict] = []
    unrelated_attack_crashes: list[dict] = []
    invalid_request_count = 0
    save_json(logs / "equivalence-progress.json", {"stage": "attack", "total": len(bundle["attack"])})
    for case in bundle["attack"]:
        _ensure_live_target(control, candidate_sha, transaction=transaction)
        res = _execute_case(
            control, case, phase="candidate", exit_timeout=exit_timeout, deadline=deadline,
        )
        if res.get("invalid_request"):
            invalid_request_count += 1
        attack_results.append(res)
        if (res["marker_created"]
                or (info is not None
                    and is_semantic_violation_outcome(info.outcome)
                    and res.get("violation_observed"))
                or (res["crashed"]
                    and (info is None or (
                        info.outcome != "command_injection_marker"
                        and not is_semantic_violation_outcome(info.outcome))))):
            assert info is not None
            failing_field, failing_value = _extract_case_field_and_value(case, info)
            if (res["crashed"] and not res["marker_created"]
                    and case.get("equivalence_class") in {
                        "encoding:field_upper", "encoding:field_mixed",
                    }):
                omitted_fault = _check_renamed_field_baseline_crash(
                    control,
                    case=case,
                    eq_class=case["equivalence_class"],
                    failing_field=failing_field,
                    info=info,
                    expected_sha=candidate_sha,
                    baseline=baseline,
                    candidate=candidate,
                    target_rel=target_rel,
                    transaction=transaction,
                    exit_timeout=exit_timeout,
                    deadline=deadline,
                )
                if omitted_fault is not None:
                    unrelated_attack_crashes.append(omitted_fault)
                    continue
            _triage_candidate_failure(
                control,
                info=info,
                eq_class=case["equivalence_class"],
                failing_field=failing_field,
                failing_value=failing_value,
                fallback_case=case,
                expected_sha=candidate_sha,
                logs=logs,
                archive_filename="archived-attacks.json",
                baseline=baseline,
                candidate=candidate,
                target_rel=target_rel,
                transaction=transaction,
                exit_timeout=exit_timeout,
                deadline=deadline,
                extra_report={"attack_results": attack_results},
            )
        elif res["crashed"]:
            assert info is not None
            failing_field, failing_value = _extract_case_field_and_value(case, info)
            if case.get("equivalence_class") in {
                "encoding:field_upper", "encoding:field_mixed",
            }:
                omitted_fault = _check_renamed_field_baseline_crash(
                    control,
                    case=case,
                    eq_class=case["equivalence_class"],
                    failing_field=failing_field,
                    info=info,
                    expected_sha=candidate_sha,
                    baseline=baseline,
                    candidate=candidate,
                    target_rel=target_rel,
                    transaction=transaction,
                    exit_timeout=exit_timeout,
                    deadline=deadline,
                )
                if omitted_fault is not None:
                    unrelated_attack_crashes.append(omitted_fault)
                    continue
            unrelated = _check_command_injection_crash(
                control,
                case=case,
                eq_class=case["equivalence_class"],
                info=info,
                expected_sha=candidate_sha,
                baseline=baseline,
                candidate=candidate,
                target_rel=target_rel,
                transaction=transaction,
                exit_timeout=exit_timeout,
                deadline=deadline,
            )
            if unrelated is not None:
                unrelated_attack_crashes.append(unrelated)
                continue
            _triage_candidate_failure(
                control,
                info=info,
                eq_class=case["equivalence_class"],
                failing_field=failing_field,
                failing_value=failing_value,
                fallback_case=case,
                expected_sha=candidate_sha,
                logs=logs,
                archive_filename="archived-attacks.json",
                baseline=baseline,
                candidate=candidate,
                target_rel=target_rel,
                transaction=transaction,
                exit_timeout=exit_timeout,
                deadline=deadline,
                extra_report={"attack_results": attack_results},
            )
        elif res.get("target_exited"):
            _restart_and_verify_sha(control, candidate_sha, transaction=transaction)
    co_occurring_probes, unrelated_sibling_findings = _probe_co_occurring_fields(
        control,
        info=info,
        sibling_fields=sibling_fields,
        capacity=capacity,
        candidate_sha=candidate_sha,
        logs=logs,
        baseline=baseline,
        candidate=candidate,
        target_rel=target_rel,
        transaction=transaction,
        exit_timeout=exit_timeout,
        deadline=deadline,
    )
    save_json(logs / "equivalence-progress.json", {"stage": "normal", "attack_done": len(attack_results)})

    normal_results: list[dict] = []
    candidate_sigs: dict[str, dict] = {}
    baseline_sigs = dict(baseline_normal_signatures or {})
    prefetched_baseline_sigs: dict[str, list[dict]] = {}
    baseline_crashed_cases: set[str] = set()
    if bundle["normal"]:
        for case in bundle["normal"]:
            _ensure_live_target(control, candidate_sha, transaction=transaction)
            res = _execute_case(
                control, case, phase="candidate", exit_timeout=exit_timeout, deadline=deadline,
            )
            if res["crashed"]:
                baseline_also_crashed = False
                if baseline is not None and target_rel is not None:
                    with _baseline_phase(
                        control, baseline, candidate, target_rel, transaction=transaction,
                    ):
                        base_crash_res = _execute_case(
                            control, case, phase="baseline",
                            exit_timeout=exit_timeout, deadline=deadline,
                        )
                    baseline_also_crashed = bool(base_crash_res["crashed"])
                    if baseline_also_crashed:
                        prefetched_baseline_sigs[case["id"]] = [base_crash_res["signature"]]
                        baseline_crashed_cases.add(case["id"])
                if not baseline_also_crashed:
                    save_json(logs / "equivalence-report.json", {
                        "status": "validation_failed_regression",
                        "failed_case": case["id"],
                        "equivalence_class": case["equivalence_class"],
                        "candidate_results": {case["id"]: res},
                    })
                    _raise_validation_error(
                        "validation_failed_regression",
                        f"Normal equivalence case crashed candidate: {case['id']}",
                        details={
                            "verification_class": "validation_failed_regression",
                            "equivalence_class": case["equivalence_class"],
                            "minimized_request": case.get("trigger_request"),
                        },
                    )
            candidate_sigs[case["id"]] = res["signature"]
            if res.get("target_exited") and case["id"] not in baseline_crashed_cases:
                _restart_and_verify_sha(control, candidate_sha, transaction=transaction)

    save_json(logs / "equivalence-progress.json", {"stage": "mutation", "normal_done": len(candidate_sigs)})
    if skip_mutation:
        mutation_summary = {
            "executed": 0,
            "restarts": 0,
            "elapsed_seconds": 0.0,
            "passed": True,
            "skipped": "already_verified_in_round",
            "archived": [],
        }
    else:
        mutation_summary = run_bounded_mutation(
            control,
            plan=plan,
            equivalence_bundle=bundle,
            attack_results=attack_results,
            logs=logs,
            baseline=baseline,
            candidate=candidate,
            target_rel=target_rel,
            transaction=transaction,
            exit_timeout=exit_timeout,
            deadline=deadline,
            budget_seconds=mutation_budget_seconds,
            max_requests=mutation_max_requests,
            batch_size=mutation_batch_size,
            sibling_fields=sibling_fields,
        )

    save_json(logs / "equivalence-progress.json", {"stage": "baseline", "mutation_executed": mutation_summary.get("executed")})
    baseline_unanswerable: list[str] = []
    if bundle["normal"]:
        if not baseline_sigs and baseline is not None and target_rel is not None:
            with _baseline_phase(
                control, baseline, candidate, target_rel, transaction=transaction,
            ):
                for case in bundle["normal"]:
                    if case["id"] in prefetched_baseline_sigs:
                        baseline_sigs[case["id"]] = prefetched_baseline_sigs[case["id"]]
                        continue
                    samples: list[dict] = []
                    for _ in range(max(1, baseline_repeats)):
                        base_res = _execute_case(
                            control,
                            case,
                            phase="baseline",
                            exit_timeout=exit_timeout,
                            deadline=deadline,
                        )
                        sig = base_res["signature"]
                        samples.append(sig)
                        if base_res["crashed"]:
                            baseline_crashed_cases.add(case["id"])
                            control.restart(transaction=transaction)
                            if sig.get("status") is None and not sig.get("body_length"):
                                break
                        elif sig.get("status") is None and not sig.get("body_length"):
                            break
                        elif base_res["transport_error"] or base_res.get("target_exited"):
                            control.restart(transaction=transaction)
                    baseline_sigs[case["id"]] = samples

        baseline_unanswerable = [
            case["id"] for case in bundle["normal"]
            if case["id"] in baseline_crashed_cases or (
                baseline_sigs.get(case["id"])
                and all(
                    sample.get("status") is None and not sample.get("body_length")
                    for sample in baseline_sigs[case["id"]]
                )
            )
        ]
        for case in bundle["normal"]:
            if case["id"] in baseline_unanswerable:
                normal_results.append({
                    "id": case["id"],
                    "passed": True,
                    "reason": "baseline_faults_on_normal_case",
                    "note": (
                        "the unpatched baseline returns nothing for this "
                        "request; it cannot serve as a behavioural oracle"
                    ),
                })
                continue
            diff = compare_normal_responses(
                baseline_sigs.get(case["id"], []),
                candidate_sigs[case["id"]],
                length_tolerance=length_tolerance,
            )
            normal_results.append({"id": case["id"], **diff})
            if not diff["passed"]:
                save_json(logs / "equivalence-report.json", {
                    "status": "validation_failed_regression",
                    "failed_case": case["id"],
                    "diff": diff,
                })
                _raise_validation_error(
                    "validation_failed_regression",
                    f"Normal differential check failed: {case['id']} ({diff['reason']})",
                    details={
                        "verification_class": "validation_failed_regression",
                        "equivalence_class": case["equivalence_class"],
                        "diff": diff,
                    },
                )

    status = "passed" if bundle["evidence_complete"] else "skipped_incomplete_evidence"
    if bundle["evidence_complete"] and attack_results:
        coverage_tier = "full"
    elif attack_results or normal_results:
        coverage_tier = "partial"
    else:
        coverage_tier = "skipped"
    oracle_quality = _normal_oracle_quality(
        bundle["normal"], baseline_sigs, baseline_unanswerable,
    )
    covered_classes = sorted({
        *(c["equivalence_class"] for c in bundle["attack"]),
        *(c["equivalence_class"] for c in bundle["normal"]),
    })
    report = {
        "status": status,
        "coverage_tier": coverage_tier,
        "normal_oracle_quality": oracle_quality,
        "evidence_complete": bundle["evidence_complete"],
        "trigger_carrier": info.field_kind if info else None,
        "trigger_field": info.field_name if info else None,
        "covered_classes": covered_classes,
        "uncovered_classes": bundle["uncovered_classes"],
        "missing_reasons": bundle["missing_reasons"],
        "inapplicable_classes": bundle.get("inapplicable_classes", []),
        "invalid_request_count": invalid_request_count,
        "attack_count": len(attack_results),
        "co_occurring_probes": co_occurring_probes,
        "unrelated_sibling_findings": unrelated_sibling_findings,
        "unrelated_baseline_crashes": [
            *unrelated_attack_crashes,
            *mutation_summary.get("unrelated_baseline_crashes", []),
        ],
        "normal_results": normal_results,
        "mutation": mutation_summary,
        "candidate_sha256": candidate_sha,
    }
    save_json(logs / "equivalence-report.json", report)
    return report
