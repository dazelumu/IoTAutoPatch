"""Declarative HTTP tests with a baseline oracle.

Three kinds, mirroring the C-source pipeline's taxonomy:
  regression    - must PASS on the original (baseline) firmware
  vulnerability - must trigger a fatal exit on the original firmware
                  (the same fault class the reproduction confirmed)
  independent   - holdout split; never shown to the model during repair,
                  executed only in final verification

A test is pure data (request + expectation); the executor delivers it through
the session channel and compares against observed facts. The baseline oracle
runs each test against the ORIGINAL target before any repair: pass-kind tests
must pass, crash-kind tests must produce an attributable fatal exit. Only a
test whose baseline behaved exactly as declared can later judge a candidate.
"""
from __future__ import annotations

import copy
import json
import re
import time
from pathlib import Path

from ..config import RepairError
from ..storage import save_json
from .http import http_status, parse_response
from .protocol import (HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                       HTTP_ASCII_GET_HEAD_PORT80,
                       HTTP_ASCII_HNAP_SESSION_PORT80,
                       HTTP_ASCII_HNAP_SOAPACTION_PORT80,
                       HTTP_ASCII_SOAP_MULTI_PORT, HNAP_PATH,
                       RTSP_ASCII_PORT554, STEP_PROTOCOLS,
                       UDP_ASCII_SSDP_MSEARCH_PORT1900,
                       UDP_DHCP_PORT67,
                       UDP_L2TP_PORT1701,
                       UDP_NETBIOS_PORT137,
                       UDP_SNMP_V2C_GET_PORT161, protocol_driver)
from .semantic_oracle import (SEMANTIC_STEP_EXPECTATION,
                              is_semantic_violation_outcome,
                              semantic_scenario_passed)
from .rehost import (FATAL_SIGNALS, SessionControl, deliver_request,
                     observe_exits, timeout_within_deadline)

TEST_KINDS = ("regression", "vulnerability", "independent")
MAX_TESTS = 50
TEST_ID = re.compile(r"[a-z0-9_-]{1,64}")
COMPLETE_RECEIVE_STATES = frozenset({"eof", "response", "complete", "timeout"})


def delivery_complete(delivery: dict) -> bool:
    """Whether the HTTP tunnel observed a complete response.

    A close-delimited response received on a socket timeout is incomplete, but
    ``timeout`` can be accepted when ``http_complete`` proves complete
    Content-Length, chunked, HEAD, 204, or 304 framing.
    """
    receive = delivery.get("receive")
    if receive == "timeout":
        return delivery.get("http_complete") is True
    return (receive in COMPLETE_RECEIVE_STATES
            and delivery.get("http_complete", True) is True)


_timeout_within_deadline = timeout_within_deadline
_observe_exits = observe_exits


def _is_marker_absent_pass_control(steps: list[dict]) -> bool:
    """True when steps contain only setup responses followed by marker_absent checks."""
    if not steps:
        return False
    seen_absent = False
    for step in steps:
        expect = step.get("expect", "response")
        if expect == "marker_absent":
            seen_absent = True
        elif expect == "response" and not seen_absent:
            continue
        else:
            return False
    return seen_absent


def _step_identity(step: dict) -> dict:
    item = {key: step.get(key) for key in (
        "id", "method", "path", "host", "port", "referer", "form",
        "content_type", "capture_cookies", "capture_fields", "expect",
        "accept_timeout", "st", "man", "mx",
        "community", "oids", "request_id", "cseq", "session", "transport_hdr",
        "headers", "json_body", "raw_body",
        "client_mac", "xid", "ciaddr", "broadcast", "hostname",
        "requested_ip", "server_id", "vendor_specific_hex",
        "tunnel_id", "session_id", "ns", "nr", "host_name",
        "assigned_tunnel_id", "receive_window_size", "vendor_name", "await_peer_sccrq",
        "name", "name_type", "pad_char", "transaction_id", "flags",
        "extra_payload_hex")}
    # validate_steps supplies this default whenever a form is present.  A
    # model may either omit it or spell the exact default explicitly; both
    # produce identical wire bytes and must not fail verbatim matching.
    if item.get("form") and item.get("content_type") == \
            "application/x-www-form-urlencoded":
        item["content_type"] = None
    return item


def required_trigger_scenarios(reproduction: dict, plan: dict | None) -> list[dict]:
    """Build controller-owned scenarios that generated tests must preserve.

    Model calls are stateless.  The reproduction summary is useful feedback,
    but a marker vulnerability test must replay the exact authenticated plan
    prefix through the confirmed trigger, including dynamic capture fields.
    """
    if not isinstance(plan, dict):
        return []
    marker_mode = reproduction.get("outcome") == "command_injection_marker"
    semantic_mode = is_semantic_violation_outcome(reproduction.get("outcome"))
    plan_protocol = plan.get("protocol", HTTP_ASCII_GET_HEAD_PORT80)
    stateful_crash_mode = (
        reproduction.get("outcome") == "fatal_exit"
        and plan_protocol in STEP_PROTOCOLS)
    confirmed_ids = list(reproduction.get("confirmed_ids") or [])
    if not confirmed_ids:
        confirmed_ids = list(plan.get("confirmations") or [])
    scenarios = []
    steps = plan.get("requests")
    if not isinstance(steps, list):
        return scenarios
    for trigger_id in confirmed_ids:
        prefix = []
        found = False
        for step in steps:
            if not isinstance(step, dict):
                break
            prefix.append(step)
            if step.get("id") == trigger_id:
                found = True
                break
        if not found:
            continue
        if marker_mode or stateful_crash_mode or semantic_mode:
            from .http_multi_step import validate_steps
            scenario = {
                "protocol": plan_protocol,
                "steps": validate_steps(
                    prefix, protocol=plan_protocol),
            }
            if marker_mode:
                scenario["marker"] = reproduction.get("marker") or plan.get("marker")
        else:
            trigger = prefix[-1]
            if plan_protocol == HTTP_ASCII_HNAP_SOAPACTION_PORT80:
                request = {key: value for key, value in trigger.items()
                           if key not in {"id", "expect"}}
                protocol_driver(plan_protocol).validate_request(request)
                # HNAP's wire contract has fixed defaults. Materialize them on
                # both controller and model copies so semantically identical
                # requests compare equal without retyping context-sensitive
                # payload fields.
                request = {"method": "POST", "path": HNAP_PATH, **request}
                scenario = {"protocol": plan_protocol, "request": request}
            else:
                scenario = {
                    "protocol": HTTP_ASCII_GET_HEAD_PORT80,
                    "request": {key: trigger[key] for key in ("method", "path")
                                if key in trigger},
                }
        scenarios.append(scenario)
    return scenarios


def _validate_hnap_request(request: object) -> dict:
    """Validate and preserve the closed HNAP request representation."""
    if not isinstance(request, dict):
        raise RepairError("model_output_invalid",
                          "HNAP tests require a request object")
    if request.get("method", "POST") != "POST":
        raise RepairError(
            "model_output_invalid",
            "protocol_method_mismatch: HNAP protocol tests require POST; "
            "a standalone GET/HEAD control must use "
            "http-ascii-get-head-port80 or omit protocol to select that "
            "default")
    action = request.get("soap_action")
    # A long repeated action is controller-representable without expanding it.
    # Rejecting expanded runs here keeps model output bounded and preserves the
    # exact compact object used by reproduction.
    if isinstance(action, str) and re.search(r"(.)\1{127,}", action):
        raise RepairError(
            "model_output_invalid",
            "A long repeated SOAPAction must stay compact: "
            '{"prefix":string,"text":string,"count":integer}')
    try:
        protocol_driver(HTTP_ASCII_HNAP_SOAPACTION_PORT80).validate_request(
            request)
    except RepairError as exc:
        raise RepairError("model_output_invalid", str(exc)) from exc
    return {"method": "POST", "path": HNAP_PATH, **request}


def _inherit_confirmed_step_timing(steps: object,
                                   scenarios: list[dict]) -> object:
    """Carry confirmed response-framing semantics into copied pass steps.

    A model may correctly reuse a confirmed GET/POST path but omit the neutral
    ``accept_timeout`` framing fact observed during reproduction.  That turns
    a known complete framed timeout into a false ``incomplete_response`` in
    the baseline oracle.  Missing timing/assertion fields are inherited only
    when method and path match a confirmed step; an explicit contradictory
    false remains an error.
    """
    if not isinstance(steps, list):
        return steps
    sources: dict[tuple[str, str], dict] = {}
    for scenario in scenarios:
        candidate_steps = scenario.get("steps")
        if not isinstance(candidate_steps, list):
            continue
        for step in candidate_steps:
            if (isinstance(step, dict)
                    and step.get("accept_timeout") is True
                    and isinstance(step.get("method"), str)
                    and isinstance(step.get("path"), str)):
                sources[(step["method"], step["path"])] = step
    if not sources:
        return steps
    result = []
    for step in steps:
        if not isinstance(step, dict):
            result.append(step)
            continue
        source = sources.get((step.get("method"), step.get("path")))
        if source is None:
            result.append(step)
            continue
        item = dict(step)
        if item.get("accept_timeout") is False:
            raise RepairError(
                "model_output_invalid",
                "A pass test reusing a confirmed request path cannot "
                "contradict its observed accept_timeout=true framing")
        item.setdefault("accept_timeout", True)
        if item.get("statuses") is None:
            item["statuses"] = list(source.get("statuses") or [])
        if not item.get("contains") and source.get("contains"):
            item["contains"] = source["contains"]
        result.append(item)
    return result


def _reject_collapsed_framed_step(request: dict,
                                  scenarios: list[dict]) -> None:
    """A request needing an authenticated/timeout-framed prefix cannot be
    collapsed into a standalone request using the default HTTP driver."""
    for scenario in scenarios:
        steps = scenario.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if (isinstance(step, dict)
                    and step.get("accept_timeout") is True
                    and step.get("method") == request.get("method", "GET")
                    and step.get("path") == request.get("path")):
                raise RepairError(
                    "model_output_invalid",
                    "A confirmed multi-step request with accept_timeout=true "
                    "must be replayed as its complete step scenario; do not "
                    "collapse it to a standalone request")


def _normalize_step_aliases(steps: object) -> object:
    """Accept one unambiguous spelling used by models for form content type.

    ``form_encoding`` is mapped to the contract's ``content_type`` before the
    closed field validation.  No new field values or request semantics are
    accepted here; ``validate_steps`` remains the authority.
    """
    if not isinstance(steps, list):
        return steps
    normalized = []
    for step in steps:
        if not isinstance(step, dict) or "form_encoding" not in step:
            normalized.append(step)
            continue
        item = dict(step)
        encoding = item.pop("form_encoding")
        if "content_type" in item and item["content_type"] != encoding:
            raise RepairError("model_output_invalid",
                              "form_encoding conflicts with content_type")
        item["content_type"] = encoding
        normalized.append(item)
    return normalized


def _canonical_confirmed_trigger(steps: list[dict] | None, entry: dict,
                                 scenarios: list[dict]) -> list[dict] | None:
    """Materialize a model-identified trigger from controller-owned bytes.

    A model batch must still explicitly choose the confirmed vulnerability
    trigger.  Once its marker and final request identity (method, path and
    form values) match a reproduced scenario, missing default spelling such
    as host or per-step expect is filled from the authoritative reproduction
    plan rather than trusting a retyped prefix.  A changed payload or path is
    not canonicalized and later fails the verbatim-scenario check.
    """
    if entry.get("kind") != "vulnerability" or not isinstance(steps, list):
        return steps
    for required in scenarios:
        expected_steps = required.get("steps")
        if not isinstance(expected_steps, list) or not expected_steps:
            continue
        final = expected_steps[-1]
        actual_final = steps[-1] if steps else {}
        if not isinstance(final, dict) or not isinstance(actual_final, dict):
            continue
        if (entry.get("expect") in {"marker", "fatal_exit", "violation_eliminated"}
                and entry.get("marker") == required.get("marker")
                and actual_final.get("method", "GET") == final.get("method", "GET")
                and actual_final.get("path") == final.get("path")
                and actual_final.get("form") == final.get("form")
                and actual_final.get("st") == final.get("st")
                and actual_final.get("oids") == final.get("oids")
                and actual_final.get("community") == final.get("community")
                and actual_final.get("headers") == final.get("headers")
                and actual_final.get("json_body") == final.get("json_body")
                and actual_final.get("raw_body") == final.get("raw_body")):
            return list(expected_steps)
    return steps


def _reuses_confirmed_trigger(test: dict, scenarios: list[dict]) -> bool:
    """Whether a must-pass test replays a confirmed malicious trigger.

    Pass tests establish normal behavior. Replaying the confirmed marker or
    crash request cannot pass on the baseline by construction, so returning
    such a test is a test-design error rather than an oracle outcome the
    model should guess about. Sharing a benign prefix remains allowed.
    """
    for scenario in scenarios:
        if not isinstance(scenario, dict):
            continue
        required_steps = scenario.get("steps")
        if isinstance(required_steps, list) and required_steps:
            actual_steps = test.get("steps")
            if not isinstance(actual_steps, list):
                continue
            expected = [_step_identity(step) for step in required_steps]
            actual = [_step_identity(step) for step in actual_steps]
            if (len(actual) >= len(expected)
                    and actual[:len(expected)] == expected):
                return True
        elif scenario.get("request") is not None \
                and test.get("request") == scenario.get("request"):
            return True
    return False


def validate_tests(data, *, stage: str = "generate-tests",
                   required_trigger_scenarios: list[dict] | None = None) -> list[dict]:
    """Structural validation of a model test batch. Returns sanitized tests."""
    if not isinstance(data, dict) or set(data) - {"tests", "rationale"}:
        raise RepairError("model_output_invalid",
                          "Test batch must contain exactly tests (+ optional rationale)")
    entries = data.get("tests")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_TESTS:
        raise RepairError("model_output_invalid",
                          f"Between 1 and {MAX_TESTS} tests required")
    seen: set[str] = set()
    clean = []
    for raw_entry in entries:
        if not isinstance(raw_entry, dict):
            raise RepairError("model_output_invalid",
                              "Each test entry must be a JSON object")
        entry = dict(raw_entry)
        for harmless_key in ("rationale", "note", "notes", "explanation"):
            entry.pop(harmless_key, None)
        extra_fields = set(entry) - {
            "id", "kind", "expect", "basis", "request", "response",
            "protocol", "steps", "marker"}
        if extra_fields:
            raise RepairError(
                "model_output_invalid",
                f"Unexpected test fields: {', '.join(sorted(extra_fields))}. "
                "Allowed fields: id, kind, expect, basis, request, steps, "
                "response, protocol, marker")
        ident = entry.get("id")
        if not isinstance(ident, str) or not TEST_ID.fullmatch(ident):
            raise RepairError("model_output_invalid",
                              "Test id must match [a-z0-9_-]{1,64}")
        if ident in seen:
            raise RepairError("model_output_invalid", f"Duplicate test id: {ident}")
        seen.add(ident)
        kind = entry.get("kind")
        if kind not in TEST_KINDS:
            raise RepairError("model_output_invalid",
                              f"Test kind must be one of {list(TEST_KINDS)}")
        expect = entry.get("expect")
        if expect not in ("pass", "fatal_exit", "marker", "violation_eliminated"):
            raise RepairError("model_output_invalid",
                              "expect must be pass, fatal_exit, marker or violation_eliminated")
        if kind == "regression" and expect != "pass":
            raise RepairError("model_output_invalid",
                              "regression tests must expect pass")
        if kind == "vulnerability" and expect not in ("fatal_exit", "marker", "violation_eliminated"):
            raise RepairError("model_output_invalid",
                              "vulnerability tests must expect fatal_exit, marker or violation_eliminated")
        basis = entry.get("basis")
        if not isinstance(basis, str) or not 1 <= len(basis) <= 1000:
            raise RepairError("model_output_invalid",
                              "basis must be 1..1000 chars of evidence reasoning")
        request = entry.get("request")
        steps = entry.get("steps")
        protocol = entry.get("protocol", HTTP_ASCII_GET_HEAD_PORT80)
        if protocol in {"http", "https", "get-head", "default"}:
            # Common model shorthand for the implicit standalone HTTP driver.
            # Normalize it before request validation so the same output is not
            # rejected after the model has already corrected unrelated fields.
            protocol = HTTP_ASCII_GET_HEAD_PORT80
            entry["protocol"] = protocol
        if (request is not None and steps is not None
                and ((isinstance(request, dict) and not request)
                     or steps == [])):
            # Models commonly add an empty request/steps placeholder beside
            # the other representation.  An empty placeholder carries no
            # semantics, so drop it; two non-empty representations remain
            # ambiguous and are rejected below.
            if isinstance(request, dict) and not request:
                request = None
            if steps == []:
                steps = None
        if (request is None) == (steps is None):
            raise RepairError("model_output_invalid",
                              "Test requires exactly one of request or steps")
        if request is not None:
            if protocol == HTTP_ASCII_HNAP_SOAPACTION_PORT80:
                request = _validate_hnap_request(request)
            elif protocol == HTTP_ASCII_GET_HEAD_PORT80:
                if (not isinstance(request, dict)
                        or set(request) - {"method", "path"}):
                    raise RepairError("model_output_invalid",
                                      "Test request needs method/path only")
                from .rehost import request_bytes
                request_bytes({"method": request.get("method", "GET"),
                               "path": request.get("path")})
            else:
                raise RepairError(
                    "model_output_invalid",
                    "Standalone requests require the GET/HEAD or HNAP "
                    "protocol; form/auth multi-step tests MUST use steps")
            if expect == "pass":
                _reject_collapsed_framed_step(
                    request, required_trigger_scenarios or [])
        else:
            from .http_multi_step import validate_marker, validate_steps
            if protocol not in STEP_PROTOCOLS:
                raise RepairError("model_output_invalid",
                                  "Step tests require a registered step-capable protocol")
            steps = _normalize_step_aliases(steps)
            steps = _canonical_confirmed_trigger(
                steps, entry, required_trigger_scenarios or [])
            if kind in {"regression", "independent"} and expect == "pass":
                steps = _inherit_confirmed_step_timing(
                    steps, required_trigger_scenarios or [])
            steps = validate_steps(steps, protocol=protocol)
            if expect == "marker":
                validate_marker(entry.get("marker"))
            elif expect == "pass" and kind in {"regression", "independent"} \
                    and isinstance(entry.get("marker"), str) \
                    and _is_marker_absent_pass_control(steps):
                # A benign control may additionally prove the marker stays
                # absent; it is a pass test, not a trigger.
                validate_marker(entry.get("marker"))
            elif entry.get("marker") is not None:
                raise RepairError("model_output_invalid",
                                  "Step tests declare a marker only for the "
                                  "marker expectation or an all-marker_absent "
                                  "pass control")
        response = entry.get("response")
        if expect == "fatal_exit" and isinstance(response, dict) \
                and not response.get("contains"):
            # Baseline crashes on fatal_exit tests and cannot validate guessed
            # HTTP status lists (e.g. [200, 400, 404, 500] omitting 401); any
            # complete HTTP response without fatal exit proves survival.
            entry["response"] = None
            response = None
        elif expect != "pass" and isinstance(response, dict) and not response:
            entry["response"] = None
            response = None
        if expect == "pass" and response is None:
            raise RepairError("model_output_invalid", "pass tests require response assertions")
        if response is not None:
            if not isinstance(response, dict) or set(response) - {"statuses", "contains"}:
                raise RepairError("model_output_invalid", "response needs statuses and optional contains")
            statuses = response.get("statuses")
            if not isinstance(statuses, list) or not statuses or len(statuses) > 20 \
                    or any(type(s) is not int or not 200 <= s <= 599 for s in statuses):
                raise RepairError("model_output_invalid", "response.statuses must list HTTP codes 200..599")
            contains = response.get("contains", "")
            if not isinstance(contains, str) or len(contains.encode("utf-8")) > 4096:
                raise RepairError("model_output_invalid", "response.contains must be <=4096 UTF-8 bytes")
            response = {"statuses": statuses, "contains": contains}
            if steps is not None and isinstance(steps, list) and steps:
                top_contains = response.get("contains", "")
                final_contains = steps[-1].get("contains", "") \
                    if isinstance(steps[-1], dict) else ""
                if top_contains and final_contains and top_contains != final_contains:
                    raise RepairError(
                        "model_output_invalid",
                        "A steps test has conflicting contains assertions: "
                        "top-level response describes only the FINAL step")
            if steps is not None:
                steps = [dict(item) for item in steps]
                final = steps[-1]
                final_statuses = final.get("statuses")
                if final_statuses is None:
                    final_statuses = []
                final["statuses"] = list(dict.fromkeys(
                    [*final_statuses, *statuses]))
                final_contains = final.get("contains", "")
                top_contains = response.get("contains", "")
                if (final_contains and top_contains
                        and final_contains != top_contains):
                    raise RepairError(
                        "model_output_invalid",
                        "A steps test has conflicting contains assertions: "
                        "top-level response describes only the FINAL step, "
                        "while that step already declares different content; "
                        "keep the assertion in one place and do not copy a "
                        "prerequisite page's content to the final response")
                if top_contains:
                    final["contains"] = response["contains"]
        scenario = ({"request": {"method": request.get("method", "GET"),
                                 "path": request["path"]}}
                     if request is not None and
                     protocol == HTTP_ASCII_GET_HEAD_PORT80 else
                     {"protocol": protocol, "request": request}
                    if request is not None else
                    {"protocol": protocol, "steps": steps,
                     **({"marker": entry["marker"]}
                        if expect == "marker"
                            or (expect == "pass" and "marker" in entry
                            and _is_marker_absent_pass_control(steps)) else {})})
        clean.append({"id": ident, "kind": kind, "expect": expect,
                      "basis": basis,
                      **({"response": response} if response is not None else {}),
                      **scenario})
    missing = set(TEST_KINDS) - {t["kind"] for t in clean}
    if missing:
        raise RepairError("model_output_invalid", "Need regression, vulnerability and independent tests; missing: "
                          + ", ".join(sorted(missing)))
    vulnerability_tests = [test for test in clean
                           if test["kind"] == "vulnerability"]
    for test in clean:
        if test["kind"] in {"regression", "independent"} \
                and test["expect"] == "pass" \
                and _reuses_confirmed_trigger(
                    test, required_trigger_scenarios or []):
            raise RepairError(
                "model_output_invalid",
                f"Pass test {test['id']} reuses the confirmed malicious "
                "trigger. Regression/independent pass tests must establish "
                "normal behavior; share at most a benign prerequisite prefix "
                "and make the final request/control input valid")
    for required in required_trigger_scenarios or []:
        expected_steps = required.get("steps")
        matched = False
        for test in vulnerability_tests:
            if expected_steps is not None:
                actual = test.get("steps", [])
                expected_identity = [_step_identity(step)
                                     for step in expected_steps]
                actual_identity = [_step_identity(step) for step in actual]
                matched = (len(actual_identity) >= len(expected_identity)
                           and actual_identity[:len(expected_identity)]
                           == expected_identity)
            elif (test.get("protocol", HTTP_ASCII_GET_HEAD_PORT80) ==
                  required.get("protocol", HTTP_ASCII_GET_HEAD_PORT80)
                  and test.get("request") == required.get("request")):
                matched = True
            if matched:
                break
        if not matched:
            raise RepairError(
                "model_output_invalid",
                "A vulnerability test must replay the confirmed trigger "
                "scenario verbatim, including method, path, headers, form "
                "captures and every prerequisite step")
    return clean


def _compact_long_prompt_request(request: object) -> object:
    """Replace oversized simple-HTTP paths in prompt examples with a placeholder."""
    copied = copy.deepcopy(request)
    if (isinstance(copied, dict) and isinstance(copied.get("path"), str)
            and len(copied["path"]) > 512):
        path = copied["path"]
        copied["path"] = "<confirmed>"
        copied["path_summary"] = {
            "length": len(path),
            "prefix": path[:24],
            "suffix": path[-16:],
        }
    return copied


def tests_prompt(reproduction: dict, checks_note: str,
                 plan: dict | None = None) -> dict:
    """Prompt for the generate-tests stage; reproduction facts only."""
    request_source = (reproduction.get("detail")
                      if isinstance(reproduction.get("detail"), list)
                      else reproduction.get("requests", []))
    hnap_mode = isinstance(plan, dict) and plan.get(
        "protocol") == HTTP_ASCII_HNAP_SOAPACTION_PORT80
    hnap_session_mode = isinstance(plan, dict) and plan.get(
        "protocol") == HTTP_ASCII_HNAP_SESSION_PORT80
    soap_mode = isinstance(plan, dict) and plan.get(
        "protocol") == HTTP_ASCII_SOAP_MULTI_PORT
    ssdp_mode = isinstance(plan, dict) and plan.get(
        "protocol") == UDP_ASCII_SSDP_MSEARCH_PORT1900
    simple_http_mode = (
        not hnap_mode and not hnap_session_mode and not soap_mode and not ssdp_mode
        and isinstance(plan, dict)
        and plan.get("protocol") in (None, HTTP_ASCII_GET_HEAD_PORT80)
    )
    requests = []
    for r in request_source:
        if not isinstance(r, dict):
            continue
        item = {k: copy.deepcopy(r.get(k)) for k in (
            "id", "expect", "status", "request", "http_status")}
        if simple_http_mode:
            item["request"] = _compact_long_prompt_request(item.get("request"))
        # The baseline response body is the only source the model has for a
        # correct ``contains`` assertion.  Without it the model guesses tag
        # names (e.g. GetDeviceSettingsResponse vs. GetDeviceSettingsResult)
        # and the regression test fails the baseline oracle.
        delivery = r.get("delivery")
        response_hex = (delivery.get("response_hex")
                        if isinstance(delivery, dict) else None)
        if isinstance(response_hex, str) and response_hex:
            try:
                text = bytes.fromhex(response_hex).decode(
                    "utf-8", errors="replace")
            except ValueError:
                text = ""
            body_start = text.find("\r\n\r\n")
            body = text[body_start + 4:] if body_start >= 0 else text
            body = body.strip()
            if body:
                item["baseline_response_excerpt"] = body[:600]
        requests.append(item)
    # The CONFIRMED trigger request(s): the model must reuse them verbatim
    # for vulnerability tests instead of guessing overflow lengths.
    confirmed = [
        (_compact_long_prompt_request(r["request"])
         if simple_http_mode else copy.deepcopy(r["request"]))
        for r in request_source
        if isinstance(r, dict) and r.get("status") == "fault_confirmed"
    ]
    marker_mode = reproduction.get("outcome") == "command_injection_marker"
    semantic_mode = is_semantic_violation_outcome(reproduction.get("outcome"))
    if marker_mode:
        confirmed = [
            copy.deepcopy(r["request"]) for r in request_source
            if isinstance(r, dict) and r.get("expect") == "marker_created"
            and r.get("status") == "ok"
        ]
    elif semantic_mode:
        confirmed = [
            copy.deepcopy(r["request"]) for r in request_source
            if isinstance(r, dict) and r.get("expect") == SEMANTIC_STEP_EXPECTATION
            and r.get("status") == "ok"
        ]
    confirmed_scenarios = required_trigger_scenarios(reproduction, plan)
    if simple_http_mode:
        for scenario in confirmed_scenarios:
            if isinstance(scenario, dict) and "request" in scenario:
                scenario["request"] = _compact_long_prompt_request(
                    scenario["request"])
    transport_example = (
        '"steps": [{"id": "trigger", "method": "M-SEARCH", '
        '"path": "*", "port": 1900, "st": "urn:schemas-upnp-org:device:InternetGatewayDevice:1", '
        '"expect": "response"}]'
        if ssdp_mode else
        '"steps": [{"id": "trigger", "method": "POST", '
        '"path": "/soap.cgi?service=...;", "port": 49152, '
        '"soap_action": "\\"urn:x#y\\"", "xml_body": "<a/>", '
        '"expect": "marker"}]'
        if soap_mode else
        '"steps": [{"id": "trigger", "method": "POST", '
        '"path": "/HNAP1/", '
        '"soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings", '
        '"xml_body": "<GetDeviceSettings/>", "expect": "response"}]'
        if hnap_session_mode else
        '"request": {"method": "POST", "path": "/HNAP1", '
        '"soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings", '
        '"xml_body": "<GetDeviceSettings/>"}'
        if hnap_mode else
        '"request": {"method": "GET", "path": "/..."}'
        if simple_http_mode else
        '"steps": [{"id": "control", "method": "GET", "path": "/...", '
        '"expect": "response", "statuses": [200]}]'
    )
    if ssdp_mode:
        protocol_example = UDP_ASCII_SSDP_MSEARCH_PORT1900
    elif soap_mode:
        protocol_example = HTTP_ASCII_SOAP_MULTI_PORT
    elif hnap_session_mode:
        protocol_example = HTTP_ASCII_HNAP_SESSION_PORT80
    elif simple_http_mode:
        protocol_example = HTTP_ASCII_GET_HEAD_PORT80
    elif isinstance(plan, dict) and plan.get("protocol") in STEP_PROTOCOLS:
        protocol_example = str(plan["protocol"])
    else:
        protocol_example = (HTTP_ASCII_HNAP_SOAPACTION_PORT80 if hnap_mode
                            else HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80)
    return {
        "task": "generate_tests",
        "instruction": (
            "Write declarative HTTP tests for the rehosted firmware service. "
            "Each test is one request or one bounded multi-step scenario plus "
            "an expectation. Kinds: regression "
            "(must pass on the original), vulnerability (must trigger the "
            "confirmed fault on the original), independent (holdout, judged "
            "only in final verification). Return one JSON object: "
            '{"tests": [{"id": "unique-id", "kind": "regression|'
            'vulnerability|independent", "expect": "'
            + ("violation_eliminated" if semantic_mode else "pass|fatal_exit|marker")
            + ' (or pass for regression/independent)", '
            f'"basis": "why this expectation holds", {transport_example}, '
            f'"protocol": "{protocol_example}", "marker": "/Q", '
            '"response": {"statuses": [200], "contains": "expected content"}}], '
            '"rationale": "..."}. Include at least '
            "one regression, one vulnerability and one independent test. "
            "CRITICAL: vulnerability tests MUST preserve the confirmed trigger "
            "semantics VERBATIM. For a crash plan reuse the exact request or "
            "steps object; for a "
            "marker plan copy the matching object from confirmed_trigger_scenarios "
            "exactly, including ordered authenticated steps, captures, cookies, "
            "host, form fields and marker. Do not retype or guess defaults/near-miss "
            "inputs; a near-miss that does not reproduce the original fault "
            "will fail the baseline oracle. "
            "When a regression or independent test reuses a request path from "
            "a confirmed scenario, preserve that step's accept_timeout and "
            "response-framing semantics rather than turning a known framed "
            "timeout into incomplete_response. Never collapse an "
            "authenticated/framed multi-step path into one standalone request; "
            "replay the complete ordered step scenario. "
            "A regression or independent PASS test must not replay the "
            "confirmed malicious trigger as its final request; keep only a "
            "benign prerequisite prefix and make the final control input "
            "valid. "
            "For every pass expectation, response.statuses is REQUIRED and "
            "response.contains should assert meaningful expected content when "
            "known. Use reproduction[].baseline_response_excerpt as the "
            "authoritative baseline body: copy a literal substring from it "
            "into contains (for example an XML tag or attribute value that "
            "actually appears), never a guessed tag name. "
            "For a steps test, response applies ONLY to the final step's HTTP "
            "response; never copy a prerequisite page's contains assertion "
            "(for example an authenticated page) to the whole scenario. Put "
            "per-step assertions on the step, and leave top-level "
            "response.contains empty unless the final response content is "
            "confirmed. A standalone GET/HEAD request contains method and path "
            "only. "
            + ("HNAP tests are ALWAYS standalone request objects, never steps; "
               "set protocol to http-ascii-hnap-soapaction-port80. A long "
               "repeated SOAPAction must remain the exact compact "
               '{"prefix":"...","text":"A","count":4000} object; never expand '
               "it into a long string, headers/body fields, or a path. The "
               "vulnerability test must copy the confirmed HNAP request object "
               "field-for-field EXCEPT xml_body: when the confirmed "
               "xml_body is longer than 2000 characters, output "
               '"xml_body": "<confirmed>" instead of transcribing it; the '
               "controller substitutes the exact confirmed body after "
               "validating method, path and soap_action. Never expand a long "
               "repeated body yourself: doing so exhausts the output limit "
               "and the whole test batch is discarded. "
               if hnap_mode else "")
            + ("The protocol field is selected per test. Use the HNAP "
               "protocol only for POST /HNAP1 requests; a standalone "
               "GET/HEAD control must omit protocol so it uses the "
               "default GET/HEAD driver. "
               if hnap_mode else "")
            + ("" if hnap_mode else
               ('For http-ascii-get-head-port80, every test MUST use '
                'standalone "request": {"method": "GET"|"HEAD", "path": "/..."}, '
                'never "steps". When a confirmed trigger path is longer than '
                '512 characters, output "path": "<confirmed>" in the '
                'vulnerability test instead of transcribing hundreds of '
                'repeated bytes; the controller substitutes the exact confirmed '
                'path. Keep regression and independent test paths short '
                '(under 128 characters). '
                if simple_http_mode else
                "For http-ascii-hnap-session-port80, every test MUST use "
                '"steps" (POST /HNAP1/ or /HNAP1/Login with soap_action, '
                "xml_body, and optional capture_xml/hmac_md5). "
                if hnap_session_mode else
                "For the form/auth multi-step protocol, every test MUST use "
                '"steps"; the standalone "request" field is forbidden. Copy '
                "authentication, referer, host and ordered prerequisites into "
                "each declared step. "))
            +
            "These assertions must hold on the baseline AND candidate. For fatal_exit "
            "tests, OMIT response (or set it to null): any complete HTTP response "
            "without fatal exit proves survival after repair; never guess "
            "response.statuses on a fatal_exit test because the baseline crashes "
            "and cannot validate them. Otherwise a valid HTTP response is required "
            "after repair. A pass-kind test's "
            "response.statuses MUST include the http_status observed for that "
            "request on the baseline (see reproduction[].http_status; for example "
            "[401] when the baseline returned 401): the "
            "regression test proves the candidate preserves the baseline "
            "behaviour, whatever code the baseline returned. Never guess [200] "
            "when the baseline returned another status, do not invent a "
            "different expected code, and do not widen statuses beyond what the "
            "baseline showed. A pass-kind steps test MAY declare the top-level "
            "marker when its steps assert marker_absent. Paths must be ASCII "
            "printable, absolute, no whitespace or control bytes. Only output "
            "JSON."),
        "reproduction": requests,
        "confirmed_triggers": confirmed,
        "confirmed_trigger_scenarios": confirmed_scenarios,
        "fixed_checks_note": checks_note,
    }


def run_one_test(control: SessionControl, test: dict, *,
                 phase: str = "baseline", exit_timeout: float = 10.0,
                 deadline: float | None = None) -> dict:
    """Execute one test through the session channel; observe facts only.

    phase="baseline": the verdict compares against the DECLARED expectation
    (pass-kind must pass, crash-kind must produce an attributable fatal exit
    on the original firmware).
    phase="candidate": every test must SURVIVE -- pass-kind still responds,
    crash-kind no longer kills the service (the fix must hold).
    """
    if phase not in ("baseline", "candidate"):
        raise RepairError("preparation_failed", "phase must be baseline|candidate")
    # ``exit_timeout`` is an observation window for crashes.  PASS tests also
    # need a response window; reuse the session transport's configured bound
    # so a slow but healthy CGI is not cut off by the crash-observation value.
    request_timeout = getattr(control, "timeout", None)
    if isinstance(request_timeout, bool) or not isinstance(
            request_timeout, (int, float)) or request_timeout <= 0:
        request_timeout = None
    if test.get("steps") is not None:
        from .http_multi_step import (execute_steps, marker_scenario_passed,
                                      retryable_transport_failure)
        runner_phase = "baseline" if phase == "baseline" else "candidate"
        execution = execute_steps(
            control, test["steps"], protocol=test["protocol"],
            phase=runner_phase,
            marker=test.get("marker"),
            final_statuses=(test.get("response") or {}).get("statuses")
            if test["expect"] == "pass" else None,
            exit_timeout=exit_timeout, deadline=deadline)
        passed = execution["passed"]
        reason = None
        if test["expect"] == "fatal_exit" and phase == "baseline":
            passed = any(
                item.get("status") == "fault_confirmed"
                for item in execution["results"])
            if not passed:
                reason = "expected stateful fatal exit, none observed"
        elif passed and test["expect"] == "marker":
            passed = marker_scenario_passed(execution, phase=runner_phase)
            if not passed:
                reason = ("marker was not created on baseline"
                          if phase == "baseline"
                          else "marker was still created on candidate")
        elif passed and test["expect"] == "violation_eliminated":
            passed = semantic_scenario_passed(execution, phase=runner_phase)
            if not passed:
                reason = ("semantic violation was not observed on baseline"
                          if phase == "baseline"
                          else "semantic violation persisted on candidate")
        elif not passed:
            failed_step = next((item for item in execution["results"]
                                if item.get("status") != "ok"), None)
            reason = (failed_step or {}).get("reason") or "HTTP scenario failed"
        record = {
            "id": test["id"], "kind": test["kind"],
            "expect": test["expect"], "phase": phase,
            "protocol": test["protocol"],
            "steps": [{"id": item["id"], "status": item["status"],
                       "reason": item.get("reason"),
                       "http_status": item.get("http_status"),
                       "expected_statuses": item.get("statuses"),
                       "expected_contains": item.get("contains", ""),
                       "delivery_receive": item.get("delivery", {}).get("receive")}
                      for item in execution["results"]],
            "passed": passed, "reason": reason,
            "stable_identity": execution["stable_identity"],
        }
        if not passed and retryable_transport_failure(execution):
            record["retryable_transport_failure"] = True
        return record
    target = control.current_target()
    before = len(control.target_exits())
    delivery_kwargs = ({} if request_timeout is None
                       else {"timeout": request_timeout})
    delivery = deliver_request(
        control, test["request"], protocol=test.get("protocol"),
        **delivery_kwargs)
    record = {"id": test["id"], "kind": test["kind"], "expect": test["expect"],
              "phase": phase, "request": test["request"], "delivery": {
                  k: delivery.get(k) for k in ("bytes", "sha256", "receive")}}
    need_crash = test["expect"] == "fatal_exit" and phase == "baseline"
    # A repair is accepted only after the complete observation window.  This
    # catches the common failure mode where httpd sends a 200 response and
    # faults while unwinding a moment later.
    new = observe_exits(control, before, exit_timeout, deadline=deadline)
    if need_crash:
        if not new:
            record.update(passed=False,
                          reason="expected fatal exit, none observed")
        else:
            last = new[-1]
            attributable = (last.get("pid") == target["pid"]
                            and last.get("sha256") == target["sha256"]
                            and not last.get("intentional")
                            and last.get("signal_name") in FATAL_SIGNALS)
            record.update(passed=attributable,
                          exit_record=last,
                          reason=None if attributable else
                          "exit not attributable to the live target fault")
    else:
        response = bytes.fromhex(delivery["response_hex"])
        parsed = protocol_driver(
            test.get("protocol") or HTTP_ASCII_GET_HEAD_PORT80
        ).parse_response(response, test["request"].get("method", "GET"))
        status = parsed.status if parsed is not None else http_status(response)
        record["http_status"] = status
        if new:
            record.update(passed=False,
                          reason="service exited while survival was expected",
                          exit_record=new[-1])
        elif not delivery_complete(delivery):
            record.update(passed=False,
                          reason="HTTP response did not complete")
        elif status is None:
            record.update(passed=False, reason="no HTTP response")
        elif test.get("response") is not None and (
                status not in test["response"]["statuses"] or
                parsed is None or
                test["response"].get("contains", "").encode("utf-8")
                not in parsed.body):
            record.update(passed=False, reason="HTTP response assertion failed",
                          expected_response=test["response"])
        elif control.current_target() != target:
            record.update(passed=False, reason="target identity changed")
        else:
            record.update(passed=True, reason=None)
    return record


_http_status = http_status


def _probe_alive(control: SessionControl, timeout: float,
                 deadline: float | None = None, *,
                 protocol: str | None = None) -> bool:
    """Cheap liveness probe: any well-formed response means the service is serving."""
    try:
        probe_timeout = timeout_within_deadline(
            max(2.0, min(timeout, 6.0)), deadline)
        if protocol == UDP_SNMP_V2C_GET_PORT161:
            delivery = deliver_request(
                control, {"method": "GET", "oids": ["1.3.6.1.2.1.1.1.0"], "port": 161},
                protocol=protocol, timeout=probe_timeout)
            return (
                delivery_complete(delivery)
                and protocol_driver(protocol).parse_response(
                    bytes.fromhex(delivery.get("response_hex") or ""), "GET") is not None
            )
        if protocol == RTSP_ASCII_PORT554:
            delivery = deliver_request(
                control, {"method": "OPTIONS", "path": "*", "port": 554},
                protocol=protocol, timeout=probe_timeout)
            return (
                delivery_complete(delivery)
                and protocol_driver(protocol).parse_response(
                    bytes.fromhex(delivery.get("response_hex") or ""), "OPTIONS") is not None
            )
        if protocol == UDP_DHCP_PORT67:
            delivery = deliver_request(
                control, {"method": "INFORM", "port": 67},
                protocol=protocol, timeout=probe_timeout)
            return delivery_complete(delivery)
        if protocol == UDP_L2TP_PORT1701:
            delivery = deliver_request(
                control, {"method": "HELLO", "port": 1701},
                protocol=protocol, timeout=probe_timeout)
            return delivery_complete(delivery)
        if protocol == UDP_NETBIOS_PORT137:
            delivery = deliver_request(
                control, {"method": "QUERY", "name": "ROUTER", "port": 137},
                protocol=protocol, timeout=probe_timeout)
            return delivery_complete(delivery)
        delivery = control.deliver({"method": "GET", "path": "/"},
                                   timeout=probe_timeout)
    except RepairError:
        return False
    return (delivery_complete(delivery)
            and http_status(bytes.fromhex(
                delivery.get("response_hex") or "")) is not None)


def _reproduction_baseline_fact(test: dict,
                                reproduction: dict | None) -> dict | None:
    """Return an exact reproduction observation equivalent to one test.

    The reproduction already proved certain exact controls and triggers on the
    immutable baseline.  Replaying one of those byte-identical requests merely
    re-observes the same fact; on CGI rehosts it can be less reliable than the
    original observation because the service has since crashed and restarted.
    Reuse is deliberately narrow: protocol, expectation semantics, and every
    request field must match. Candidate and final verification never call this
    path.
    """
    if not isinstance(reproduction, dict):
        return None
    source = (reproduction.get("detail")
              if isinstance(reproduction.get("detail"), list)
              else reproduction.get("requests", []))
    protocol = test.get("protocol", HTTP_ASCII_GET_HEAD_PORT80)
    request = test.get("request")
    for item in source:
        if not isinstance(item, dict):
            continue
        if test.get("steps") is not None:
            # Exact multi-step replay requires preserving captures and every
            # step identity. Keep that conservative path live for now.
            continue
        expected_request = item.get("request")
        if not isinstance(expected_request, dict):
            continue
        comparable_expected = {"method": "POST", "path": HNAP_PATH,
                               **expected_request}
        comparable_actual = dict(request) if isinstance(request, dict) else {}
        if (reproduction.get("protocol") != protocol
                or comparable_actual != comparable_expected):
            continue
        if item.get("status") == "ok" and item.get("expect") == "response" \
                and test.get("expect") == "pass":
            observation = item.get("response_observation") or {}
            body_hex = observation.get("body_hex")
            if not isinstance(body_hex, str) or not body_hex:
                return None
            body = bytes.fromhex(body_hex)
            status = observation.get("http_status")
            assertion = test.get("response") or {}
            if (status not in assertion.get("statuses", [])
                    or assertion.get("contains", "").encode("utf-8") not in body):
                return {
                    "id": test["id"], "kind": test["kind"], "expect": "pass",
                    "phase": "baseline", "request": request,
                    "delivery": {
                        "bytes": item.get("delivery", {}).get("bytes"),
                        "sha256": item.get("delivery", {}).get("sha256"),
                        "receive": item.get("delivery", {}).get("receive"),
                    }, "http_status": status, "passed": False,
                    "reason": "HTTP response assertion failed",
                    "expected_response": assertion,
                    "baseline_source": "reproduction",
                    "baseline_attempt": item.get("id"),
                }
            return {
                "id": test["id"], "kind": test["kind"], "expect": "pass",
                "phase": "baseline", "request": request,
                "delivery": {
                    "bytes": item.get("delivery", {}).get("bytes"),
                    "sha256": item.get("delivery", {}).get("sha256"),
                    "receive": item.get("delivery", {}).get("receive"),
                }, "http_status": status, "passed": True, "reason": None,
                "baseline_source": "reproduction",
                "baseline_attempt": item.get("id"),
            }
        if (item.get("status") == "fault_confirmed"
                and item.get("expect") == "fatal_exit"
                and test.get("expect") == "fatal_exit"):
            exit_record = item.get("exit_record")
            return {
                "id": test["id"], "kind": test["kind"],
                "expect": "fatal_exit", "phase": "baseline",
                "request": request,
                "delivery": {
                    "bytes": item.get("delivery", {}).get("bytes"),
                    "sha256": item.get("delivery", {}).get("sha256"),
                    "receive": item.get("delivery", {}).get("receive"),
                }, "passed": True, "reason": None,
                "exit_record": exit_record,
                "baseline_source": "reproduction",
                "baseline_attempt": item.get("id"),
            }
    return None


def run_tests(control: SessionControl, tests: list[dict], logs: Path, *,
              phase: str = "baseline", exit_timeout: float = 10.0,
              restart_between: bool = False,
              baseline_sha: str | None = None,
              transaction: str | None = None,
              deadline: float | None = None) -> list[dict]:
    """Run tests in order. A dead target is restarted between tests so one
    crash does not cascade into bogus failures for later pass-tests.

    Liveness is decided by OBSERVED EXIT COUNT plus an HTTP probe, not by
    status queries: the supervisor legitimately retains a dead instance's
    identity, and a hung-but-not-crashed service (overflow-induced hang)
    produces neither an exit record nor responses. Either condition means
    the target must be restarted before the next test."""
    results = []
    exits_after_restart = len(control.target_exits())
    for test in tests:
        alive = True
        try:
            current_exits = len(control.target_exits())
        except RepairError:
            current_exits = None
            alive = False
        if current_exits is not None and current_exits > exits_after_restart:
            alive = False          # a recorded exit happened; service is dead
        if alive:
            alive = _probe_alive(control, exit_timeout, deadline, protocol=test.get("protocol"))
        if not alive or restart_between:
            control.restart(transaction=transaction)
            if baseline_sha is not None:
                current = control.target_sha()
                if current != baseline_sha:
                    raise RepairError("integrity_failed",
                                      "Service restarted with different bytes; "
                                      "candidate identity changed")
            exits_after_restart = len(control.target_exits())
        result = run_one_test(control, test, phase=phase,
                              exit_timeout=exit_timeout,
                              deadline=deadline)
        if (not result["passed"]
                and result.get("retryable_transport_failure") is True):
            control.restart(transaction=transaction)
            if baseline_sha is not None and control.target_sha() != baseline_sha:
                raise RepairError("integrity_failed",
                                  "Service restarted with different bytes; "
                                  "candidate identity changed")
            exits_after_restart = len(control.target_exits())
            result = run_one_test(control, test, phase=phase,
                                  exit_timeout=exit_timeout,
                                  deadline=deadline)
            result["transport_retry_attempted"] = True
        results.append(result)
        save_json(logs / "test-progress.json", results)
        if not results[-1]["passed"]:
            # One failed test is already decisive in either phase.  In
            # candidate phase this also avoids trying to restart a crashed
            # candidate and misreporting its observed failure as adapter
            # infrastructure trouble.
            break
        if phase == "baseline" and "exit_record" in results[-1]:
            # A supervisor may retain the dead instance's identity. The
            # observed exit, not a status-query exception, drives restart.
            control.restart(transaction=transaction)
            if baseline_sha is not None and control.target_sha() != baseline_sha:
                raise RepairError("integrity_failed",
                                  "Baseline restart changed target bytes")
            exits_after_restart = len(control.target_exits())
    save_json(logs / "test-results.json", results)
    return results


def baseline_oracle(control: SessionControl, tests: list[dict], logs: Path, *,
                    exit_timeout: float = 10.0,
                    baseline_sha: str | None = None,
                    transaction: str | None = None,
                    deadline: float | None = None,
                    reproduction: dict | None = None) -> list[dict]:
    """Pre-repair gate: every test must behave exactly as declared on the
    ORIGINAL firmware. A test that cannot establish its baseline is rejected
    and never becomes a judge."""
    sha = baseline_sha or control.target_sha()
    facts: dict[str, dict] = {}
    pending: list[dict] = []
    for test in tests:
        fact = _reproduction_baseline_fact(test, reproduction)
        if fact is None:
            pending.append(test)
        else:
            facts[test["id"]] = fact
    executed: dict[str, dict] = {}
    if pending:
        executed_results = run_tests(
            control, pending, logs, exit_timeout=exit_timeout,
            baseline_sha=sha, transaction=transaction, deadline=deadline)
        executed = {item["id"]: item for item in executed_results}
    results = [facts.get(test["id"]) or executed.get(test["id"])
               for test in tests if facts.get(test["id"]) is not None
               or executed.get(test["id"]) is not None]
    save_json(logs / "test-progress.json", results)
    failures = [{"id": r["id"], "reason": r.get("reason")}
                for r in results if not r["passed"]]
    save_json(logs / "baseline-oracle.json",
              {"baseline_sha256": sha, "failures": failures,
               "results": results,
               "reused_reproduction_facts": [
                    {"id": item["id"], "source": item.get("baseline_source"),
                    "attempt": item.get("baseline_attempt")}
                   for item in facts.values()]})
    if failures:
        raise RepairError("baseline_oracle_failed", json.dumps(failures))
    return results


def split_holdouts(tests: list[dict]) -> tuple[list[dict], list[dict]]:
    """Independent tests are held out of every repair prompt."""
    public = [t for t in tests if t["kind"] != "independent"]
    holdout = [t for t in tests if t["kind"] == "independent"]
    return public, holdout


def verdict(results: list[dict]) -> dict:
    """Summarize test identifiers, failures and the aggregate pass result."""
    failed = [{"id": r["id"], "reason": r.get("reason")}
              for r in results if not r["passed"]]
    return {"passed": not failed, "failed": failed, "total": len(results),
            "ids": [r["id"] for r in results]}
