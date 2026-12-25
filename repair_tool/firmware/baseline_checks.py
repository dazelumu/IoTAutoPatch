"""Deterministic, model-free synthesis of fixed baseline checks.

When ``firmware.checks`` is omitted or empty in a case configuration, the
controller records stable liveness and response invariants directly against
the live unpatched baseline firmware before any localization or repair begins.
The model never participates in authoring or relaxing these checks.
"""
from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..config import public_config
from ..errors import RepairError
from ..storage import save_json
from .case import CURRENT_PROTOCOL, validate_checks
from .generic_protocols import (
    HTTP_GENERIC,
    RTSP_ASCII_PORT554,
    UDP_SNMP_V2C_GET_PORT161,
)
from .http import http_status
from .http_multi_step import execute_steps, validate_steps
from .network_protocols import (
    UDP_DHCP_PORT67,
    UDP_L2TP_PORT1701,
    UDP_NETBIOS_PORT137,
)
from .profiles.registry import resolve_profile
from .protocol import (
    HNAP_PATHS,
    HNAP_SESSION_PATHS,
    HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
    HTTP_ASCII_GET_HEAD_PORT80,
    HTTP_ASCII_HNAP_SESSION_PORT80,
    HTTP_ASCII_HNAP_SOAPACTION_PORT80,
    HTTP_ASCII_SOAP_MULTI_PORT,
    STEP_PROTOCOLS,
    protocol_driver,
)
from .rehost import SessionControl, deliver_request, observe_exits
from .tests import delivery_complete
from .udp_protocol import UDP_ASCII_SSDP_MSEARCH_PORT1900
from .verify import run_fixed_checks

BASELINE_CHECKS_SYNTHESIS_SCHEMA = "baseline-checks-synthesis-v1"
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_FALLBACK_HTTP_PATHS = ("/index.html", "/index.asp", "/login.asp", "/login.htm")
_TRIGGER_EXPECTS = frozenset({
    "fatal_exit", "marker_created", "semantic_violation",
})
_BENIGN_EXPECTS = frozenset({"response", "pass"})
_TITLE_RE = re.compile(rb"<title[^>]*>([^<]{4,80})</title>", re.IGNORECASE)
_VOLATILE_TOKEN_RE = re.compile(r"\b[0-9a-fA-F]{12,}\b|\d{6,}")
_SAFE_COMMUNITY_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_PLAN_ONLY_KEYS = frozenset({
    "id", "expect", "confirm", "name", "note", "description", "marker",
    "outcome", "statuses", "contains", "capture_cookies", "capture_fields",
    "capture_xml", "hmac_md5", "accept_timeout", "use_captured_cookies",
    "violation_regex", "safe_statuses",
})
_STEP_ALLOWED_KEYS = frozenset({
    "id", "method", "path", "host", "port", "referer", "form", "content_type",
    "capture_cookies", "capture_fields", "basic_auth", "user_agent",
    "soap_action", "soap_action_quoted", "xml_body", "st", "man", "mx",
    "headers", "json_body", "raw_body", "cseq", "session", "transport_hdr",
    "community", "oids", "request_id", "client_mac", "xid", "ciaddr",
    "broadcast", "hostname", "requested_ip", "server_id",
    "vendor_specific_hex", "tunnel_id", "session_id", "ns", "nr", "host_name",
    "assigned_tunnel_id", "receive_window_size", "vendor_name", "name",
    "name_type", "pad_char", "transaction_id", "flags", "extra_payload_hex",
    "capture_xml", "hmac_md5",
})


def _infer_plan_port(plan: dict | None, default_port: int) -> int:
    if not isinstance(plan, dict):
        return default_port
    for item in plan.get("requests") or ():
        if not isinstance(item, dict):
            continue
        port = item.get("port")
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
            return port
    return default_port


def _infer_snmp_community(plan: dict | None) -> str:
    if isinstance(plan, dict):
        for item in plan.get("requests") or ():
            if not isinstance(item, dict):
                continue
            comm = item.get("community")
            if isinstance(comm, str) and _SAFE_COMMUNITY_RE.fullmatch(comm):
                return comm
    return "public"


def _extract_safe_redirect_path(headers: dict[bytes, tuple[bytes, ...]]) -> str | None:
    raw_values = headers.get(b"location") if isinstance(headers, dict) else None
    if not raw_values:
        return None
    try:
        location = raw_values[0].decode("ascii", "strict").strip()
    except UnicodeDecodeError:
        return None
    if not location or len(location) > 256:
        return None
    if location.startswith(("http://", "https://")):
        parts = urlsplit(location)
        candidate = parts.path or "/"
        if parts.query:
            candidate = f"{candidate}?{parts.query}"
    elif location.startswith("/"):
        candidate = location
    else:
        return None
    if len(candidate) > 256 or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in candidate):
        return None
    return candidate


def _extract_static_title(body: bytes) -> str | None:
    match = _TITLE_RE.search(body)
    if match is None:
        return None
    try:
        title = match.group(1).decode("ascii", "strict").strip()
    except UnicodeDecodeError:
        return None
    if not 4 <= len(title) <= 80:
        return None
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in title):
        return None
    if _VOLATILE_TOKEN_RE.search(title):
        return None
    if title.encode("utf-8") not in body:
        return None
    return title


def _select_http_get_protocol(
    protocol: str,
    supported: tuple[str, ...],
    port: int,
) -> str | None:
    if port != 80:
        return HTTP_GENERIC if HTTP_GENERIC in supported else None
    if protocol in {HTTP_ASCII_GET_HEAD_PORT80, HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80}:
        return protocol
    for candidate in (
        HTTP_ASCII_GET_HEAD_PORT80,
        HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        HTTP_GENERIC,
    ):
        if candidate in supported:
            return candidate
    return None


def _native_protocol_probes(protocol: str, plan: dict | None) -> list[tuple[str, dict]]:
    probes: list[tuple[str, dict]] = []
    if protocol == HTTP_ASCII_HNAP_SOAPACTION_PORT80:
        paths = ["/HNAP1/", "/HNAP1"]
        if isinstance(plan, dict):
            for item in plan.get("requests") or ():
                if isinstance(item, dict) and item.get("path") in HNAP_PATHS:
                    paths.insert(0, item["path"])
                    break
        seen: set[str] = set()
        for path in paths:
            if path in seen:
                continue
            seen.add(path)
            probes.append((protocol, {
                "method": "POST",
                "path": path,
                "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
                "soap_action_quoted": True,
            }))
    elif protocol == HTTP_ASCII_HNAP_SESSION_PORT80:
        paths = ["/HNAP1/", "/HNAP1/Login"]
        if isinstance(plan, dict):
            for item in plan.get("requests") or ():
                if isinstance(item, dict) and item.get("path") in HNAP_SESSION_PATHS:
                    paths.insert(0, item["path"])
                    break
        seen = set()
        for path in paths:
            if path in seen:
                continue
            seen.add(path)
            probes.append((protocol, {
                "method": "POST",
                "path": path,
                "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
                "soap_action_quoted": True,
            }))
    elif protocol == HTTP_ASCII_SOAP_MULTI_PORT:
        port = _infer_plan_port(plan, 80)
        probes.append((protocol, {
            "method": "POST",
            "path": "/",
            "port": port,
            "soap_action": "urn:schemas-upnp-org:service:WANIPConnection:1#GetStatusInfo",
            "xml_body": "<Envelope/>",
        }))
    elif protocol == RTSP_ASCII_PORT554:
        port = _infer_plan_port(plan, 554)
        probes.append((protocol, {
            "method": "OPTIONS",
            "path": "/",
            "port": port,
            "cseq": 1,
        }))
    elif protocol == UDP_ASCII_SSDP_MSEARCH_PORT1900:
        probes.append((protocol, {
            "method": "M-SEARCH",
            "path": "*",
            "port": 1900,
            "st": "ssdp:all",
            "mx": 1,
        }))
    elif protocol == UDP_SNMP_V2C_GET_PORT161:
        port = _infer_plan_port(plan, 161)
        community = _infer_snmp_community(plan)
        probes.append((protocol, {
            "method": "GET",
            "port": port,
            "community": community,
            "oids": ["1.3.6.1.2.1.1.1.0"],
        }))
    elif protocol == UDP_DHCP_PORT67:
        probes.append((protocol, {"method": "INFORM", "port": 67}))
        probes.append((protocol, {"method": "DISCOVER", "port": 67}))
    elif protocol == UDP_L2TP_PORT1701:
        probes.append((protocol, {"method": "HELLO", "port": 1701}))
        probes.append((protocol, {"method": "SCCRQ", "port": 1701}))
    elif protocol == UDP_NETBIOS_PORT137:
        probes.append((protocol, {"method": "QUERY", "port": 137, "name": "ROUTER"}))
    return probes


def _has_capture_placeholder(value: Any) -> bool:
    if isinstance(value, str):
        return "{captured:" in value
    if isinstance(value, dict):
        return any(_has_capture_placeholder(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_capture_placeholder(v) for v in value)
    return False


def _trigger_indices(plan: dict) -> set[int]:
    requests = plan.get("requests")
    if not isinstance(requests, list):
        return set()
    confirm_ids: set[str] = set()
    confirmations = plan.get("confirmations")
    if isinstance(confirmations, list):
        confirm_ids.update(item for item in confirmations if isinstance(item, str))
    single = plan.get("confirmation")
    if isinstance(single, str):
        confirm_ids.add(single)
    triggers: set[int] = set()
    for idx, item in enumerate(requests):
        if not isinstance(item, dict):
            continue
        if item.get("id") in confirm_ids or item.get("expect") in _TRIGGER_EXPECTS:
            triggers.add(idx)
    if not triggers and requests:
        last = requests[-1]
        if not (isinstance(last, dict) and last.get("expect") in _BENIGN_EXPECTS):
            triggers.add(len(requests) - 1)
    return triggers


def _plan_control_candidates(protocol: str, plan: dict | None) -> list[dict]:
    if not isinstance(plan, dict) or not isinstance(plan.get("requests"), list):
        return []
    requests = plan["requests"]
    if not requests:
        return []
    plan_proto = plan.get("protocol", protocol)
    triggers = _trigger_indices(plan)
    candidates: list[dict] = []
    # Standalone benign control requests.
    for idx, item in enumerate(requests):
        if idx in triggers or not isinstance(item, dict):
            continue
        if item.get("use_captured_cookies") or item.get("hmac_md5"):
            continue
        if _has_capture_placeholder(item):
            continue
        clean = {
            k: copy.deepcopy(v)
            for k, v in item.items()
            if k not in _PLAN_ONLY_KEYS
        }
        try:
            protocol_driver(plan_proto).validate_request(clean)
        except RepairError:
            continue
        candidates.append({"kind": "request", "protocol": plan_proto, "request": clean})
    # Stateful pre-trigger prefix for multi-step protocols.
    if plan_proto in STEP_PROTOCOLS and triggers:
        first_trigger = min(triggers)
        if 1 <= first_trigger <= 8:
            raw_prefix = requests[:first_trigger]
            stateful = any(
                isinstance(step, dict)
                and any(
                    step.get(k)
                    for k in ("capture_cookies", "capture_fields", "capture_xml", "hmac_md5")
                )
                for step in raw_prefix
            )
            if stateful:
                prefix: list[dict] = []
                valid_shape = True
                for idx, step in enumerate(raw_prefix):
                    if not isinstance(step, dict):
                        valid_shape = False
                        break
                    cleaned = {
                        k: copy.deepcopy(v)
                        for k, v in step.items()
                        if k in _STEP_ALLOWED_KEYS
                    }
                    cleaned.setdefault("id", f"pre-{idx + 1}")
                    prefix.append(cleaned)
                if valid_shape and prefix:
                    candidates.append({
                        "kind": "steps",
                        "protocol": plan_proto,
                        "steps": prefix,
                    })
    return candidates


def _rank_observation(obs: dict) -> tuple[int, int]:
    status = int(obs["status"])
    if status == 200 and obs.get("contains"):
        return (5, -status)
    if status == 200:
        return (4, -status)
    if 200 < status < 400:
        return (3, -status)
    if 400 <= status < 500:
        return (2, -status)
    return (1, -status)


def _format_check(
    obs: dict,
    *,
    default_protocol: str,
) -> dict:
    check: dict[str, Any] = {}
    if obs["protocol"] != default_protocol:
        check["protocol"] = obs["protocol"]
    if obs["kind"] == "request":
        check["request"] = copy.deepcopy(obs["request"])
        check["statuses"] = [int(obs["status"])]
        if obs.get("contains"):
            check["contains"] = obs["contains"]
    else:
        check["steps"] = copy.deepcopy(obs["steps"])
        check["statuses"] = [int(obs["status"])]
    return check


def _probe_single_request(
    control: SessionControl,
    protocol: str,
    request: dict,
    *,
    repeats: int,
    exit_timeout: float,
    deadline: float | None,
    allow_500_xml: bool,
) -> tuple[dict | None, dict]:
    statuses: list[int] = []
    titles: list[str | None] = []
    last_headers: dict[bytes, tuple[bytes, ...]] = {}
    attempt_record: dict[str, Any] = {
        "kind": "request",
        "protocol": protocol,
        "request": copy.deepcopy(request),
        "accepted": False,
    }
    driver = protocol_driver(protocol)
    try:
        driver.validate_request(request)
    except RepairError as exc:
        attempt_record["reason"] = f"invalid_request: {exc}"
        return None, attempt_record
    probe_timeout = min(max(float(exit_timeout), 0.1), 1.5)
    for idx in range(repeats):
        try:
            target_before = control.current_target()
            exits_before = len(control.target_exits())
            if protocol == HTTP_ASCII_GET_HEAD_PORT80:
                delivery = control.deliver(request)
            else:
                delivery = deliver_request(control, request, protocol=protocol)
            new_exits = observe_exits(
                control, exits_before, probe_timeout, deadline=deadline)
        except RepairError as exc:
            attempt_record["reason"] = f"probe_error: {exc.status}"
            return None, attempt_record
        if new_exits:
            attempt_record["reason"] = "target_exited"
            try:
                control.restart()
            except RepairError:
                pass
            return None, attempt_record
        try:
            target_after = control.current_target()
        except RepairError as exc:
            attempt_record["reason"] = f"target_identity_error: {exc.status}"
            return None, attempt_record
        if target_after != target_before:
            attempt_record["reason"] = "target_changed"
            return None, attempt_record
        raw_hex = delivery.get("response_hex", "")
        response = bytes.fromhex(raw_hex) if isinstance(raw_hex, str) and raw_hex else b""
        parsed = driver.parse_response(response, request.get("method", "GET"))
        status = parsed.status if parsed is not None else http_status(response)
        if not delivery_complete(delivery) or parsed is None or not isinstance(status, int):
            attempt_record["reason"] = "incomplete_or_unparseable_response"
            return None, attempt_record
        if not 100 <= status <= 599:
            attempt_record["reason"] = f"status_out_of_range: {status}"
            return None, attempt_record
        if status >= 500 and not (allow_500_xml and status == 500):
            attempt_record["reason"] = f"server_error_status: {status}"
            return None, attempt_record
        statuses.append(status)
        last_headers = parsed.headers if isinstance(parsed.headers, dict) else {}
        if status == 200 and isinstance(parsed.body, (bytes, bytearray)):
            titles.append(_extract_static_title(bytes(parsed.body)))
        else:
            titles.append(None)
    if len(set(statuses)) != 1:
        attempt_record["reason"] = f"unstable_status: {statuses}"
        return None, attempt_record
    final_status = statuses[0]
    contains = ""
    if final_status == 200 and titles and titles[0] and len(set(titles)) == 1:
        contains = titles[0]
    attempt_record.update({
        "accepted": True,
        "status": final_status,
        "contains": contains,
    })
    return {
        "kind": "request",
        "protocol": protocol,
        "request": copy.deepcopy(request),
        "status": final_status,
        "contains": contains,
        "headers": last_headers,
    }, attempt_record


def _probe_step_prefix(
    control: SessionControl,
    protocol: str,
    steps: list[dict],
    *,
    repeats: int,
    exit_timeout: float,
    deadline: float | None,
) -> tuple[dict | None, dict]:
    attempt_record: dict[str, Any] = {
        "kind": "steps",
        "protocol": protocol,
        "step_count": len(steps),
        "accepted": False,
    }
    probe_timeout = min(max(float(exit_timeout), 0.1), 1.5)
    status_runs: list[list[int]] = []
    for _ in range(repeats):
        try:
            target_before = control.current_target()
            execution = execute_steps(
                control, copy.deepcopy(steps), protocol=protocol,
                phase="fixed", exit_timeout=probe_timeout, deadline=deadline)
            target_after = control.current_target()
        except RepairError as exc:
            attempt_record["reason"] = f"probe_error: {exc.status}"
            return None, attempt_record
        if target_after != target_before:
            attempt_record["reason"] = "target_changed"
            return None, attempt_record
        results = execution.get("results") or []
        if not execution.get("passed") or len(results) != len(steps):
            attempt_record["reason"] = "step_prefix_failed"
            return None, attempt_record
        run_statuses = [item.get("http_status") for item in results]
        if not all(isinstance(code, int) and 100 <= code <= 499 for code in run_statuses):
            attempt_record["reason"] = f"invalid_step_statuses: {run_statuses}"
            return None, attempt_record
        status_runs.append(run_statuses)
    if any(run != status_runs[0] for run in status_runs[1:]):
        attempt_record["reason"] = f"unstable_step_statuses: {status_runs}"
        return None, attempt_record
    annotated: list[dict] = []
    for step, code in zip(steps, status_runs[0]):
        item = copy.deepcopy(step)
        item["statuses"] = [code]
        annotated.append(item)
    try:
        validated = validate_steps(annotated, protocol=protocol)
    except RepairError as exc:
        attempt_record["reason"] = f"invalid_steps: {exc}"
        return None, attempt_record
    final_status = int(status_runs[0][-1])
    attempt_record.update({
        "accepted": True,
        "status": final_status,
    })
    return {
        "kind": "steps",
        "protocol": protocol,
        "steps": validated,
        "status": final_status,
        "contains": "",
    }, attempt_record


def _check_fingerprint(check: dict, default_protocol: str) -> tuple[Any, ...]:
    proto = check.get("protocol", default_protocol)
    if "request" in check:
        req = check["request"]
        return ("request", proto, tuple(sorted(
            (k, repr(v)) for k, v in req.items())))
    steps = check.get("steps") or []
    return ("steps", proto, tuple(
        (s.get("method"), s.get("path")) for s in steps if isinstance(s, dict)
    ))


def synthesize_baseline_checks(
    control: SessionControl,
    *,
    protocol: str = CURRENT_PROTOCOL,
    supported_protocols: tuple[str, ...] | None = None,
    plan: dict | None = None,
    logs: Path | None = None,
    exit_timeout: float = 1.5,
    repeats: int = 2,
    deadline: float | None = None,
) -> tuple[list[dict], dict]:
    """Deterministically record 1..2 stable fixed baseline checks from the live original firmware.

    Probes protocol-level entry points first (with 1-hop HTTP redirect follow
    and common landing-page fallbacks), then records safe benign control
    requests from ``plan`` while strictly excluding trigger requests. Never
    invokes the repair model.
    """
    if repeats < 2:
        repeats = 2
    supported = tuple(supported_protocols) if supported_protocols else (protocol,)
    attempts: list[dict] = []
    group_a_obs: list[dict] = []
    group_b_obs: list[dict] = []
    soap_like = protocol in {
        HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        HTTP_ASCII_HNAP_SESSION_PORT80,
        HTTP_ASCII_SOAP_MULTI_PORT,
    }

    # Group A1: Generic HTTP GET entry probe (1-hop redirect & 404 fallbacks).
    http_port = _infer_plan_port(plan, 80)
    http_proto = _select_http_get_protocol(protocol, supported, http_port)
    if http_proto is not None:
        root_req: dict[str, Any] = {"method": "GET", "path": "/"}
        if http_port != 80:
            root_req["port"] = http_port
        root_obs, rec = _probe_single_request(
            control, http_proto, root_req, repeats=repeats,
            exit_timeout=exit_timeout, deadline=deadline, allow_500_xml=False)
        attempts.append(rec)
        if root_obs is not None:
            group_a_obs.append(root_obs)
            if root_obs["status"] in _REDIRECT_STATUSES:
                target_path = _extract_safe_redirect_path(root_obs.get("headers") or {})
                if target_path and target_path != "/":
                    redir_req: dict[str, Any] = {"method": "GET", "path": target_path}
                    if http_port != 80:
                        redir_req["port"] = http_port
                    redir_obs, rrec = _probe_single_request(
                        control, http_proto, redir_req, repeats=repeats,
                        exit_timeout=exit_timeout, deadline=deadline,
                        allow_500_xml=False)
                    attempts.append(rrec)
                    if redir_obs is not None and redir_obs["status"] == 200:
                        group_a_obs.append(redir_obs)
            elif root_obs["status"] == 404:
                for fallback_path in _FALLBACK_HTTP_PATHS:
                    fb_req: dict[str, Any] = {"method": "GET", "path": fallback_path}
                    if http_port != 80:
                        fb_req["port"] = http_port
                    fb_obs, frec = _probe_single_request(
                        control, http_proto, fb_req, repeats=repeats,
                        exit_timeout=exit_timeout, deadline=deadline,
                        allow_500_xml=False)
                    attempts.append(frec)
                    if fb_obs is not None and fb_obs["status"] in {200, 401}:
                        group_a_obs.append(fb_obs)
                        break

    # Group A2: Case-protocol native probe (for non-HTTP or SOAP/HNAP/RTSP/UDP).
    if protocol != http_proto:
        for probe_proto, probe_req in _native_protocol_probes(protocol, plan):
            obs, rec = _probe_single_request(
                control, probe_proto, probe_req, repeats=repeats,
                exit_timeout=exit_timeout, deadline=deadline,
                allow_500_xml=soap_like)
            attempts.append(rec)
            if obs is not None:
                group_a_obs.append(obs)
                if obs["status"] < 500:
                    break

    # Group B: Benign control request or stateful pre-trigger prefix from plan.
    for cand in _plan_control_candidates(protocol, plan):
        if cand["kind"] == "request":
            obs, rec = _probe_single_request(
                control, cand["protocol"], cand["request"], repeats=repeats,
                exit_timeout=exit_timeout, deadline=deadline,
                allow_500_xml=soap_like)
        else:
            obs, rec = _probe_step_prefix(
                control, cand["protocol"], cand["steps"], repeats=repeats,
                exit_timeout=exit_timeout, deadline=deadline)
        attempts.append(rec)
        if obs is not None:
            group_b_obs.append(obs)
            if obs["status"] < 500:
                break

    selected: list[dict] = []
    seen_fp: set[tuple[Any, ...]] = set()
    non_500_a = [item for item in group_a_obs if item["status"] < 500]
    best_a_pool = non_500_a or group_a_obs
    non_500_b = [item for item in group_b_obs if item["status"] < 500]
    best_b_pool = non_500_b or group_b_obs

    for pool in (best_a_pool, best_b_pool):
        if not pool:
            continue
        chosen = max(pool, key=_rank_observation)
        if chosen["status"] >= 500 and any(c["status"] < 500 for c in non_500_a + non_500_b):
            continue
        check = _format_check(chosen, default_protocol=protocol)
        fp = _check_fingerprint(check, protocol)
        if fp not in seen_fp:
            seen_fp.add(fp)
            selected.append(check)

    if not selected:
        if logs is not None:
            save_json(logs / "synthesized-checks.json", {
                "schema": BASELINE_CHECKS_SYNTHESIS_SCHEMA,
                "protocol": protocol,
                "synthesized_count": 0,
                "checks": [],
                "attempts": attempts,
            })
        raise RepairError(
            "baseline_checks_failed",
            "Controller could not record any stable baseline check on the original firmware")

    validate_checks(
        selected, protocol=protocol,
        supported_protocols=supported, allow_empty=False)
    report = {
        "schema": BASELINE_CHECKS_SYNTHESIS_SCHEMA,
        "protocol": protocol,
        "synthesized_count": len(selected),
        "checks": selected,
        "attempts": attempts,
    }
    if logs is not None:
        save_json(logs / "synthesized-checks.json", report)
    return selected, report


def ensure_and_run_baseline_checks(
    control: SessionControl,
    cfg: dict,
    *,
    root: Path,
    logs: Path,
    plan: dict | None = None,
    report: dict | None = None,
    deadline: float | None = None,
    fixed_checks_runner=run_fixed_checks,
    failure_status: str = "baseline_checks_failed",
) -> dict:
    """Synthesize baseline checks when omitted, persist concrete checks, and execute them."""
    fw = cfg["firmware"]
    default_protocol = fw.get("protocol", CURRENT_PROTOCOL)
    timeout = float(fw.get("poc_request_timeout", 10))
    if not fw.get("checks"):
        try:
            supported_protocols = resolve_profile(fw["adapter"]).supported_protocols()
        except (ValueError, RepairError):
            supported_protocols = (default_protocol,)
        synthesized, synthesis_report = synthesize_baseline_checks(
            control,
            protocol=default_protocol,
            supported_protocols=supported_protocols,
            plan=plan,
            logs=root / "baseline" / "synthesized-checks",
            exit_timeout=timeout,
            deadline=deadline,
        )
        fw["checks"] = synthesized
        save_json(root / "config.json", public_config(cfg))
        if isinstance(report, dict):
            report["synthesized_baseline_checks"] = synthesis_report
    try:
        return fixed_checks_runner(
            control, fw["checks"], logs,
            exit_timeout=timeout,
            deadline=deadline,
            default_protocol=default_protocol,
        )
    except RepairError as exc:
        if exc.status == "functional_failed":
            raise RepairError(
                failure_status,
                "Fixed baseline checks do not pass on the original firmware baseline") from exc
        raise
