"""Bounded multi-step HTTP execution for management-plane firmware plans.

The runner is deliberately not a browser and not a scripting engine.  It
executes an ordered, validated list of HTTP requests, captures only declared
HTML input fields and cookies, and observes one explicitly declared empty-file
marker inside the session rootfs.  Nothing here grants arbitrary network,
filesystem, or shell access.
"""
from __future__ import annotations

import json
import re
import stat
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from typing import Iterable

from ..errors import RepairError
from ..storage import save_json
from .http import parse_response
from . import rehost
from .rehost import deliver_request
from .protocol import (FORM_CONTENT_TYPE,
                       HNAP_CONTENT_TYPE,
                       HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                       HTTP_ASCII_HNAP_SESSION_PORT80,
                       HTTP_ASCII_SOAP_MULTI_PORT,
                       HTTP_GENERIC,
                       MAX_FORM_FIELDS,
                       MAX_FORM_VALUE_BYTES,
                       RTSP_ASCII_PORT554,
                       STEP_PROTOCOLS,
                       UDP_ASCII_SSDP_MSEARCH_PORT1900,
                       UDP_DHCP_PORT67,
                       UDP_L2TP_PORT1701,
                       UDP_NETBIOS_PORT137,
                       UDP_SNMP_V2C_GET_PORT161,
                       protocol_driver)
from .semantic_oracle import (SEMANTIC_STEP_EXPECTATION, SEMANTIC_STEP_KEYS,
                              evaluate_semantic_violation,
                              validate_violation_step_fields)

MAX_STEPS = 30
MAX_CAPTURE_FIELDS = 16
MAX_COOKIE_PAIRS = 16
MAX_MARKER_PATH_CHARS = 128
MAX_CONTAINS_BYTES = 4096
MAX_REPEAT_TEXT_BYTES = 128
MAX_CAPTURE_XML_TAGS = 8
MAX_HMAC_TEXT_BYTES = 4096
COMPLETE_RECEIVE_STATES = frozenset({"eof", "response", "complete", "timeout"})
STEP_REQUEST_KEYS = (
    "method", "path", "host", "port", "referer", "cookies",
    "basic_auth", "user_agent", "soap_action", "soap_action_quoted",
    "xml_body", "st", "man", "mx",
    "headers", "json_body", "raw_body",
    "cseq", "session", "transport_hdr",
    "community", "oids", "request_id",
    "client_mac", "xid", "ciaddr", "broadcast", "hostname",
    "requested_ip", "server_id", "vendor_specific_hex",
    "tunnel_id", "session_id", "ns", "nr", "host_name",
    "assigned_tunnel_id", "receive_window_size", "vendor_name", "await_peer_sccrq",
    "name", "name_type", "pad_char", "transaction_id", "flags",
    "extra_payload_hex",
)


@dataclass
class StepState:
    """Hold response data carried between steps in a session."""
    cookies: dict[str, str]
    captures: dict[str, str]


class _InputCaptureParser(HTMLParser):
    def __init__(self, names: set[str]):
        super().__init__(convert_charrefs=True)
        self.names = names
        self.values: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "input":
            return
        fields = {name.lower(): value or "" for name, value in attrs}
        name = fields.get("name")
        if name in self.names and name not in self.values:
            self.values[name] = fields.get("value", "")


def _field_name(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise RepairError("preparation_failed", f"{label} is invalid")
    if any(ord(char) <= 32 or ord(char) >= 127 or char in "\r\n\t" for char in value):
        raise RepairError(
            "preparation_failed",
            f"{label} must be ASCII without whitespace/control bytes")
    return value


def _statuses(value: object) -> list[int] | None:
    if value is None:
        return None
    if (not isinstance(value, list) or not value or len(value) > 20
            or any(type(item) is not int or not 100 <= item <= 599
                   for item in value)):
        raise RepairError("preparation_failed",
                          "statuses must contain HTTP codes 100..599")
    return value


def _contains(value: object) -> str:
    if not isinstance(value, str) or len(value.encode("utf-8")) > MAX_CONTAINS_BYTES:
        raise RepairError("preparation_failed",
                          "contains must be text up to 4096 UTF-8 bytes")
    return value


def _form_value(value: object, captures: set[str]) -> str | dict:
    if isinstance(value, str):
        if len(value.encode("utf-8")) > MAX_FORM_VALUE_BYTES:
            raise RepairError("preparation_failed", "Form value is too long")
        return value
    if isinstance(value, dict) and set(value) == {"capture"}:
        name = _field_name(value.get("capture"), "Capture field name")
        if name not in captures:
            raise RepairError(
                "preparation_failed",
                f"Form references uncaptured field {name!r}")
        return value
    if isinstance(value, dict) and set(value) == {"text", "count"}:
        text = value.get("text")
        count = value.get("count")
        if (not isinstance(text, str) or not text
                or len(text.encode("utf-8")) > MAX_REPEAT_TEXT_BYTES
                or any(ord(char) <= 32 or ord(char) >= 127 for char in text)):
            raise RepairError("preparation_failed",
                              "Repeated form text must be bounded ASCII")
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise RepairError("preparation_failed",
                              "Repeat count must be a positive integer")
        if len(text.encode("utf-8")) * count > MAX_FORM_VALUE_BYTES:
            raise RepairError("preparation_failed",
                              "Expanded form value is too long")
        return value
    raise RepairError("preparation_failed",
                      "Form values must be text, {'capture': name}, or "
                      "{'text': text, 'count': count}")


def _expanded_form_value(value: str | dict) -> str:
    if not isinstance(value, dict):
        return value
    if set(value) == {"text", "count"}:
        return value["text"] * value["count"]
    return ""


_CAPTURE_TOKEN = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]{0,31})\}")


def _capture_name(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) > 32:
        raise RepairError("preparation_failed", f"{label} must be a short name")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", value):
        raise RepairError("preparation_failed",
                          f"{label} must match [A-Za-z_][A-Za-z0-9_]{{0,31}}")
    return value


def _hnap_derivations(step: dict,
                      available: set[str]) -> tuple[list[str], dict | None]:
    """Validate the HNAP capture/HMAC declarations for one step."""
    raw_capture = step.get("capture_xml", [])
    if not isinstance(raw_capture, list) or len(raw_capture) > MAX_CAPTURE_XML_TAGS:
        raise RepairError("preparation_failed",
                          f"capture_xml allows up to {MAX_CAPTURE_XML_TAGS} tags")
    capture_xml = [_capture_name(name, "capture_xml tag") for name in raw_capture]
    if len(set(capture_xml)) != len(capture_xml):
        raise RepairError("preparation_failed", "capture_xml tags must be unique")
    raw = step.get("hmac_md5")
    if raw is None:
        return capture_xml, None
    if not isinstance(raw, dict) or set(raw) != {"key", "text", "into"}:
        raise RepairError(
            "preparation_failed",
            "hmac_md5 requires exactly key/text/into")
    key = raw["key"]
    if isinstance(key, dict):
        if set(key) != {"capture"}:
            raise RepairError("preparation_failed",
                              "hmac_md5.key capture form is {'capture': name}")
        name = _capture_name(key["capture"], "hmac_md5 key capture")
        if name not in available:
            raise RepairError(
                "preparation_failed",
                f"hmac_md5 key references uncaptured value {name!r}")
        key_spec = {"capture": name}
    elif isinstance(key, str) and key:
        if len(key.encode("utf-8")) > MAX_FORM_VALUE_BYTES:
            raise RepairError("preparation_failed", "hmac_md5 key is too long")
        key_spec = key
    else:
        raise RepairError("preparation_failed",
                          "hmac_md5.key must be text or {'capture': name}")
    text = raw["text"]
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_HMAC_TEXT_BYTES:
        raise RepairError("preparation_failed", "hmac_md5.text is invalid")
    for token in _CAPTURE_TOKEN.findall(text):
        if token not in available:
            raise RepairError(
                "preparation_failed",
                f"hmac_md5.text references uncaptured value {token!r}")
    into = _capture_name(raw["into"], "hmac_md5 into")
    if into in available:
        raise RepairError("preparation_failed",
                          f"hmac_md5 into redefines captured value {into!r}")
    return capture_xml, {"key": key_spec, "text": text, "into": into}


def _expand_captures(text: str, captures: dict[str, str]) -> str:
    def replace(match):
        name = match.group(1)
        if name not in captures:
            raise RepairError("preparation_failed",
                              f"unresolved capture {name!r}")
        return captures[name]
    return _CAPTURE_TOKEN.sub(replace, text)


def _hmac_md5_hex(key: str, text: str) -> str:
    import hashlib
    import hmac as _hmac
    return _hmac.new(key.encode("utf-8"), text.encode("utf-8"),
                     hashlib.md5).hexdigest().upper()


def _capture_xml_values(body: bytes, names: list[str]) -> dict[str, str]:
    """Extract at most ``names`` flat XML element texts, bounded."""
    text = body.decode("utf-8", "replace")
    found: dict[str, str] = {}
    for name in names:
        match = re.search(
            r"<" + re.escape(name) + r"(?:\s[^>]*)?>(.*?)</"
            + re.escape(name) + r">", text, re.DOTALL)
        if match and len(match.group(1)) <= 4096:
            found[name] = match.group(1).strip()
    return found


def validate_marker(marker: object) -> str:
    """Check a marker path against the guest path constraints or raise RepairError."""
    if not isinstance(marker, str) or not marker.startswith("/") \
            or len(marker) > MAX_MARKER_PATH_CHARS or "\\" in marker or "\x00" in marker:
        raise RepairError("preparation_failed",
                          "marker must be a bounded absolute guest path")
    path = PurePosixPath(marker)
    if not path.parts or any(part in {"", ".", ".."} for part in path.parts[1:]):
        raise RepairError("preparation_failed", "marker path is not canonical")
    return marker


def validate_steps(steps: object, *, protocol: str) -> list[dict]:
    """Normalize scenario steps for the declared protocol. Invalid input raises RepairError."""
    if protocol not in STEP_PROTOCOLS:
        raise RepairError(
            "protocol_unsupported",
            "Multi-step scenarios require a registered step-capable protocol")
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise RepairError("preparation_failed",
                          f"A scenario requires 1..{MAX_STEPS} steps")
    driver = protocol_driver(protocol)
    ids: set[str] = set()
    clean: list[dict] = []
    available_captures: set[str] = set()
    allowed = {
        "id", "method", "path", "host", "port", "referer", "form",
        "content_type", "capture_cookies", "capture_fields", "expect",
        "statuses", "contains", "accept_timeout", "basic_auth",
        "user_agent", "soap_action", "soap_action_quoted", "xml_body",
        "st", "man", "mx", "headers", "json_body", "raw_body",
        "cseq", "session", "transport_hdr", "community", "oids", "request_id",
        "client_mac", "xid", "ciaddr", "broadcast", "hostname", "requested_ip",
        "server_id", "vendor_specific_hex",
        "tunnel_id", "session_id", "ns", "nr", "host_name",
        "assigned_tunnel_id", "receive_window_size", "vendor_name", "await_peer_sccrq",
        "name", "name_type", "pad_char", "transaction_id", "flags",
        "extra_payload_hex",
        "capture_xml", "hmac_md5", *SEMANTIC_STEP_KEYS,
    }
    ssdp = protocol == UDP_ASCII_SSDP_MSEARCH_PORT1900
    snmp = protocol == UDP_SNMP_V2C_GET_PORT161
    rtsp = protocol == RTSP_ASCII_PORT554
    udp_datagram_protocol = protocol in {
        UDP_SNMP_V2C_GET_PORT161,
        UDP_DHCP_PORT67,
        UDP_L2TP_PORT1701,
        UDP_NETBIOS_PORT137,
    }
    for step in steps:
        if not isinstance(step, dict) or set(step) - allowed:
            raise RepairError("preparation_failed", "Invalid multi-step fields")
        if ssdp:
            if step.get("path", "*") not in ("*", "/"):
                raise RepairError(
                    "preparation_failed",
                    "SSDP M-SEARCH requests require path '*' or '/'")
        elif udp_datagram_protocol:
            pass
        elif rtsp:
            path = step.get("path", "/")
            if not isinstance(path, str) or (not path.startswith("/") and not path.startswith("rtsp://")):
                raise RepairError(
                    "preparation_failed",
                    "RTSP step path must start with '/' or 'rtsp://'")
        elif not isinstance(step.get("path"), str) or not step["path"].startswith("/"):
            raise RepairError(
                "preparation_failed",
                "Each multi-step request requires an explicit absolute path")
        ident = _field_name(step.get("id"), "Step id").replace("-", "_")
        if not ident.isidentifier() or ident in ids:
            raise RepairError("preparation_failed", "Step ids must be unique identifiers")
        ids.add(ident)
        form_spec = step.get("form", {})
        if not isinstance(form_spec, dict) or len(form_spec) > MAX_FORM_FIELDS:
            raise RepairError("preparation_failed", "Invalid form object")
        capture_names = step.get("capture_fields", [])
        if not isinstance(capture_names, list) or len(capture_names) > MAX_CAPTURE_FIELDS:
            raise RepairError("preparation_failed", "Invalid capture_fields list")
        captures = {_field_name(name, "Capture field name") for name in capture_names}
        if len(captures) != len(capture_names):
            raise RepairError("preparation_failed", "Capture field names must be unique")
        hnap = protocol == HTTP_ASCII_HNAP_SESSION_PORT80
        capture_xml, hmac = _hnap_derivations(
            step, available_captures) if hnap else ([], None)
        form = {name: _form_value(value, available_captures)
                for name, value in form_spec.items()}
        request = {
            key: step[key] for key in STEP_REQUEST_KEYS
            if key not in {"soap_action", "soap_action_quoted"} and key in step
        }
        if step.get("soap_action") is not None and protocol == HTTP_GENERIC:
            request["soap_action"] = step["soap_action"]
            if step.get("soap_action_quoted") is not None:
                request["soap_action_quoted"] = step["soap_action_quoted"]
        if form:
            request["form"] = {
                name: _expanded_form_value(value)
                for name, value in form.items()
            }
            request["content_type"] = step.get("content_type", FORM_CONTENT_TYPE)
        if hnap:
            request["path"] = step["path"]
            request["soap_action"] = step.get("soap_action")
            request["xml_body"] = step.get("xml_body")
            if step.get("soap_action_quoted") is not None:
                request["soap_action_quoted"] = step["soap_action_quoted"]
            if step.get("form"):
                raise RepairError(
                    "preparation_failed", "HNAP steps cannot carry a form body")
        if protocol == HTTP_ASCII_SOAP_MULTI_PORT:
            request["soap_action"] = step.get("soap_action")
            request["xml_body"] = step.get("xml_body")
            if step.get("soap_action_quoted") is not None:
                request["soap_action_quoted"] = step["soap_action_quoted"]
            if step.get("form"):
                raise RepairError(
                    "preparation_failed", "SOAP steps cannot carry a form body")
        driver.validate_request(request)
        if protocol not in {HTTP_ASCII_SOAP_MULTI_PORT,
                            HTTP_ASCII_HNAP_SESSION_PORT80,
                            UDP_ASCII_SSDP_MSEARCH_PORT1900,
                            HTTP_GENERIC,
                            RTSP_ASCII_PORT554,
                            UDP_SNMP_V2C_GET_PORT161,
                            UDP_DHCP_PORT67,
                            UDP_L2TP_PORT1701,
                            UDP_NETBIOS_PORT137} and \
                step.get("content_type", FORM_CONTENT_TYPE) != FORM_CONTENT_TYPE:
            raise RepairError("preparation_failed", "Unsupported form content type")
        if step.get("capture_cookies", False) not in (True, False):
            raise RepairError("preparation_failed", "capture_cookies must be boolean")
        accept_timeout = step.get("accept_timeout", False)
        if accept_timeout not in (True, False):
            raise RepairError("preparation_failed", "accept_timeout must be boolean")
        if accept_timeout and (not step.get("contains")
                               or step.get("statuses") is None):
            raise RepairError(
                "preparation_failed",
                "accept_timeout requires explicit statuses and contains")
        if step.get("expect", "response") not in {
                "response", "fatal_exit", "marker_created", "marker_absent",
                SEMANTIC_STEP_EXPECTATION}:
            raise RepairError("preparation_failed", "Invalid step expectation")
        violation_fields = validate_violation_step_fields(step)
        contains = step.get("contains", "")
        _contains(contains)
        clean.append({
            **step,
            **violation_fields,
            "form": form,
            "capture_fields": sorted(captures),
            "statuses": _statuses(step.get("statuses")),
            "contains": contains,
            "accept_timeout": accept_timeout,
            **({"capture_xml": capture_xml} if hnap else {}),
            **({"hmac_md5": hmac} if hmac else {}),
        })
        available_captures.update(captures)
        available_captures.update(capture_xml)
        if hmac:
            available_captures.add(hmac["into"])
    return clean


def _marker_path(session: Path, marker: str) -> Path:
    guest = PurePosixPath(validate_marker(marker))
    # Vendor paths such as /var/... are proot bindings onto the session
    # runtime directory, not part of the rootfs copy.  The supervisor
    # publishes its guest->host bindings in the session report; resolve
    # the marker through the longest matching binding and fall back to
    # the rootfs copy otherwise.
    root = session / "rootfs"
    bindings = _guest_path_bindings(session)
    prefix = "/"
    text = validate_marker(marker)
    relative = tuple(part for part in text.split("/") if part)
    for candidate in sorted((str(item) for item in bindings), key=len, reverse=True):
        if text == candidate or text.startswith(candidate + "/"):
            prefix = candidate
            break
    if prefix != "/":
        base = Path(bindings[PurePosixPath(prefix)])
        relative = tuple(part for part in text[len(prefix):].split("/") if part)
        path = base.joinpath(*relative)
        current = base
    else:
        path = root.joinpath(*guest.parts[1:])
        current = root
    try:
        root_mode = current.lstat().st_mode
        if not stat.S_ISDIR(root_mode) or stat.S_ISLNK(root_mode):
            raise OSError("session rootfs is not a directory")
        for part in relative[:-1]:
            current = current / part
            mode = current.lstat().st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
                raise OSError("marker parent is not an owned directory")
    except OSError as exc:
        raise RepairError("infrastructure_failed",
                          f"Invalid marker path in session: {exc}") from exc
    return path


def _guest_path_bindings(session: Path) -> dict[PurePosixPath, str]:
    try:
        report = json.loads((session / "report.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    raw = report.get("guest_path_bindings") if isinstance(report, dict) else None
    if not isinstance(raw, dict):
        return {}
    bindings: dict[PurePosixPath, str] = {}
    for guest, host in raw.items():
        if isinstance(guest, str) and guest.startswith("/") and len(guest) > 1 \
                and isinstance(host, str) and host.startswith("/"):
            bindings[PurePosixPath(guest)] = host
    return bindings


def observe_marker(session: Path, marker: str) -> dict:
    """Read existence and size from the session marker. An invalid file raises RepairError."""
    path = _marker_path(session, marker)
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return {"exists": False, "guest_path": marker}
    except OSError as exc:
        raise RepairError("infrastructure_failed",
                          f"Cannot observe marker: {exc}") from exc
    if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
        raise RepairError("infrastructure_failed",
                          "Marker must be a regular file, not a symlink or directory")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise RepairError("infrastructure_failed",
                          f"Cannot stat marker: {exc}") from exc
    return {"exists": True, "guest_path": marker,
            "regular_file": True, "size": size, "empty": size == 0}


def _clean_marker(session: Path, marker: str) -> bool:
    path = _marker_path(session, marker)
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise RepairError("infrastructure_failed",
                          f"Cannot inspect marker before cleanup: {exc}") from exc
    if stat.S_ISLNK(mode) or not stat.S_ISREG(mode) or path.stat().st_size != 0:
        raise RepairError("infrastructure_failed",
                          "Refusing to clean a non-empty or non-regular marker")
    try:
        path.unlink()
        return True
    except OSError as exc:
        raise RepairError("infrastructure_failed",
                          f"Cannot clean declared marker: {exc}") from exc


def _cookie_values(parsed) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in parsed.headers.get(b"set-cookie", ()):
        pair = raw.split(b";", 1)[0].decode("ascii", "strict")
        name, separator, value = pair.partition("=")
        if not separator or not name or len(values) >= MAX_COOKIE_PAIRS:
            continue
        try:
            protocol_driver(HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80).validate_request(
                {"method": "GET", "path": "/", "cookies": {name: value}})
        except RepairError:
            continue
        values[name] = value
    return values


def _capture_inputs(body: bytes, names: Iterable[str]) -> dict[str, str]:
    wanted = set(names)
    parser = _InputCaptureParser(wanted)
    try:
        parser.feed(body.decode("utf-8", "replace"))
        parser.close()
    except Exception:
        return {}
    return {name: value for name, value in parser.values.items()
            if len(value.encode("utf-8")) <= MAX_FORM_VALUE_BYTES}


def _resolve_form(spec: dict, state: StepState) -> dict[str, str]:
    resolved: dict[str, str] = {}
    for name, value in spec.items():
        if isinstance(value, dict):
            if set(value) == {"text", "count"}:
                resolved[name] = value["text"] * value["count"]
                continue
            try:
                value = state.captures[value["capture"]]
            except KeyError as exc:
                raise RepairError(
                    "reproduction_failed",
                    f"Captured field {value['capture']!r} is missing") from exc
        resolved[name] = value
    return resolved


def _delivery_complete(delivery: dict) -> bool:
    receive = delivery.get("receive")
    if receive == "timeout":
        return delivery.get("http_complete") is True
    return (receive in COMPLETE_RECEIVE_STATES
            and delivery.get("http_complete", True) is True)


def _step_failed(record: dict, reason: str) -> dict:
    record.update(status="failed", reason=reason)
    return record


def execute_steps(control, steps: object, *, protocol: str,
                  phase: str = "baseline", marker: str | None = None,
                  exit_timeout: float = 10.0,
                  deadline: float | None = None,
                  allow_fatal_exit: bool = False,
                  final_statuses: list | None = None,
                  post_response_exit_timeout: float | None = None,
                  marker_size_fn=None) -> dict:
    """Execute a bounded scenario and return observation records.

    In ``baseline`` phase, a step may expect ``marker_created`` or an
    attributable ``fatal_exit``.  In ``candidate`` and ``fixed`` phases every
    step must respond; both former side effects must disappear.  Diagnostic
    probes are the only candidate-phase caller that may opt into an
    attributable fatal exit when replaying the already-confirmed trigger.
    """
    if phase not in {"baseline", "candidate", "fixed"}:
        raise RepairError("preparation_failed", "Invalid multi-step phase")
    clean_steps = validate_steps(steps, protocol=protocol)
    state = StepState(cookies={}, captures={})
    marker_cleaned_at_start = False
    marker_before: dict | None = None
    if marker is not None:
        marker_before = observe_marker(control.session, marker)
        marker_cleaned_at_start = _clean_marker(control.session, marker)
    target_start = control.current_target()
    results: list[dict] = []
    try:
        for step_index, item in enumerate(clean_steps):
            current = control.current_target()
            if current.get("sha256") != target_start.get("sha256"):
                raise RepairError("integrity_failed",
                                  "Target bytes changed during HTTP scenario")
            hnap = protocol == HTTP_ASCII_HNAP_SESSION_PORT80
            hmac = item.get("hmac_md5")
            if hmac:
                key = hmac["key"]
                if isinstance(key, dict):
                    key = state.captures.get(key["capture"], "")
                state.captures[hmac["into"]] = _hmac_md5_hex(
                    key, _expand_captures(hmac["text"], state.captures))
            form = {} if hnap else _resolve_form(item.get("form", {}), state)
            request = {key: item[key] for key in STEP_REQUEST_KEYS
                       if key != "cookies" and key in item}
            if hnap:
                request.pop("referer", None)
                request.pop("basic_auth", None)
                request.pop("user_agent", None)
                request["path"] = item["path"]
                request["method"] = "POST"
                if isinstance(request.get("xml_body"), str):
                    request["xml_body"] = _expand_captures(
                        request["xml_body"], state.captures)
                if state.captures.get("HNAP_AUTH"):
                    request["hnap_auth"] = state.captures["HNAP_AUTH"]
            if form:
                request["form"] = form
                request["content_type"] = item.get(
                    "content_type", FORM_CONTENT_TYPE)
            if state.cookies:
                request["cookies"] = dict(sorted(state.cookies.items()))
            marker_before_bytes = (int(marker_size_fn())
                                   if marker_size_fn is not None else None)
            exits_before = len(control.target_exits())
            req_timeout = max(0.0, float(exit_timeout))
            if (isinstance(target_start, dict)
                    and target_start.get("lifecycle") == "per-request-cgi"):
                req_timeout = max(req_timeout, 90.0)
            delivery = deliver_request(
                control, request, protocol=protocol,
                timeout=req_timeout)
            exit_wait = (
                exit_timeout
                if (post_response_exit_timeout is None
                    or item.get("expect") == "fatal_exit")
                else max(0.0, float(post_response_exit_timeout))
            )
            new_exits = rehost.observe_exits(
                control, exits_before, exit_wait, deadline=deadline)
            marker_after_bytes = (int(marker_size_fn())
                                  if marker_size_fn is not None else None)
            response = bytes.fromhex(delivery.get("response_hex", ""))
            method = request.get("method", "GET")
            parsed = protocol_driver(protocol).parse_response(response, method)
            record = {
                "id": item["id"],
                "expect": item.get("expect", "response"),
                "request": request,
                "capture_cookies": bool(item.get("capture_cookies", False)),
                "capture_fields": list(item.get("capture_fields", [])),
                "delivery": {key: delivery.get(key)
                             for key in ("bytes", "sha256", "receive", "protocol")},
                "http_status": parsed.status if parsed is not None else None,
                "exits": new_exits,
                **({"marker_bytes_before": marker_before_bytes,
                    "marker_bytes_after": marker_after_bytes}
                   if marker_size_fn is not None else {}),
            }
            if marker is not None:
                marker_after = observe_marker(control.session, marker)
                if (not marker_after.get("exists")
                        and item.get("expect") == "marker_created"):
                    wait_cap = (
                        min(3.0, max(0.5, float(exit_timeout)))
                        if phase == "baseline" else 0.3
                    )
                    poll_deadline = time.monotonic() + wait_cap
                    if deadline is not None:
                        poll_deadline = min(poll_deadline, deadline)
                    while time.monotonic() < poll_deadline:
                        time.sleep(0.1)
                        marker_after = observe_marker(control.session, marker)
                        if marker_after.get("exists"):
                            break
                record["marker_after"] = marker_after
            if new_exits:
                last_exit = new_exits[-1]
                attributable = (
                    (phase == "baseline" or allow_fatal_exit)
                    and item.get("expect") == "fatal_exit"
                    and last_exit.get("pid") == target_start.get("pid")
                    and last_exit.get("sha256") == target_start.get("sha256")
                    and last_exit.get("intentional") is not True
                    and last_exit.get("signal_name") in {
                        "SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGFPE"})
                if attributable:
                    record.update(status="fault_confirmed", reason=None,
                                  exit_record=last_exit)
                    results.append(record)
                else:
                    results.append(_step_failed(record, "target_exited"))
                break
            statuses = item.get("statuses")
            contains = item.get("contains", "")
            if statuses is None and final_statuses \
                    and step_index == len(clean_steps) - 1:
                statuses = list(final_statuses)
            timeout_accepted = (
                delivery.get("receive") == "timeout"
                and item.get("accept_timeout") is True
                and statuses is not None
                and parsed is not None
                and parsed.status in statuses
                and bool(contains)
                and contains.encode("utf-8") in parsed.body
            )
            udp_silent_drop_accepted = (
                phase != "baseline"
                and item.get("expect") == "fatal_exit"
                and str(protocol or "").startswith("udp-")
                and not new_exits
                and parsed is None
                and statuses is None
                and not contains
                and (_delivery_complete(delivery)
                     or (delivery.get("receive") == "timeout"
                         and int(delivery.get("bytes") or 0) > 0))
            )
            if udp_silent_drop_accepted:
                record.update(status="ok", reason=None, silent_drop=True)
                results.append(record)
                continue
            if (not _delivery_complete(delivery) and not timeout_accepted) \
                    or parsed is None:
                results.append(_step_failed(record, "incomplete_response"))
                break
            if statuses is not None and parsed.status not in statuses:
                results.append(_step_failed(record, "http_status_mismatch"))
                break
            if contains and contains.encode("utf-8") not in parsed.body:
                results.append(_step_failed(record, "contains_mismatch"))
                break
            if item.get("capture_cookies", False):
                captured_cookies = _cookie_values(parsed)
                record["captured_cookies"] = sorted(captured_cookies)
                if not captured_cookies:
                    results.append(_step_failed(record, "missing_cookie"))
                    break
                state.cookies.update(captured_cookies)
                if len(state.cookies) > MAX_COOKIE_PAIRS:
                    results.append(_step_failed(record, "too_many_cookies"))
                    break
            wanted = item.get("capture_fields", [])
            captured = _capture_inputs(parsed.body, wanted)
            missing = [name for name in wanted if name not in captured]
            if missing:
                results.append(_step_failed(
                    record, "missing_capture_fields:" + ",".join(missing)))
                break
            state.captures.update(captured)
            wanted_xml = item.get("capture_xml", [])
            captured_xml = _capture_xml_values(parsed.body, wanted_xml)
            missing_xml = [name for name in wanted_xml
                           if name not in captured_xml]
            if missing_xml:
                results.append(_step_failed(
                    record, "missing_capture_xml:" + ",".join(missing_xml)))
                break
            state.captures.update(captured_xml)
            if captured_xml:
                record["captured_xml"] = sorted(captured_xml)
            expect = item.get("expect", "response")
            if expect == SEMANTIC_STEP_EXPECTATION:
                violation = evaluate_semantic_violation(response, parsed, item)
                record["violation_observed"] = violation["observed"]
                record["violation_detail"] = violation
                if item.get("safe_statuses") is not None:
                    record["safe_statuses"] = list(item["safe_statuses"])
                if phase == "baseline":
                    if not violation["observed"]:
                        results.append(_step_failed(record, "violation_not_observed"))
                        break
                else:
                    if violation["observed"]:
                        results.append(_step_failed(record, "violation_persisted"))
                        break
                    safe_statuses = item.get("safe_statuses")
                    if safe_statuses is not None and parsed.status not in safe_statuses:
                        results.append(_step_failed(record, "candidate_status_mismatch"))
                        break
            elif phase == "baseline" and expect == "marker_created":
                after = record.get("marker_after", {})
                if not after.get("exists") or not after.get("empty"):
                    results.append(_step_failed(record, "marker_not_created"))
                    break
            elif ((phase != "baseline" or expect == "marker_absent")
                  and marker is not None
                  and record.get("marker_after", {}).get("exists")):
                results.append(_step_failed(record, "unexpected_marker"))
                break
            record["status"] = "ok"
            record["reason"] = None
            results.append(record)
        try:
            target_end = control.current_target()
        except RepairError:
            target_end = {"state": "unavailable"}
        stable = (target_end.get("pid") == target_start.get("pid")
                  and target_end.get("sha256") == target_start.get("sha256"))
        return {
            "phase": phase,
            "protocol": protocol,
            "marker": marker,
            "marker_before": marker_before,
            "marker_cleaned_at_start": marker_cleaned_at_start,
            "target_start": target_start,
            "target_end": target_end,
            "stable_identity": stable,
            "results": results,
            "passed": bool(results) and len(results) == len(clean_steps)
                      and (stable or allow_fatal_exit)
                      and all(item["status"] in (
                          "ok", "fault_confirmed" if allow_fatal_exit
                          else "ok") for item in results),
        }
    finally:
        if marker is not None:
            try:
                _clean_marker(control.session, marker)
            except RepairError:
                # Observation already recorded the unsafe/stuck marker.  Do
                # not replace a reproduction verdict with cleanup noise.
                pass


def marker_scenario_passed(report: dict, *, phase: str) -> bool:
    """Check recorded marker results against the expectations for the given phase."""
    if not report.get("passed"):
        return False
    if phase != "baseline":
        return all(not step.get("marker_after", {}).get("exists")
                   for step in report.get("results", []))
    confirmed = [
        step for step in report.get("results", [])
        if step.get("expect") == "marker_created"
        and step.get("marker_after", {}).get("exists")
        and step.get("marker_after", {}).get("empty")
    ]
    return bool(confirmed)


def retryable_transport_failure(execution: dict) -> bool:
    """Return True when an incomplete HTTP response reflects a transient transport hiccup.

    A candidate or baseline step that returned an unexpected HTTP status,
    matched a violation, created a marker, or produced a target exit has a
    decisive behavioral verdict and must NOT be retried.
    """
    if execution.get("passed") or not execution.get("stable_identity"):
        return False
    failures = [item for item in execution.get("results", [])
                if isinstance(item, dict) and item.get("status") != "ok"]
    return bool(failures) and all(
        item.get("reason") == "incomplete_response"
        and (item.get("delivery") or {}).get("receive") != "timeout"
        and not item.get("exits")
        for item in failures
    )


def save_progress(path: Path, report: dict) -> None:
    """Write a JSON-compatible snapshot of the progress report."""
    safe = json.loads(json.dumps(report, ensure_ascii=False, default=str))
    save_json(path, safe)
