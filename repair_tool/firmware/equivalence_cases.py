"""Trigger carrier extraction and equivalence-class generation helpers."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import re
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse
from xml.etree import ElementTree

from .format_string import (
    format_string_attack_variants,
    is_format_string_payload,
)
from .site_probe import parse_site_address
from .network_protocols import (
    UDP_DHCP_PORT67,
    UDP_L2TP_PORT1701,
    UDP_NETBIOS_PORT137,
)
from .protocol import (
    HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
    HTTP_ASCII_GET_HEAD_PORT80,
    HTTP_ASCII_HNAP_SESSION_PORT80,
    HTTP_ASCII_HNAP_SOAPACTION_PORT80,
    HTTP_ASCII_SOAP_MULTI_PORT,
    MAX_FORM_BODY_BYTES,
    MAX_FORM_VALUE_BYTES,
    MAX_SOAP_ACTION_BYTES,
    MAX_XML_BODY_BYTES,
    STEP_PROTOCOLS,
    UDP_ASCII_SSDP_MSEARCH_PORT1900,
)
from .semantic_oracle import is_semantic_violation_outcome
from .udp_protocol import MAX_SSDP_ST_BYTES

MAX_EQUIVALENCE_PAYLOAD_BYTES = 32768
_MAX_PATH_TRIGGER_BYTES = 8192
_NBNS_FIXED_HEADER_BYTES = 50
_MAX_DHCP_HOSTNAME_BYTES = 255
_MAX_NETBIOS_EXTRA_BYTES = 512
_MAX_L2TP_AVP_BYTES = 1017
_FIXED_CARRIER_KINDS = frozenset({
    "xml_tag_name", "path_segment", "ssdp_st", "snmp_oid", "rtsp_uri",
    "dhcp_hostname", "netbios_extra_payload", "l2tp_avp",
})

_XML_TAG_VALUE_RE = re.compile(r"<([A-Za-z0-9_:-]+)>([^<]*)</\1>")
_XML_OPEN_OR_SELF_RE = re.compile(r"<([A-Za-z_:][A-Za-z0-9_.:-]*)\b([^>]*)(/?)>")
_STANDARD_SOAP_TAGS = frozenset({
    "soap:Envelope", "soapenv:Envelope", "Envelope",
    "soap:Header", "soapenv:Header", "Header",
    "soap:Body", "soapenv:Body", "Body",
    "Login", "GetDeviceSettings",
})
_SHELL_META_CHARS = ";|`$><&\n\r'\""
_AUTH_ONLY_FORM_KEYS = frozenset({
    "login_name", "login_n", "login_pass", "log_pass",
    "graph_code", "graph_id", "alert_id", "login",
})

# Need a dataclass for normalized trigger properties.
from dataclasses import dataclass  # noqa: E402
from .carrier_path import mutate_carrier_path, resolve_carrier_path


@dataclass(frozen=True)
class TriggerInfo:
    """Store normalized properties of the input used in equivalence checks."""

    protocol: str
    outcome: str
    marker: str | None
    pre_steps: tuple[dict, ...]
    trigger_request: dict
    field_name: str
    field_kind: str
    original_value: str
    value_prefix: str = ""
    body_key: str = "body"
    post_steps: tuple[dict, ...] = ()
    json_key: str = ""
    carrier_path: tuple[str, ...] = ()


def _shell_injection_score(value: str, marker: str | None) -> tuple[int, int, int]:
    marker_name = Path(marker).name if marker else ""
    marker_hit = int(
        bool(marker) and (
            marker in value
            or (bool(marker_name) and (f">{marker_name}" in value or (len(marker_name) >= 3 and marker_name in value)))
        )
    )
    has_meta = int(any(ch in value for ch in _SHELL_META_CHARS))
    return marker_hit, has_meta, len(value)


def _pick_best_pair(
    pairs: list[tuple[str, str]],
    *,
    prefer_shell_meta: bool = False,
    marker: str | None = None,
) -> tuple[str, str]:
    if prefer_shell_meta:
        shell_cands = [
            item for item in pairs
            if _shell_injection_score(item[1], marker)[:2] != (0, 0)
        ]
        if shell_cands:
            return max(shell_cands, key=lambda item: _shell_injection_score(item[1], marker))
    return max(pairs, key=lambda item: len(item[1]))


def _pick_query_field(
    path: str,
    preferred: str | None = None,
    *,
    prefer_shell_meta: bool = False,
    marker: str | None = None,
) -> tuple[str, str] | None:
    parsed = urlparse(path)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if not pairs:
        return None
    if preferred:
        for key, value in pairs:
            if key == preferred:
                return key, value
    return _pick_best_pair(pairs, prefer_shell_meta=prefer_shell_meta, marker=marker)


def _pick_xml_field(
    body: str,
    preferred: str | None = None,
    *,
    prefer_shell_meta: bool = False,
    marker: str | None = None,
) -> tuple[str, str] | None:
    matches = _XML_TAG_VALUE_RE.findall(body)
    if not matches:
        return None
    if preferred:
        for tag, value in matches:
            if tag == preferred:
                return tag, value
    non_empty = [(tag, value) for tag, value in matches if value]
    pool = non_empty if non_empty else matches
    return _pick_best_pair(pool, prefer_shell_meta=prefer_shell_meta, marker=marker)


def _pick_xml_tag_name(
    body: str,
    preferred: str | None = None,
) -> str | None:
    tags = [m.group(1) for m in _XML_OPEN_OR_SELF_RE.finditer(body)]
    if not tags:
        return None
    if preferred and preferred in tags and preferred != "xml_tag_name":
        return preferred
    candidates = [t for t in tags if t not in _STANDARD_SOAP_TAGS]
    if not candidates:
        candidates = tags
    longest = max(candidates, key=len)
    if preferred == "xml_tag_name" or len(longest) >= 32:
        return longest
    return None


def _pick_form_string_field(
    body: str,
    preferred: str | None = None,
    *,
    prefer_shell_meta: bool = False,
    marker: str | None = None,
) -> tuple[str, str] | None:
    pairs = parse_qsl(body, keep_blank_values=True)
    if not pairs:
        return None
    if preferred:
        for key, value in pairs:
            if key == preferred:
                return key, value
    return _pick_best_pair(pairs, prefer_shell_meta=prefer_shell_meta, marker=marker)


def _pick_json_object_field(
    raw_value: str,
    preferred: str | None = None,
    *,
    prefer_shell_meta: bool = False,
    marker: str | None = None,
) -> tuple[str, str] | None:
    if not isinstance(raw_value, str) or not raw_value.lstrip().startswith("{"):
        return None
    try:
        obj = json.loads(raw_value)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    pairs = [
        (k, v) for k, v in obj.items()
        if isinstance(k, str) and isinstance(v, str)
    ]
    if not pairs:
        return None
    if preferred:
        for key, value in pairs:
            if key == preferred:
                return key, value
    return _pick_best_pair(pairs, prefer_shell_meta=prefer_shell_meta, marker=marker)


def _parse_json_object(raw_value: object) -> dict:
    if isinstance(raw_value, str) and raw_value.lstrip().startswith("{"):
        try:
            obj = json.loads(raw_value)
        except ValueError:
            return {}
        if isinstance(obj, dict):
            return dict(obj)
    return {}


def _resolved_form_value(raw: object) -> tuple[str, str] | None:
    if isinstance(raw, str):
        return "", raw
    if isinstance(raw, dict) and {"text", "count"} <= set(raw):
        prefix = str(raw.get("prefix") or "")
        text = str(raw.get("text") or "")
        count = int(raw.get("count") or 0)
        return prefix, text * count
    return None


def _pick_form_dict_field(
    form: dict,
    preferred: str | None = None,
    *,
    prefer_shell_meta: bool = False,
    marker: str | None = None,
) -> tuple[str, str, str] | None:
    candidates: list[tuple[str, str, str]] = []
    for key, raw in form.items():
        if not isinstance(key, str):
            continue
        resolved = _resolved_form_value(raw)
        if resolved is None:
            continue
        prefix, val = resolved
        candidates.append((key, prefix, val))
    if not candidates:
        return None
    if preferred:
        for key, prefix, val in candidates:
            if key == preferred:
                return key, prefix, val
    if prefer_shell_meta:
        shell_cands = [
            item for item in candidates
            if _shell_injection_score(item[1] + item[2], marker)[:2] != (0, 0)
        ]
        if shell_cands:
            return max(shell_cands, key=lambda item: _shell_injection_score(item[1] + item[2], marker))
    return max(candidates, key=lambda item: len(item[1]) + len(item[2]))


def _soap_action_parts(soap: object) -> tuple[str, str]:
    if isinstance(soap, dict):
        prefix = str(soap.get("prefix") or "")
        original = str(soap.get("text") or "") * int(soap.get("count") or 0)
        return prefix, original
    if isinstance(soap, str):
        prefix, _, original = soap.rpartition("/")
        return (prefix + "/" if prefix else ""), original
    return "", ""


def _decode_hex_latin1(raw_hex: str) -> str:
    """Decode an even-length hex string into a 1-char-per-byte latin1 string."""
    if not raw_hex or len(raw_hex) % 2 != 0:
        return ""
    try:
        return bytes.fromhex(raw_hex).decode("latin-1")
    except ValueError:
        return ""


def _encode_binary_payload(value: str, max_bytes: int) -> bytes:
    """Encode a mutation string to raw bytes bounded to ``max_bytes``."""
    raw = value.encode("latin-1") if all(ord(ch) < 256 for ch in value) else value.encode("utf-8")
    return raw[:max_bytes]


def _pick_l2tp_avp_field(req: dict, preferred: str | None = None) -> tuple[str, str] | None:
    """Pick the mutable L2TPv2 AVP string field from a request dict."""
    candidates = [
        (key, req[key]) for key in ("host_name", "vendor_name")
        if isinstance(req.get(key), str) and req[key]
    ]
    if not candidates:
        return None
    if preferred:
        for key, val in candidates:
            if key == preferred:
                return key, val
    return max(candidates, key=lambda item: len(item[1]))


def _step_field_probe(req: dict, preferred: str | None) -> tuple[bool, int]:
    """Return ``(matches_preferred_field, max_value_len)`` for one step."""
    has_preferred = False
    max_len = 0
    pref = preferred.strip() if isinstance(preferred, str) and preferred.strip() else None

    form = req.get("form")
    if isinstance(form, dict) and form:
        for key, raw in form.items():
            if not isinstance(key, str):
                continue
            resolved = _resolved_form_value(raw)
            if resolved is None:
                continue
            max_len = max(max_len, len(resolved[0]) + len(resolved[1]))
            if pref and key == pref:
                has_preferred = True

    for candidate_key in ("body", "xml_body"):
        val = req.get(candidate_key)
        if isinstance(val, str) and val:
            xml_pick = _pick_xml_field(val, pref)
            if xml_pick is not None:
                max_len = max(max_len, len(xml_pick[1]))
                if pref and xml_pick[0] == pref:
                    has_preferred = True
            tag_pick = _pick_xml_tag_name(val, pref)
            if tag_pick is not None:
                max_len = max(max_len, len(tag_pick))
                if pref and tag_pick == pref:
                    has_preferred = True
            if candidate_key == "body" and "<" not in val:
                form_pick = _pick_form_string_field(val, pref)
                if form_pick is not None:
                    max_len = max(max_len, len(form_pick[1]))
                    if pref and form_pick[0] == pref:
                        has_preferred = True

    soap_raw = req.get("soap_action")
    if isinstance(soap_raw, (str, dict)):
        max_len = max(max_len, len(_soap_action_parts(soap_raw)[1]))
        if pref == "SOAPAction":
            has_preferred = True

    path = req.get("path", "")
    if isinstance(path, str):
        query_pick = _pick_query_field(path, pref)
        if query_pick is not None:
            max_len = max(max_len, len(query_pick[1]))
            if pref and query_pick[0] == pref:
                has_preferred = True
    return has_preferred, max_len


def extract_trigger_info(
    plan: dict,
    *,
    trigger_field: str | None = None,
) -> TriggerInfo | None:
    """Extract the trigger request, preceding steps, and mutable field from a plan."""
    if not isinstance(plan, dict):
        return None
    protocol = plan.get("protocol", HTTP_ASCII_GET_HEAD_PORT80)
    outcome = plan.get("outcome") or "fatal_exit"
    marker = plan.get("marker") if outcome == "command_injection_marker" else None
    requests = plan.get("requests")
    if not isinstance(requests, list) or not requests:
        return None

    confirmations = set(plan.get("confirmations") or [])
    if isinstance(plan.get("confirmation"), str):
        confirmations.add(plan["confirmation"])

    trigger_index: int | None = None
    for index, item in enumerate(requests):
        if not isinstance(item, dict):
            continue
        if (item.get("expect") in {"fatal_exit", "marker_created", "violation_observed"}
                or item.get("id") in confirmations):
            trigger_index = index
            break
    if trigger_index is None:
        trigger_index = len(requests) - 1

    trigger_req = copy.deepcopy(requests[trigger_index])
    pre_steps = tuple(copy.deepcopy(step) for step in requests[:trigger_index])
    post_steps: tuple[dict, ...] = ()
    if protocol not in STEP_PROTOCOLS:
        pre_steps = ()
    elif trigger_index > 0:
        trig_has_pref, trig_max_len = _step_field_probe(
            requests[trigger_index], trigger_field)
        if not trig_has_pref:
            for idx in range(trigger_index - 1, -1, -1):
                step_item = requests[idx]
                if not isinstance(step_item, dict):
                    continue
                has_pref, max_len = _step_field_probe(step_item, trigger_field)
                if ((bool(trigger_field) and has_pref and max_len > trig_max_len)
                        or (not trigger_field and max_len >= 256
                            and max_len >= max(64, trig_max_len * 4))):
                    trigger_req = copy.deepcopy(step_item)
                    pre_steps = tuple(
                        copy.deepcopy(step) for step in requests[:idx])
                    post_steps = tuple(
                        copy.deepcopy(step)
                        for step in requests[idx + 1 : trigger_index + 1])
                    break

    body_key = None
    body_text = ""
    for candidate_key in ("body", "xml_body"):
        val = trigger_req.get(candidate_key)
        if isinstance(val, str) and val:
            body_key = candidate_key
            body_text = val
            break

    soap_raw = trigger_req.get("soap_action")
    soap_parts = _soap_action_parts(soap_raw) if isinstance(soap_raw, (str, dict)) else None
    shell_mode = outcome == "command_injection_marker"

    if body_key is not None:
        xml_pick = _pick_xml_field(
            body_text, trigger_field, prefer_shell_meta=shell_mode, marker=marker)
        tag_pick = _pick_xml_tag_name(body_text, trigger_field)
        # Prefer explicit trigger_field match across XML / SOAPAction.
        if xml_pick is not None and trigger_field == xml_pick[0]:
            return TriggerInfo(
                protocol=protocol, outcome=outcome, marker=marker,
                pre_steps=pre_steps, trigger_request=trigger_req,
                field_name=xml_pick[0], field_kind="xml",
                original_value=xml_pick[1], body_key=body_key,
                post_steps=post_steps,
            )
        if (tag_pick is not None
                and (xml_pick is None or len(tag_pick) > len(xml_pick[1]))
                and (soap_parts is None or len(tag_pick) >= len(soap_parts[1]))):
            return TriggerInfo(
                protocol=protocol, outcome=outcome, marker=marker,
                pre_steps=pre_steps, trigger_request=trigger_req,
                field_name=tag_pick, field_kind="xml_tag_name",
                original_value=tag_pick, body_key=body_key,
                post_steps=post_steps,
            )
        if (xml_pick is not None and xml_pick[1]
                and (soap_parts is None or len(xml_pick[1]) >= len(soap_parts[1]))):
            return TriggerInfo(
                protocol=protocol, outcome=outcome, marker=marker,
                pre_steps=pre_steps, trigger_request=trigger_req,
                field_name=xml_pick[0], field_kind="xml",
                original_value=xml_pick[1], body_key=body_key,
                post_steps=post_steps,
            )
        if tag_pick is not None and (soap_parts is None or len(tag_pick) >= len(soap_parts[1])):
            return TriggerInfo(
                protocol=protocol, outcome=outcome, marker=marker,
                pre_steps=pre_steps, trigger_request=trigger_req,
                field_name=tag_pick, field_kind="xml_tag_name",
                original_value=tag_pick, body_key=body_key,
                post_steps=post_steps,
            )
        if body_key == "body" and "<" not in body_text:
            form_pick = _pick_form_string_field(
                body_text, trigger_field, prefer_shell_meta=shell_mode, marker=marker)
            if form_pick is not None:
                json_pick = _pick_json_object_field(
                    form_pick[1], trigger_field, prefer_shell_meta=shell_mode, marker=marker)
                if json_pick is not None:
                    return TriggerInfo(
                        protocol=protocol, outcome=outcome, marker=marker,
                        pre_steps=pre_steps, trigger_request=trigger_req,
                        field_name=form_pick[0], field_kind="form",
                        original_value=json_pick[1], body_key="body",
                        post_steps=post_steps, json_key=json_pick[0],
                    )
                return TriggerInfo(
                    protocol=protocol, outcome=outcome, marker=marker,
                    pre_steps=pre_steps, trigger_request=trigger_req,
                    field_name=form_pick[0], field_kind="form",
                    original_value=form_pick[1], body_key="body",
                    post_steps=post_steps,
                )

    if isinstance(trigger_req.get("json_body"), dict) or isinstance(trigger_req.get("headers"), dict) or any(
        isinstance(trigger_req.get(k), str) and trigger_req.get(k) for k in ("session", "transport_hdr")
    ):
        cnode = resolve_carrier_path(trigger_req, trigger_field)
        if cnode is not None and cnode.carrier in {"json_body", "header", "rtsp_header"}:
            return TriggerInfo(
                protocol=protocol, outcome=outcome, marker=marker,
                pre_steps=pre_steps, trigger_request=trigger_req,
                field_name=cnode.field_name, field_kind=cnode.carrier,
                original_value=cnode.value, post_steps=post_steps,
                json_key=cnode.json_key, carrier_path=cnode.path,
            )

    if isinstance(trigger_req.get("form"), dict) and trigger_req["form"]:
        form_dict_pick = _pick_form_dict_field(
            trigger_req["form"], trigger_field, prefer_shell_meta=shell_mode, marker=marker)
        if form_dict_pick is not None:
            json_pick = (
                _pick_json_object_field(
                    form_dict_pick[2], trigger_field,
                    prefer_shell_meta=shell_mode, marker=marker,
                )
                if not form_dict_pick[1]
                else None
            )
            if json_pick is not None:
                return TriggerInfo(
                    protocol=protocol, outcome=outcome, marker=marker,
                    pre_steps=pre_steps, trigger_request=trigger_req,
                    field_name=form_dict_pick[0], field_kind="form_dict",
                    original_value=json_pick[1],
                    value_prefix=form_dict_pick[1],
                    post_steps=post_steps,
                    json_key=json_pick[0],
                )
            return TriggerInfo(
                protocol=protocol, outcome=outcome, marker=marker,
                pre_steps=pre_steps, trigger_request=trigger_req,
                field_name=form_dict_pick[0], field_kind="form_dict",
                original_value=form_dict_pick[2],
                value_prefix=form_dict_pick[1],
                post_steps=post_steps,
            )

    st_val = trigger_req.get("st")
    if isinstance(st_val, str) and st_val:
        if ":" in st_val:
            head, sep, rest = st_val.partition(":")
            prefix, orig_val = head + sep, rest
        else:
            prefix, orig_val = "", st_val
        return TriggerInfo(
            protocol=protocol, outcome=outcome, marker=marker,
            pre_steps=pre_steps, trigger_request=trigger_req,
            field_name="st", field_kind="ssdp_st",
            original_value=orig_val, value_prefix=prefix,
            post_steps=post_steps,
        )

    if protocol == UDP_DHCP_PORT67 and isinstance(trigger_req.get("hostname"), str):
        return TriggerInfo(
            protocol=protocol, outcome=outcome, marker=marker,
            pre_steps=pre_steps, trigger_request=trigger_req,
            field_name="hostname", field_kind="dhcp_hostname",
            original_value=trigger_req["hostname"],
            post_steps=post_steps,
        )

    if protocol == UDP_NETBIOS_PORT137 and isinstance(trigger_req.get("extra_payload_hex"), str):
        return TriggerInfo(
            protocol=protocol, outcome=outcome, marker=marker,
            pre_steps=pre_steps, trigger_request=trigger_req,
            field_name="extra_payload_hex", field_kind="netbios_extra_payload",
            original_value=_decode_hex_latin1(trigger_req["extra_payload_hex"]),
            post_steps=post_steps,
        )

    if protocol == UDP_L2TP_PORT1701:
        l2tp_pick = _pick_l2tp_avp_field(trigger_req, trigger_field)
        if l2tp_pick is not None:
            return TriggerInfo(
                protocol=protocol, outcome=outcome, marker=marker,
                pre_steps=pre_steps, trigger_request=trigger_req,
                field_name=l2tp_pick[0], field_kind="l2tp_avp",
                original_value=l2tp_pick[1],
                post_steps=post_steps,
            )

    path = trigger_req.get("path", "")
    if shell_mode and isinstance(path, str):
        query_pick = _pick_query_field(
            path, trigger_field, prefer_shell_meta=True, marker=marker)
        if query_pick is not None and _shell_injection_score(query_pick[1], marker)[1]:
            return TriggerInfo(
                protocol=protocol, outcome=outcome, marker=marker,
                pre_steps=pre_steps, trigger_request=trigger_req,
                field_name=query_pick[0], field_kind="query",
                original_value=query_pick[1],
                post_steps=post_steps,
            )

    if soap_parts is not None:
        return TriggerInfo(
            protocol=protocol, outcome=outcome, marker=marker,
            pre_steps=pre_steps, trigger_request=trigger_req,
            field_name="SOAPAction", field_kind="soap_action",
            original_value=soap_parts[1], value_prefix=soap_parts[0],
            post_steps=post_steps,
        )

    path = trigger_req.get("path", "")
    if isinstance(path, str):
        query_pick = _pick_query_field(
            path, trigger_field, prefer_shell_meta=shell_mode, marker=marker)
        if query_pick is not None:
            return TriggerInfo(
                protocol=protocol, outcome=outcome, marker=marker,
                pre_steps=pre_steps, trigger_request=trigger_req,
                field_name=query_pick[0], field_kind="query",
                original_value=query_pick[1],
                post_steps=post_steps,
            )
        if trigger_field == "PATH" and path.startswith("/") and len(path) > 1:
            bare_path = path.split("?", 1)[0].lstrip("/")
            if "." in bare_path.rsplit("/", 1)[-1]:
                stem, dot, ext = bare_path.rpartition(".")
                suffix = dot + ext
            else:
                stem, suffix = bare_path, ""
            return TriggerInfo(
                protocol=protocol, outcome=outcome, marker=marker,
                pre_steps=pre_steps, trigger_request=trigger_req,
                field_name="PATH", field_kind="path_segment",
                original_value=stem, value_prefix=suffix,
                post_steps=post_steps,
            )
    return None


def _sanitize_xml_tag(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.:-]", "A", name)
    if not cleaned or not re.match(r"^[A-Za-z_:]", cleaned):
        cleaned = "T" + cleaned
    return cleaned


def mutate_request_field(
    info: TriggerInfo,
    *,
    field_name: str | None = None,
    value: str = "",
    omit: bool = False,
    replace_original_with_sibling: bool = False,
) -> dict:
    """Build a modified copy of the trigger request with field-level substitution."""
    req = copy.deepcopy(info.trigger_request)
    target_name = field_name or info.field_name

    if info.carrier_path:
        mutated = mutate_carrier_path(
            req,
            info.carrier_path,
            value,
            target_key=field_name,
            omit=omit,
        )
        if mutated is not None:
            return mutated

    if info.field_kind == "soap_action":
        if omit:
            req.pop("soap_action", None)
        else:
            req["soap_action"] = info.value_prefix + value
        return req

    if info.field_kind == "ssdp_st":
        combined = info.value_prefix + value
        req["st"] = (
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
            if omit or not combined
            else combined
        )
        return req

    if info.field_kind == "dhcp_hostname":
        if omit:
            req.pop("hostname", None)
        else:
            req["hostname"] = value[:_MAX_DHCP_HOSTNAME_BYTES]
        return req

    if info.field_kind == "netbios_extra_payload":
        if omit or not value:
            req.pop("extra_payload_hex", None)
        else:
            req["extra_payload_hex"] = _encode_binary_payload(value, _MAX_NETBIOS_EXTRA_BYTES).hex()
        return req

    if info.field_kind == "l2tp_avp":
        if omit:
            req.pop(info.field_name, None)
        else:
            req[info.field_name] = value[:_MAX_L2TP_AVP_BYTES]
        return req

    if info.field_kind == "xml_tag_name":
        key = info.body_key if isinstance(req.get(info.body_key), str) else (
            "xml_body" if isinstance(req.get("xml_body"), str) else "body"
        )
        body = req.get(key, "")
        old_tag = re.escape(info.field_name)
        if omit:
            req[key] = re.sub(
                rf"<{old_tag}\b[^>]*>.*?</{old_tag}>|<{old_tag}\b[^>]*/>",
                "",
                body,
                count=1,
                flags=re.DOTALL,
            )
        else:
            safe_tag = _sanitize_xml_tag(value or "OkTag")
            updated = re.sub(rf"<{old_tag}(\b[^>]*/?)>", rf"<{safe_tag}\1>", body, count=1)
            updated = re.sub(rf"</{old_tag}>", f"</{safe_tag}>", updated, count=1)
            req[key] = updated
        return req

    if info.field_kind == "xml":
        key = info.body_key if isinstance(req.get(info.body_key), str) else (
            "xml_body" if isinstance(req.get("xml_body"), str) else "body"
        )
        body = req.get(key, "")
        pattern = re.compile(
            rf"<{re.escape(info.field_name)}>[^<]*</{re.escape(info.field_name)}>"
        )
        if omit:
            req[key] = pattern.sub("", body, count=1)
        elif replace_original_with_sibling and target_name != info.field_name:
            sibling_pattern = re.compile(
                rf"<{re.escape(target_name)}>[^<]*</{re.escape(target_name)}>"
            )
            if sibling_pattern.search(body):
                updated = sibling_pattern.sub(
                    f"<{target_name}>{value}</{target_name}>", body, count=1
                )
                updated = pattern.sub(
                    f"<{info.field_name}>ok</{info.field_name}>", updated, count=1
                )
                req[key] = updated
            else:
                req[key] = pattern.sub(
                    f"<{target_name}>{value}</{target_name}>", body, count=1
                )
        else:
            req[key] = pattern.sub(
                f"<{target_name}>{value}</{target_name}>", body, count=1
            )
        return req

    if info.field_kind == "form_dict":
        form = dict(req.get("form") or {})
        effective = info.value_prefix + value
        if omit:
            form.pop(info.field_name, None)
            if not form:
                form["_eq_placeholder"] = "1"
        elif info.json_key:
            orig_obj = _parse_json_object(
                (info.trigger_request.get("form") or {}).get(info.field_name)
            )
            if replace_original_with_sibling and target_name != info.field_name:
                if target_name in form:
                    if info.field_name in form:
                        orig_obj[info.json_key] = "1"
                        form[info.field_name] = json.dumps(
                            orig_obj, separators=(",", ":"), ensure_ascii=False,
                        )
                    form[target_name] = effective
                else:
                    orig_obj[info.json_key] = "1"
                    orig_obj[target_name] = effective
                    form[info.field_name] = json.dumps(
                        orig_obj, separators=(",", ":"), ensure_ascii=False,
                    )
            else:
                orig_obj[info.json_key] = value
                serialized = json.dumps(
                    orig_obj, separators=(",", ":"), ensure_ascii=False,
                )
                if target_name != info.field_name:
                    form.pop(info.field_name, None)
                form[target_name] = serialized
        elif replace_original_with_sibling and target_name != info.field_name:
            if info.field_name in form:
                form[info.field_name] = "1"
            form[target_name] = effective
        else:
            if target_name != info.field_name:
                form.pop(info.field_name, None)
            form[target_name] = effective
        req["form"] = form
        return req

    if info.field_kind == "form":
        pairs = parse_qsl(req.get("body", ""), keep_blank_values=True)
        new_pairs: list[tuple[str, str]] = []
        placed = False
        orig_json_obj = (
            _parse_json_object(
                dict(parse_qsl(info.trigger_request.get("body", ""), keep_blank_values=True)).get(info.field_name)
            )
            if info.json_key
            else {}
        )
        outer_keys = {k for k, _ in pairs}
        for key, existing in pairs:
            if key == info.field_name:
                if omit:
                    continue
                if info.json_key:
                    if replace_original_with_sibling and target_name != info.field_name:
                        orig_json_obj[info.json_key] = "1"
                        if target_name in outer_keys:
                            new_pairs.append((
                                key,
                                json.dumps(orig_json_obj, separators=(",", ":"), ensure_ascii=False),
                            ))
                        else:
                            orig_json_obj[target_name] = value
                            new_pairs.append((
                                key,
                                json.dumps(orig_json_obj, separators=(",", ":"), ensure_ascii=False),
                            ))
                            placed = True
                    else:
                        orig_json_obj[info.json_key] = value
                        new_pairs.append((
                            target_name,
                            json.dumps(orig_json_obj, separators=(",", ":"), ensure_ascii=False),
                        ))
                        placed = True
                elif replace_original_with_sibling and target_name != info.field_name:
                    new_pairs.append((key, "ok"))
                else:
                    new_pairs.append((target_name, value))
                    placed = True
            elif replace_original_with_sibling and key == target_name:
                new_pairs.append((key, value))
                placed = True
            else:
                new_pairs.append((key, existing))
        if not omit and not placed:
            if info.json_key:
                orig_json_obj[info.json_key] = value
                new_pairs.append((
                    target_name,
                    json.dumps(orig_json_obj, separators=(",", ":"), ensure_ascii=False),
                ))
            else:
                new_pairs.append((target_name, value))
        req["body"] = urlencode(new_pairs)
        return req

    if info.field_kind == "path_segment":
        if omit:
            req["path"] = "/"
        else:
            clean = re.sub(r"\s+", "", value)
            req["path"] = "/" + clean + info.value_prefix
        return req

    parsed = urlparse(req.get("path", "/"))
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    new_pairs = []
    placed = False
    for key, existing in pairs:
        if key == info.field_name:
            if omit:
                continue
            if replace_original_with_sibling and target_name != info.field_name:
                new_pairs.append((key, "ok"))
            else:
                new_pairs.append((target_name, value))
                placed = True
        elif replace_original_with_sibling and key == target_name:
            new_pairs.append((key, value))
            placed = True
        else:
            new_pairs.append((key, existing))
    if not omit and not placed:
        new_pairs.append((target_name, value))
    req["path"] = urlunparse(parsed._replace(query=urlencode(new_pairs)))
    return req


def build_equivalence_case(
    case_id: str,
    category: str,
    eq_class: str,
    info: TriggerInfo,
    request: dict,
) -> dict:
    """Wrap a mutated request into a standalone or multi-step execution entry."""
    clean_req = copy.deepcopy(request)
    if category == "normal":
        clean_req["expect"] = "response"
        clean_req.pop("statuses", None)
        clean_req.pop("contains", None)
    elif category in {"attack", "mutation"}:
        # Patched firmware may return HTTP 400/403 instead of 200 when blocking an
        # attack; judge attacks strictly by crash or marker creation, not status.
        clean_req.pop("statuses", None)
        clean_req.pop("contains", None)

    case_marker = None if category == "normal" else info.marker
    if info.pre_steps or info.post_steps:
        post_copy = [copy.deepcopy(step) for step in info.post_steps]
        for step in post_copy:
            if category == "normal":
                step["expect"] = "response"
                step.pop("statuses", None)
                step.pop("contains", None)
            elif category in {"attack", "mutation"}:
                step.pop("statuses", None)
                step.pop("contains", None)
        steps = (
            [copy.deepcopy(step) for step in info.pre_steps]
            + [clean_req]
            + post_copy
        )
        return {
            "id": case_id,
            "category": category,
            "equivalence_class": eq_class,
            "protocol": info.protocol,
            "steps": steps,
            "trigger_request": clean_req,
            "marker": case_marker,
            "outcome": "fatal_exit" if category == "normal" else info.outcome,
        }
    return {
        "id": case_id,
        "category": category,
        "equivalence_class": eq_class,
        "protocol": info.protocol,
        "request": clean_req,
        "trigger_request": clean_req,
        "marker": case_marker,
        "outcome": "fatal_exit" if category == "normal" else info.outcome,
    }


def protocol_field_cap(info: TriggerInfo) -> int:
    """Return the protocol driver ceiling for the extracted field kind."""
    if info.field_kind == "soap_action":
        return max(1, MAX_SOAP_ACTION_BYTES - len(info.value_prefix))
    if info.field_kind == "ssdp_st":
        return max(1, MAX_SSDP_ST_BYTES - len(info.value_prefix))
    if info.field_kind == "dhcp_hostname":
        return _MAX_DHCP_HOSTNAME_BYTES
    if info.field_kind == "netbios_extra_payload":
        return _MAX_NETBIOS_EXTRA_BYTES
    if info.field_kind == "l2tp_avp":
        return _MAX_L2TP_AVP_BYTES
    if info.field_kind == "form_dict":
        cap = min(MAX_FORM_VALUE_BYTES, MAX_FORM_BODY_BYTES) - len(info.value_prefix)
        if info.json_key:
            cap -= len(info.json_key) + 16
        return max(1, cap)
    if info.field_kind == "form" and info.json_key:
        return max(1, MAX_EQUIVALENCE_PAYLOAD_BYTES - (len(info.json_key) + 16))
    if info.field_kind == "xml_tag_name":
        return min(MAX_EQUIVALENCE_PAYLOAD_BYTES, MAX_XML_BODY_BYTES // 4)
    if info.field_kind == "path_segment":
        return _MAX_PATH_TRIGGER_BYTES
    return MAX_EQUIVALENCE_PAYLOAD_BYTES


def protocol_allows_payload(info: TriggerInfo, payload: str) -> bool:
    """Check whether a payload can be encoded by the target carrier and driver."""
    if info.field_kind == "soap_action":
        try:
            encoded = (info.value_prefix + payload).encode("ascii", "strict")
        except UnicodeEncodeError:
            return False
        return (
            len(encoded) <= MAX_SOAP_ACTION_BYTES
            and all(0x21 <= byte < 0x7f for byte in encoded)
        )
    if info.field_kind == "ssdp_st":
        try:
            encoded = (info.value_prefix + payload).encode("ascii", "strict")
        except UnicodeEncodeError:
            return False
        return (
            0 < len(encoded) <= MAX_SSDP_ST_BYTES
            and all(32 <= byte < 127 for byte in encoded)
        )
    if info.field_kind == "dhcp_hostname":
        try:
            encoded = payload.encode("ascii", "strict")
        except UnicodeEncodeError:
            return False
        return len(encoded) <= _MAX_DHCP_HOSTNAME_BYTES
    if info.field_kind == "netbios_extra_payload":
        return len(_encode_binary_payload(payload, _MAX_NETBIOS_EXTRA_BYTES + 1)) <= _MAX_NETBIOS_EXTRA_BYTES
    if info.field_kind == "l2tp_avp":
        try:
            encoded = payload.encode("utf-8", "strict")
        except UnicodeEncodeError:
            return False
        return len(encoded) <= _MAX_L2TP_AVP_BYTES
    if info.field_kind == "xml_tag_name":
        try:
            payload.encode("ascii", "strict")
        except UnicodeEncodeError:
            return False
        if not re.match(r"^[A-Za-z_:][A-Za-z0-9_.:-]*$", payload):
            return False
        try:
            ElementTree.fromstring(f"<{payload}/>".encode("ascii"))
        except ElementTree.ParseError:
            return False
        return True
    if info.json_key and info.field_kind in {"form_dict", "form"}:
        if info.outcome != "command_injection_marker" and (
            '"' in payload or "\x00" in payload
        ):
            return False
        try:
            encoded_json = json.dumps(
                {info.json_key: payload}, separators=(",", ":"), ensure_ascii=False,
            ).encode("utf-8", "strict")
        except UnicodeEncodeError:
            return False
        limit = MAX_FORM_VALUE_BYTES if info.field_kind == "form_dict" else MAX_FORM_BODY_BYTES
        return len(encoded_json) <= limit
    if info.field_kind == "form_dict":
        try:
            encoded = (info.value_prefix + payload).encode("utf-8", "strict")
        except UnicodeEncodeError:
            return False
        return len(encoded) <= MAX_FORM_VALUE_BYTES
    if info.field_kind == "path_segment":
        try:
            encoded = ("/" + payload + info.value_prefix).encode("ascii", "strict")
        except UnicodeEncodeError:
            return False
        return (
            len(encoded) <= _MAX_PATH_TRIGGER_BYTES
            and all(0x21 <= byte < 0x7f for byte in encoded)
        )
    if info.field_kind == "query" and info.protocol in (
        STEP_PROTOCOLS | {HTTP_ASCII_GET_HEAD_PORT80}
    ):
        # Query values are URL-encoded by mutate_request_field, so ASCII control
        # bytes become %XX; keep length bounded.
        return len(payload) <= _MAX_PATH_TRIGGER_BYTES
    return True


def _command_injection_variants(info: TriggerInfo) -> list[tuple[str, str]]:
    marker = info.marker or "/tmp/eq_cmd_marker"
    return [
        ("cmd_semicolon", f"1;>{marker};#"),
        ("cmd_pipe", f"1|>{marker}"),
        ("cmd_and", f"1&&>{marker}"),
        ("cmd_or", f"1||>{marker}"),
        ("cmd_backtick", f"1`>{marker}`"),
        ("cmd_subshell", f"1$(>{marker})"),
        ("cmd_bare_subshell", f"$(>{marker})"),
        ("cmd_single_quote", f"';>{marker};#"),
        ("cmd_double_quote", f'";>{marker};#'),
        ("cmd_quote_balance", f"1';>{marker};'"),
        ("cmd_newline", f"1\n>{marker}\n"),
        ("cmd_tab", f"1;\t>{marker};"),
        ("cmd_ifs", f"1;${{IFS}}>{marker};"),
        ("cmd_brace_ifs", f"1;${{IFS}}touch${{IFS}}{marker};"),
    ]


def _extract_control_field_value(plan: dict, info: TriggerInfo) -> str | None:
    """Return a benign field value from a matching baseline control step if distinct."""
    requests = plan.get("requests") if isinstance(plan, dict) else None
    if not isinstance(requests, list):
        return None
    trig_path = str(info.trigger_request.get("path") or "").split("?", 1)[0]
    for req in requests:
        if not isinstance(req, dict) or req is info.trigger_request:
            continue
        if req.get("expect") not in {"response", "marker_absent"}:
            continue
        req_path = str(req.get("path") or "").split("?", 1)[0]
        if trig_path and req_path and req_path != trig_path and info.field_kind != "path_segment":
            continue
        candidate: str | None = None
        if info.field_kind == "soap_action":
            soap = req.get("soap_action")
            if isinstance(soap, str) and info.value_prefix and soap.startswith(info.value_prefix):
                candidate = soap[len(info.value_prefix):]
        elif info.field_kind == "ssdp_st":
            st_val = req.get("st")
            if isinstance(st_val, str):
                candidate = (
                    st_val[len(info.value_prefix):]
                    if info.value_prefix and st_val.startswith(info.value_prefix)
                    else st_val
                )
        elif info.field_kind == "dhcp_hostname":
            val = req.get("hostname")
            if isinstance(val, str):
                candidate = val
        elif info.field_kind == "netbios_extra_payload":
            val = req.get("extra_payload_hex")
            if isinstance(val, str):
                candidate = _decode_hex_latin1(val)
        elif info.field_kind == "l2tp_avp":
            val = req.get(info.field_name)
            if isinstance(val, str):
                candidate = val
        elif info.field_kind == "xml":
            body = req.get(info.body_key) or req.get("xml_body") or req.get("body") or ""
            if isinstance(body, str):
                picked = _pick_xml_field(body, info.field_name)
                if picked and picked[0] == info.field_name:
                    candidate = picked[1]
        elif info.field_kind == "form_dict" and isinstance(req.get("form"), dict):
            picked = _pick_form_dict_field(req["form"], info.field_name)
            if picked and picked[0] == info.field_name:
                candidate = picked[2]
        elif info.field_kind == "form" and isinstance(req.get("body"), str):
            picked = _pick_form_string_field(req["body"], info.field_name)
            if picked and picked[0] == info.field_name:
                candidate = picked[1]
        elif info.field_kind == "query" and isinstance(req.get("path"), str):
            picked = _pick_query_field(req["path"], info.field_name)
            if picked and picked[0] == info.field_name:
                candidate = picked[1]
        elif info.field_kind == "path_segment" and isinstance(req.get("path"), str) and req["path"].startswith("/"):
            bare = req["path"].split("?", 1)[0].lstrip("/")
            if info.value_prefix and bare.endswith(info.value_prefix):
                candidate = bare[:-len(info.value_prefix)]
            else:
                candidate = bare
        if info.json_key and candidate:
            parsed_obj = _parse_json_object(candidate)
            if isinstance(parsed_obj.get(info.json_key), str):
                candidate = parsed_obj[info.json_key]
        if candidate and candidate != info.original_value:
            return candidate
    return None


def extract_co_occurring_fields(
    info: TriggerInfo,
    *,
    exclude: set[str] | None = None,
    limit: int = 3,
) -> list[str]:
    """Extract non-trigger sibling parameters from the trigger request itself."""
    skip = set(exclude or ()) | {info.field_name}
    req = info.trigger_request
    found: list[str] = []
    if info.field_kind == "form_dict" and isinstance(req.get("form"), dict):
        for key, raw in req["form"].items():
            if (isinstance(key, str) and key and key not in skip
                    and key not in _AUTH_ONLY_FORM_KEYS
                    and _resolved_form_value(raw) is not None):
                found.append(key)
    elif info.field_kind == "form" and isinstance(req.get("body"), str):
        for key, _val in parse_qsl(req["body"], keep_blank_values=True):
            if key and key not in skip and key not in _AUTH_ONLY_FORM_KEYS and key not in found:
                found.append(key)
    elif info.field_kind == "query" and isinstance(req.get("path"), str):
        for key, _val in parse_qsl(urlparse(req["path"]).query, keep_blank_values=True):
            if key and key not in skip and key not in found:
                found.append(key)
    elif info.field_kind == "xml":
        body = req.get(info.body_key) or req.get("xml_body") or req.get("body") or ""
        if isinstance(body, str):
            for tag, _val in _XML_TAG_VALUE_RE.findall(body):
                if tag not in skip and tag not in _STANDARD_SOAP_TAGS and tag not in found:
                    found.append(tag)
    return found[:max(0, limit)]


def generate_equivalence_cases(
    plan: dict,
    *,
    capacity: int | None = None,
    capacity_status: str | None = None,
    sibling_fields: list[str] | tuple[str, ...] | None = None,
    trigger_field: str | None = None,
) -> dict:
    """Derive attack and normal equivalence classes from plan, capacity, and siblings."""
    info = extract_trigger_info(plan, trigger_field=trigger_field)
    if info is None:
        return {
            "attack": [],
            "normal": [],
            "uncovered_classes": [
                "boundary_length",
                "content_transform",
                "encoding_transform",
                "sibling_migration",
                "normal_boundary",
            ],
            "inapplicable_classes": [],
            "evidence_complete": False,
            "missing_reasons": ["trigger_field_not_extracted"],
            "trigger_info": None,
        }

    attack: list[dict] = []
    normal: list[dict] = []
    uncovered: list[str] = []
    inapplicable: list[str] = []
    missing_reasons: list[str] = []

    field_cap = max(1, protocol_field_cap(info))
    valid_capacity = (
        isinstance(capacity, int)
        and not isinstance(capacity, bool)
        and capacity > 0
        and capacity_status != "not_established"
    )
    if valid_capacity:
        assert isinstance(capacity, int)
        if info.field_kind == "netbios_extra_payload":
            boundary_lengths = [
                ("c_minus_1", max(1, min(field_cap, capacity - 1 - _NBNS_FIXED_HEADER_BYTES)) if capacity > _NBNS_FIXED_HEADER_BYTES + 1 else 1),
                ("c_exact", max(1, min(field_cap, capacity - _NBNS_FIXED_HEADER_BYTES))),
                ("c_plus_1", max(1, min(field_cap, capacity + 1 - _NBNS_FIXED_HEADER_BYTES))),
                ("c_2x", min(field_cap, max(1, capacity * 2 - _NBNS_FIXED_HEADER_BYTES))),
                ("c_10x", min(field_cap, max(1, capacity * 10 - _NBNS_FIXED_HEADER_BYTES))),
            ]
        else:
            boundary_lengths = [
                ("c_minus_1", max(1, min(field_cap, capacity - 1))),
                ("c_exact", min(field_cap, capacity)),
                ("c_plus_1", min(field_cap, capacity + 1)),
                ("c_2x", min(field_cap, capacity * 2)),
                ("c_10x", min(field_cap, capacity * 10)),
            ]
        for label, length in boundary_lengths:
            req = mutate_request_field(info, value="A" * length)
            attack.append(build_equivalence_case(
                f"eq-attack-{label}", "attack", f"boundary:{label}", info, req,
            ))

        if info.field_kind == "netbios_extra_payload":
            max_valid_len = max(1, min(field_cap, max(1, capacity - _NBNS_FIXED_HEADER_BYTES)))
            trunc_len = max(1, min(field_cap, max(1, (capacity - _NBNS_FIXED_HEADER_BYTES) // 2)))
        else:
            trunc_len = max(1, min(field_cap, min(capacity - 1, capacity // 2) if capacity > 1 else 1))
            max_valid_len = (
                max(1, min(field_cap, capacity - len(info.value_prefix) - 1))
                if info.field_kind == "path_segment" and capacity > len(info.value_prefix) + 1
                else min(field_cap, capacity)
            )
        normal.append(build_equivalence_case(
            "eq-normal-truncated",
            "normal",
            "normal:truncated",
            info,
            mutate_request_field(info, value="a" * trunc_len),
        ))
        normal.append(build_equivalence_case(
            "eq-normal-max-valid",
            "normal",
            "normal:max_valid",
            info,
            mutate_request_field(info, value="a" * max_valid_len),
        ))
    elif (info.outcome != "command_injection_marker"
          and not is_semantic_violation_outcome(info.outcome)):
        if is_format_string_payload(info.original_value):
            inapplicable.extend(["boundary_length", "normal_capacity_boundary"])
        else:
            uncovered.extend(["boundary_length", "normal_capacity_boundary"])
            missing_reasons.append("capacity_not_established")
    else:
        inapplicable.extend(["boundary_length", "normal_capacity_boundary"])

    attack_payload_len = min(
        field_cap,
        max(len(info.original_value), (capacity or 64) * 2),
    )
    content_variants = [
        ("all_A", "A" * attack_payload_len),
        (
            "nul_byte",
            ("A" * max(1, attack_payload_len // 2))
            + "\x00"
            + ("B" * max(1, attack_payload_len // 2)),
        ),
        ("format_str", ("%s%n%x" * max(1, attack_payload_len // 6))[:attack_payload_len]),
        *(
            format_string_attack_variants()
            if is_format_string_payload(info.original_value)
            else []
        ),
        ("xml_special", ("<>&\"'" * max(1, attack_payload_len // 5))[:attack_payload_len]),
        ("utf8_multi", ("测试éàü" * max(1, attack_payload_len // 6))[:max(1, attack_payload_len // 2)]),
    ]
    for label, payload in content_variants:
        if not protocol_allows_payload(info, payload):
            inapplicable.append(f"content:{label}")
            continue
        req = mutate_request_field(info, value=payload)
        attack.append(build_equivalence_case(
            f"eq-attack-content-{label}", "attack", f"content:{label}", info, req,
        ))

    if info.outcome == "command_injection_marker":
        for label, payload in _command_injection_variants(info):
            if not protocol_allows_payload(info, payload):
                inapplicable.append(f"cmd_injection:{label}")
                continue
            req = mutate_request_field(info, value=payload)
            attack.append(build_equivalence_case(
                f"eq-attack-{label}", "attack", f"cmd_injection:{label}", info, req,
            ))
        normal.append(build_equivalence_case(
            "eq-normal-cmd-benign",
            "normal",
            "normal:cmd_benign",
            info,
            mutate_request_field(info, value="1"),
        ))

    base_payload = (info.original_value or ("A" * attack_payload_len))[:field_cap]
    if info.field_kind in {"xml_tag_name", "netbios_extra_payload"}:
        inapplicable.extend([
            "encoding:url_encoded",
            "encoding:double_url_encoded",
            "encoding:field_upper",
            "encoding:field_mixed",
        ])
    elif info.field_kind in {"dhcp_hostname", "l2tp_avp"}:
        inapplicable.extend([
            "encoding:field_upper",
            "encoding:field_mixed",
        ])
        url_once = quote(base_payload, safe="")
        url_twice = quote(url_once, safe="")
        for label, payload in (
            ("url_encoded", url_once[:field_cap]),
            ("double_url_encoded", url_twice[:field_cap]),
        ):
            if not protocol_allows_payload(info, payload):
                inapplicable.append(f"encoding:{label}")
                continue
            req = mutate_request_field(info, value=payload)
            attack.append(build_equivalence_case(
                f"eq-attack-enc-{label}", "attack", f"encoding:{label}", info, req,
            ))
    elif info.field_kind == "path_segment":
        inapplicable.extend([
            "encoding:field_upper",
            "encoding:field_mixed",
        ])
        path_url_once = ("%41" * min(len(base_payload), max(1, field_cap // 3)))[:field_cap]
        path_variants = [
            ("path_url_encoded", path_url_once),
            ("path_traversal", ("../" + base_payload)[:field_cap]),
            ("repeated_slash", ("////" + base_payload)[:field_cap]),
        ]
        for label, payload in path_variants:
            if not protocol_allows_payload(info, payload):
                inapplicable.append(f"encoding:{label}")
                continue
            req = mutate_request_field(info, value=payload)
            attack.append(build_equivalence_case(
                f"eq-attack-enc-{label}", "attack", f"encoding:{label}", info, req,
            ))
    else:
        url_once = quote(base_payload, safe="")
        url_twice = quote(url_once, safe="")
        encoding_variants = [
            ("url_encoded", info.field_name, url_once[:field_cap]),
            ("double_url_encoded", info.field_name, url_twice[:field_cap]),
            ("field_upper", info.field_name.upper(), base_payload),
            (
                "field_mixed",
                "".join(
                    ch.upper() if idx % 2 == 0 else ch.lower()
                    for idx, ch in enumerate(info.field_name)
                ),
                base_payload,
            ),
        ]
        for label, fname, payload in encoding_variants:
            if not protocol_allows_payload(info, payload):
                inapplicable.append(f"encoding:{label}")
                continue
            req = mutate_request_field(info, field_name=fname, value=payload)
            attack.append(build_equivalence_case(
                f"eq-attack-enc-{label}", "attack", f"encoding:{label}", info, req,
            ))

    cleaned_siblings = [
        item for item in (sibling_fields or [])
        if isinstance(item, str) and item and item != info.field_name
    ]
    if cleaned_siblings and info.field_kind not in _FIXED_CARRIER_KINDS:
        for sibling in cleaned_siblings:
            req = mutate_request_field(
                info,
                field_name=sibling,
                value=base_payload,
                replace_original_with_sibling=True,
            )
            attack.append(build_equivalence_case(
                f"eq-attack-sibling-{sibling}",
                "attack",
                f"sibling:{sibling}",
                info,
                req,
            ))
    elif (info.field_kind in _FIXED_CARRIER_KINDS
          or (is_semantic_violation_outcome(info.outcome) and not _co_occurring_carrier_siblings(info))):
        inapplicable.append("sibling_migration")
    else:
        uncovered.append("sibling_migration")
        missing_reasons.append("argument_flow_empty")

    normal.append(build_equivalence_case(
        "eq-normal-empty",
        "normal",
        "normal:empty",
        info,
        mutate_request_field(info, value=""),
    ))
    if info.field_kind not in {"path_segment", "xml_tag_name"}:
        normal.append(build_equivalence_case(
            "eq-normal-omitted",
            "normal",
            "normal:omitted",
            info,
            mutate_request_field(info, omit=True),
        ))
    else:
        inapplicable.append("normal:omitted")

    benign_sym = "safe-item_1"
    if valid_capacity and len(benign_sym) > max_valid_len:
        benign_sym = benign_sym[:max(1, max_valid_len)]
    if protocol_allows_payload(info, benign_sym):
        normal.append(build_equivalence_case(
            "eq-normal-benign-symbols",
            "normal",
            "normal:benign_symbols",
            info,
            mutate_request_field(info, value=benign_sym),
        ))

    control_val = _extract_control_field_value(plan, info)
    if control_val and protocol_allows_payload(info, control_val):
        normal.append(build_equivalence_case(
            "eq-normal-control-value",
            "normal",
            "normal:control_value",
            info,
            mutate_request_field(info, value=control_val),
        ))

    return {
        "attack": attack,
        "normal": normal,
        "uncovered_classes": uncovered,
        "inapplicable_classes": inapplicable,
        "evidence_complete": len(missing_reasons) == 0,
        "missing_reasons": missing_reasons,
        "trigger_info": info,
    }


def equivalence_evidence_from_run(
    root: Path,
    fw: dict,
    patch_record: dict | None = None,
) -> dict | None:
    """Reconstruct equivalence-validation evidence from an archived firmware run."""
    eq_cfg = fw.get("equivalence_validation")
    if eq_cfg is False or (isinstance(eq_cfg, dict) and not eq_cfg.get("enabled", True)):
        return None
    evidence: dict = dict(eq_cfg) if isinstance(eq_cfg, dict) else {}
    evidence.pop("enabled", None)

    capacity = evidence.get("capacity")
    capacity_status = evidence.get("capacity_status")
    candidate_meta = None
    candidate_json_path = root / "final" / "candidate.json"
    if candidate_json_path.is_file():
        try:
            loaded_cand = json.loads(candidate_json_path.read_text(encoding="utf-8"))
            if isinstance(loaded_cand, dict):
                candidate_meta = loaded_cand
        except (OSError, ValueError):
            candidate_meta = None
    for source_dict in (
        candidate_meta,
        candidate_meta.get("patch_record") if isinstance(candidate_meta, dict) else None,
        patch_record,
    ):
        if not isinstance(source_dict, dict):
            continue
        persisted = source_dict.get("equivalence_evidence")
        if not isinstance(persisted, dict):
            continue
        if capacity is None and type(persisted.get("capacity")) is int \
                and persisted["capacity"] > 0:
            capacity = persisted["capacity"]
            capacity_status = persisted.get("capacity_status") or "established_static"
        if not evidence.get("sibling_fields") and isinstance(
                persisted.get("sibling_fields"), list):
            evidence["sibling_fields"] = list(persisted["sibling_fields"])
        if not evidence.get("trigger_field") and isinstance(
                persisted.get("trigger_field"), str):
            evidence["trigger_field"] = persisted["trigger_field"]
    patched_sites: set[int] = set()
    for result_rel in ("relocalize/result.json", "localize/result.json"):
        res_path = root / result_rel
        if not res_path.is_file():
            continue
        try:
            res_data = json.loads(res_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            res_data = None
        if isinstance(res_data, dict):
            for site_obj in res_data.get("selected_sites", []) if isinstance(
                res_data.get("selected_sites"), list
            ) else []:
                if not isinstance(site_obj, dict):
                    continue
                site_val = site_obj.get("site")
                if isinstance(site_val, int):
                    patched_sites.add(site_val)
                elif isinstance(site_val, str):
                    try:
                        patched_sites.add(int(site_val, 0))
                    except ValueError:
                        pass
            if patched_sites:
                break
    if isinstance(patch_record, dict):
        for edit in patch_record.get("edits", []) if isinstance(patch_record.get("edits"), list) else []:
            if not isinstance(edit, dict):
                continue
            site_val = edit.get("site")
            if isinstance(site_val, int):
                patched_sites.add(site_val)
            elif isinstance(site_val, str):
                try:
                    patched_sites.add(int(site_val, 0))
                except ValueError:
                    pass
            if capacity is None and isinstance(edit.get("capacity_claim"), dict):
                claim = edit["capacity_claim"]
                limit = claim.get("safe_write_limit") or claim.get("capacity_bytes")
                if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0:
                    capacity = limit
                    capacity_status = "established"

    ledger_path = root / "evidence" / "evidence-ledger.json"
    ledger_entries: list[dict] = []
    if ledger_path.is_file():
        try:
            raw_ledger = ledger_path.read_text(encoding="utf-8")
            loaded = json.loads(raw_ledger)
            if isinstance(loaded, dict) and isinstance(loaded.get("entries"), list):
                ledger_entries = loaded["entries"]
        except (OSError, ValueError):
            ledger_entries = []

    if capacity is None and ledger_entries:
        site_filters = [patched_sites]
        if patched_sites:
            fallback_sites = callee_sites_for_patched_callers(ledger_entries, patched_sites)
            if fallback_sites:
                site_filters.append(fallback_sites)
        for site_filter in site_filters:
            for entry in reversed(ledger_entries):
                if (not isinstance(entry, dict)
                        or entry.get("kind") not in {"model_query", "controller_query"}
                        or entry.get("status") not in {None, "answered"}
                        or not isinstance(entry.get("query"), dict)
                        or entry["query"].get("op") not in {"call_arguments", "argument_flow"}):
                    continue
                raw_site = entry["query"].get("address") or entry["query"].get("site")
                parsed_site = None
                if isinstance(raw_site, int):
                    parsed_site = raw_site
                elif isinstance(raw_site, str):
                    try:
                        parsed_site = int(raw_site, 0)
                    except ValueError:
                        parsed_site = None
                if site_filter and parsed_site not in site_filter:
                    continue
                answer = entry.get("answer")
                if not isinstance(answer, dict):
                    continue
                for arg in answer.get("arguments", []) if isinstance(answer.get("arguments"), list) else []:
                    if (isinstance(arg, dict)
                            and arg.get("name") == "$a0"
                            and arg.get("kind") == "call_output_buffer"
                            and isinstance(arg.get("produced_by"), dict)
                            and str(arg["produced_by"].get("callee") or "").lower() == "memset"):
                        for m_arg in arg["produced_by"].get("arguments", []):
                            if (isinstance(m_arg, dict)
                                    and m_arg.get("register") == 6
                                    and type(m_arg.get("value")) is int
                                    and m_arg["value"] > 0):
                                capacity = int(m_arg["value"])
                                capacity_status = "established_static"
                                break
                    if capacity is not None:
                        break
                if capacity is not None:
                    break
                guard = answer.get("wrapper_guard_evidence")
                guard_cap = guard.get("destination_capacity") if isinstance(guard, dict) else None
                for cap_obj in (
                    *(arg.get("capacity") for arg in answer.get("arguments", []) if isinstance(arg, dict)),
                    guard_cap,
                    answer.get("destination_capacity"),
                    answer.get("capacity"),
                ):
                    if (isinstance(cap_obj, dict)
                            and cap_obj.get("decision") == "destination_stack_frame_established"
                            and type(cap_obj.get("bytes")) is int
                            and cap_obj["bytes"] > 0):
                        capacity = cap_obj["bytes"]
                        capacity_status = "established_static"
                        break
                if capacity is not None:
                    break
            if capacity is not None:
                break

    if capacity is None:
        capacity_status = "not_established"
    evidence["capacity"] = capacity
    evidence["capacity_status"] = capacity_status

    if not evidence.get("sibling_fields") and ledger_entries:
        seen: list[str] = []
        for entry in ledger_entries:
            if not isinstance(entry, dict):
                continue
            query = entry.get("query")
            if (isinstance(query, dict)
                    and query.get("op") in {"argument_flow", "request_source_dataflow"}):
                field = query.get("field")
                if isinstance(field, str) and field and field not in seen:
                    seen.append(field)
        evidence["sibling_fields"] = seen
    cand_sha = (
        (candidate_meta.get("candidate_sha256") if isinstance(candidate_meta, dict) else None)
        or (patch_record.get("candidate_sha256") if isinstance(patch_record, dict) else None)
    )
    if cand_sha and (root / "rounds").is_dir():
        for eq_rep_path in sorted(
            root.glob("rounds/*/verify/equivalence/equivalence-report.json"),
            reverse=True,
        ):
            try:
                eq_rep = json.loads(eq_rep_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(eq_rep, dict) or eq_rep.get("candidate_sha256") != cand_sha:
                continue
            mut = eq_rep.get("mutation")
            if isinstance(mut, dict) and mut.get("passed") is True and (mut.get("executed") or 0) > 0:
                if "mutation_max_requests" in evidence:
                    evidence["mutation_max_requests"] = min(int(evidence["mutation_max_requests"]), 10)
                else:
                    evidence["mutation_max_requests"] = 10
                if "mutation_budget_seconds" in evidence:
                    evidence["mutation_budget_seconds"] = min(float(evidence["mutation_budget_seconds"]), 30.0)
                else:
                    evidence["mutation_budget_seconds"] = 30.0
                break
    plan_doc = None
    plan_path = root / "poc-analysis" / "plan.json"
    if plan_path.is_file():
        try:
            loaded_plan = json.loads(plan_path.read_text(encoding="utf-8"))
            if isinstance(loaded_plan, dict):
                plan_doc = loaded_plan
        except (OSError, ValueError):
            plan_doc = None
    ld_doc = None
    for fs_path in sorted(root.glob("reproduce/*/fault-summary.json"), reverse=True):
        try:
            fs_doc = json.loads(fs_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(fs_doc, dict) and isinstance(fs_doc.get("length_differential"), dict):
            ld_doc = fs_doc["length_differential"]
            break
    artifacts = None
    if isinstance(patch_record, dict) and isinstance(patch_record.get("artifacts"), list):
        artifacts = patch_record["artifacts"]
    elif isinstance(candidate_meta, dict):
        pr = candidate_meta.get("patch_record")
        if isinstance(pr, dict) and isinstance(pr.get("artifacts"), list):
            artifacts = pr["artifacts"]
    return enrich_equivalence_evidence(
        evidence,
        plan=plan_doc,
        edits=patch_record.get("edits") if isinstance(patch_record, dict) else None,
        artifacts=artifacts,
        length_differential=ld_doc,
    )


def enrich_equivalence_evidence(
    evidence: dict,
    *,
    plan: dict | None = None,
    edits: list[dict] | None = None,
    artifacts: list[dict] | None = None,
    length_differential: dict | None = None,
) -> dict:
    """Backfill capacity (from effect bounds / length differential) and PATH triggers."""
    out = dict(evidence)
    capacity = out.get("capacity")
    capacity_status = out.get("capacity_status")
    if capacity is None or capacity_status == "not_established":
        for items in (edits, artifacts):
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                eff = item.get("effect")
                if isinstance(eff, dict):
                    max_off = eff.get("max_offset")
                    if isinstance(max_off, int) and not isinstance(max_off, bool) and max_off > 0:
                        capacity = max_off
                        capacity_status = "established"
                        break
                prim = item.get("primitive")
                if isinstance(prim, dict):
                    max_len = prim.get("max_len")
                    if isinstance(max_len, int) and not isinstance(max_len, bool) and max_len > 0:
                        capacity = max_len
                        capacity_status = "established"
                        break
            if capacity is not None:
                break
    outcome = plan.get("outcome") if isinstance(plan, dict) else None
    if ((capacity is None or capacity_status == "not_established")
            and outcome != "command_injection_marker"
            and not is_semantic_violation_outcome(outcome)
            and isinstance(length_differential, dict)):
        for key in ("lower_bound_run_length", "safe_run_length"):
            val = length_differential.get(key)
            if isinstance(val, int) and not isinstance(val, bool) and val > 0:
                capacity = val
                capacity_status = "established_empirical"
                break
    out["capacity"] = capacity
    out["capacity_status"] = capacity_status or (
        "established" if isinstance(capacity, int) and capacity > 0 else "not_established"
    )
    if not out.get("trigger_field") and isinstance(plan, dict):
        if extract_trigger_info(plan, trigger_field=None) is None:
            path_info = extract_trigger_info(plan, trigger_field="PATH")
            if path_info is not None and (
                len(path_info.original_value) >= 32
                or (isinstance(length_differential, dict)
                    and str(length_differential.get("prefix", "")).startswith("/"))
            ):
                out["trigger_field"] = "PATH"
    if isinstance(plan, dict) and (is_semantic_violation_outcome(outcome) or outcome == "command_injection_marker"):
        info = extract_trigger_info(plan, trigger_field=out.get("trigger_field"))
        if info is not None:
            existing = [
                s for s in (out.get("sibling_fields") or [])
                if isinstance(s, str) and s and s != info.field_name
            ]
            if not existing:
                extracted_siblings = _co_occurring_carrier_siblings(info)
                if extracted_siblings:
                    out["sibling_fields"] = extracted_siblings
    return out


def _co_occurring_carrier_siblings(info: TriggerInfo) -> list[str]:
    """Return distinct co-occurring parameter names present in the confirmed request carrier."""
    req = info.trigger_request if isinstance(info.trigger_request, dict) else {}
    siblings: list[str] = []
    if info.field_kind == "form_dict":
        form = req.get("form")
        if isinstance(form, dict):
            for key, val in form.items():
                if info.json_key and isinstance(val, str) and val.lstrip().startswith("{"):
                    try:
                        parsed = json.loads(val)
                    except ValueError:
                        parsed = None
                    if isinstance(parsed, dict):
                        for jkey in parsed:
                            if isinstance(jkey, str) and jkey and jkey != info.field_name and jkey not in siblings:
                                siblings.append(jkey)
                        continue
                if isinstance(key, str) and key and key != info.field_name and key not in siblings:
                    siblings.append(key)
    elif info.field_kind == "query":
        parsed = urlparse(str(req.get("path") or ""))
        for key, _ in parse_qsl(parsed.query, keep_blank_values=True):
            if key and key != info.field_name and key not in siblings:
                siblings.append(key)
    return siblings


def callee_sites_for_patched_callers(
    entries: list[dict],
    patched_sites: set[int],
) -> set[int]:
    """Resolve inner sink sites inside direct callees of patched caller sites."""
    if not patched_sites:
        return set()
    callee_funcs: set[int] = set()
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("status") not in {None, "answered"}:
            continue
        query = entry.get("query")
        answer = entry.get("answer")
        if not isinstance(query, dict) or not isinstance(answer, dict):
            continue
        op = answer.get("op")
        if op == "callers":
            callee = parse_site_address(query.get("address") or answer.get("address"))
            if callee is None:
                continue
            for caller in answer.get("callers") or []:
                if isinstance(caller, dict) and parse_site_address(caller.get("vaddr")) in patched_sites:
                    callee_funcs.add(callee)
        elif op == "function_calls":
            for call in answer.get("calls") or []:
                if isinstance(call, dict) and parse_site_address(call.get("vaddr")) in patched_sites:
                    target = parse_site_address(call.get("target"))
                    if target is not None:
                        callee_funcs.add(target)
        elif op == "register_patch_site":
            site = parse_site_address(query.get("address") or query.get("site") or answer.get("site"))
            if site in patched_sites:
                target = parse_site_address(answer.get("target"))
                if target is None and isinstance(answer.get("site"), dict):
                    target = parse_site_address(answer["site"].get("target"))
                if target is not None:
                    callee_funcs.add(target)
    if not callee_funcs:
        return set()
    inner_sites: set[int] = set()
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("status") not in {None, "answered"}:
            continue
        query = entry.get("query")
        answer = entry.get("answer")
        if not isinstance(query, dict) or not isinstance(answer, dict):
            continue
        op = answer.get("op")
        if op not in {"call_arguments", "argument_flow", "function_calls"}:
            continue
        func = answer.get("function") if isinstance(answer.get("function"), dict) else {}
        f_start = parse_site_address(func.get("start"))
        f_end = parse_site_address(func.get("end"))
        site = parse_site_address(query.get("address") or query.get("site") or answer.get("site"))
        in_callee = f_start in callee_funcs or (
            site is not None and f_start in callee_funcs and f_end is not None and f_start <= site < f_end
        )
        if not in_callee:
            continue
        if op == "function_calls":
            for call in answer.get("calls") or []:
                if isinstance(call, dict):
                    vaddr = parse_site_address(call.get("vaddr"))
                    if vaddr is not None and vaddr not in patched_sites:
                        inner_sites.add(vaddr)
        elif site is not None and site not in patched_sites:
            inner_sites.add(site)
    return inner_sites
