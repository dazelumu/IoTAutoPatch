"""Recursive structured carrier addressing and mutation helpers.

Normalizes nested request carriers (URL path/query, HTTP/RTSP headers,
URL-encoded form, form-embedded JSON, JSON body, XML text/tag names, and
SNMP OIDs) into a canonical path tuple so extraction and equivalence mutation
share one deterministic tree walker.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import json
import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


@dataclass(frozen=True)
class CarrierNode:
    """Resolved target leaf inside a declarative request structure."""

    path: tuple[str, ...]
    carrier: str
    field_name: str
    value: str
    json_key: str = ""
    overhead_bytes: int = 0


def decode_json_object(raw: object) -> dict | None:
    """Parse a JSON object string without accepting arrays or scalar roots."""
    if isinstance(raw, dict):
        return dict(raw)
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not (text.startswith("{") and text.endswith("}")):
        return None
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def resolve_carrier_path(request: dict, preferred: str | None = None) -> CarrierNode | None:
    """Walk a declarative request to find the most specific nested carrier node."""
    if not isinstance(request, dict):
        return None
    if isinstance(request.get("json_body"), dict) and request["json_body"]:
        pick = _pick_dict_string(request["json_body"], preferred)
        if pick is not None:
            key, val = pick
            overhead = len(json.dumps(request["json_body"], separators=(",", ":"), ensure_ascii=False).encode("utf-8")) - len(val.encode("utf-8"))
            return CarrierNode(("json_body", key), "json_body", key, val, json_key=key, overhead_bytes=max(0, overhead))
    if isinstance(request.get("headers"), dict) and request["headers"]:
        pick = _pick_dict_string(request["headers"], preferred)
        if pick is not None:
            key, val = pick
            return CarrierNode(("header", key), "header", key, val)
    for rtsp_key in ("session", "transport_hdr"):
        val = request.get(rtsp_key)
        if isinstance(val, str) and val and (not preferred or preferred.lower() in (rtsp_key, "session", "transport")):
            return CarrierNode(("rtsp_header", rtsp_key), "rtsp_header", rtsp_key, val)
    if isinstance(request.get("form"), dict) and request["form"]:
        pick = _pick_dict_string(request["form"], preferred)
        if pick is not None:
            key, val = pick
            nested = decode_json_object(val)
            if nested:
                inner = _pick_dict_string(nested, preferred)
                if inner is not None:
                    jkey, jval = inner
                    raw_json = json.dumps(nested, separators=(",", ":"), ensure_ascii=False)
                    return CarrierNode(
                        ("form_dict", key, "json", jkey),
                        "form_dict",
                        key,
                        jval,
                        json_key=jkey,
                        overhead_bytes=max(0, len(raw_json.encode("utf-8")) - len(jval.encode("utf-8"))),
                    )
            return CarrierNode(("form_dict", key), "form_dict", key, val)
    return None


def _pick_dict_string(mapping: dict, preferred: str | None) -> tuple[str, str] | None:
    candidates: list[tuple[str, str]] = []
    for key, value in mapping.items():
        if isinstance(value, str):
            candidates.append((str(key), value))
        elif isinstance(value, dict) and isinstance(value.get("text"), str) and isinstance(value.get("count"), int):
            candidates.append((str(key), value["text"] * max(0, value["count"])))
    if not candidates:
        return None
    if preferred:
        for key, value in candidates:
            if key == preferred:
                return key, value
        low = preferred.lower()
        for key, value in candidates:
            if key.lower() == low:
                return key, value
    return max(candidates, key=lambda item: len(item[1]))


def mutate_carrier_path(
    request: dict,
    path: tuple[str, ...],
    value: str,
    *,
    target_key: str | None = None,
    omit: bool = False,
) -> dict | None:
    """Mutate a request along ``path``; returns None when ``path`` is not handled here."""
    if not path:
        return None
    req = copy.deepcopy(request)
    kind = path[0]
    if kind == "json_body" and len(path) == 2:
        body = req.get("json_body")
        if not isinstance(body, dict):
            body = {}
        key = target_key or path[1]
        if omit:
            body.pop(path[1], None)
        else:
            if key != path[1]:
                body.pop(path[1], None)
            body[key] = value
        req["json_body"] = body
        return req
    if kind == "header" and len(path) == 2:
        headers = req.get("headers")
        if not isinstance(headers, dict):
            headers = {}
        key = target_key or path[1]
        if omit:
            headers.pop(path[1], None)
        else:
            if key != path[1]:
                headers.pop(path[1], None)
            headers[key] = value
        req["headers"] = headers
        return req
    if kind == "rtsp_header" and len(path) == 2:
        key = path[1]
        if omit:
            req.pop(key, None)
        else:
            req[key] = value
        return req
    if kind == "query" and len(path) == 2:
        parsed = urlparse(req.get("path", "/"))
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        out: list[tuple[str, str]] = []
        key = target_key or path[1]
        placed = False
        for existing_k, existing_v in pairs:
            if existing_k == path[1]:
                if omit:
                    continue
                out.append((key, value))
                placed = True
            else:
                out.append((existing_k, existing_v))
        if not omit and not placed:
            out.append((key, value))
        req["path"] = urlunparse(parsed._replace(query=urlencode(out)))
        return req
    if kind == "path":
        req["path"] = "/" if omit else "/" + re.sub(r"\s+", "", value)
        return req
    return None
