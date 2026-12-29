"""Shared normalization of volatile response fields for live and frozen trials."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence

from .runtime_observations import ProtocolObservation

# Only replace the volatile value. Field names, delimiters and adjacent data matter.
_DATE = re.compile(
    r"\b(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+)?\d{1,2}\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+"
    r"\d{2}:\d{2}:\d{2}\s+(?:GMT|UTC|[+-]\d{4})\b"
    r"|\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b", re.I)
_TOKEN = r"(?:csrf(?:[_-]?token)?|session[_-]?(?:id|key)|challenge|nonce|sid|token)"
# A business endpoint can carry a token in its query string.
_TOKEN_ENDPOINT = re.compile(rf"^[^?#]*?(?<![a-z0-9]){_TOKEN}(?![a-z0-9])", re.I)
_BARE_TOKEN_BODY = re.compile(r"\s*[A-Za-z0-9._+/=-]{4,128}\s*")
_ASSIGN = re.compile(
    rf"""(?<![\w.-])(["']?{_TOKEN}["']?\s*[:=]\s*["']?)[\w.+/%~=-]+""", re.I)
_HTML_QUERY_ID = re.compile(
    r"""(<[a-zA-Z](?:[^<>"']|"[^"<>]*"|'[^'<>]*')*?\s(?i:action|href)\s*=\s*(["'])"""
    r"""[^"'<>?#]*\?(?:[^"'<>#]*&)?id=)[0-9a-fA-F]{6,64}(?=(?:[&#][^"'<>]*)?\2)""")
_EPOCH = re.compile(
    r"""(?<![\w.-])(["']?(?:timestamp|unix_time|ts|time)["']?\s*[:=]\s*["']?)\d{10}(?![\w.])""", re.I)
_LATENCY = r"\d+(?:\.\d+)?"
_RTT = re.compile(rf"(?<![\w.-])(time[ \t]*[=<][ \t]*){_LATENCY}(?=[ \t]*(?:ms|us)\b)", re.I)
_RTT_STATS = re.compile(
    rf"(?<![\w.-])(min/avg/max(?P<mdev>/mdev)?[ \t]*=[ \t]*)"
    rf"{_LATENCY}/{_LATENCY}/{_LATENCY}(?(mdev)/{_LATENCY})(?=[ \t]*(?:ms|us)\b)", re.I)
_UPTIME = re.compile(
    r"(?<![\w.-])(uptime[ \t]*[:=][ \t]*)(?:\d+[ \t]+days?[ \t]+\d{2}:\d{2}:\d{2}|\d+)(?![\w.:])", re.I)
_INPUT = re.compile(r"<input\b[^>]*>", re.I)
_NAME = re.compile(rf"""\sname\s*=\s*["']?{_TOKEN}(?=["'\s/>])""", re.I)
_VALUE = re.compile(r"""(\svalue\s*=\s*["']?)[\w.+/%~=-]+""", re.I)


def normalize_response_text(text: str, *, extra_patterns: Sequence[str] = ()) -> str:
    """Mask only curated metadata and any explicitly supplied caller patterns."""
    text = _HTML_QUERY_ID.sub(r"\1<token>", text)
    text = _DATE.sub("<date>", text)
    text = _RTT.sub(r"\1<rtt>", text)
    text = _RTT_STATS.sub(r"\1<rtt_stats>", text)
    text = _UPTIME.sub(r"\1<uptime>", text)
    text = _EPOCH.sub(r"\1<epoch>", text)
    text = _ASSIGN.sub(r"\1<token>", text)
    text = _INPUT.sub(lambda m: _VALUE.sub(r"\1<token>", m[0]) if _NAME.search(m[0]) else m[0], text)
    for pattern in extra_patterns:
        text = re.sub(pattern, "<volatile>", text)
    return text


_LOC_TOKEN_NAME = re.compile(rf"^{_TOKEN}$", re.I)
_LOC_EPOCH_NAME = re.compile(r"^(?:timestamp|unix_time|ts|time)$", re.I)
_LOC_HEX_ID = re.compile(r"^[0-9a-fA-F]{6,64}$")
_LOC_EPOCH_VAL = re.compile(r"^\d{10}$")


def _normalize_kv(pair: str) -> str:
    if "=" not in pair:
        return pair
    key, sep, value = pair.partition("=")
    if not value:
        return pair
    if _LOC_TOKEN_NAME.fullmatch(key) or (key.lower() == "id" and _LOC_HEX_ID.fullmatch(value)):
        return f"{key}{sep}<token>"
    if _LOC_EPOCH_NAME.fullmatch(key) and _LOC_EPOCH_VAL.fullmatch(value):
        return f"{key}{sep}<epoch>"
    return pair


_AUTH_PREFIX = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//[^/?#]*")


def _normalize_location_url(raw: str) -> str:
    text = raw.strip()
    head, hash_sep, fragment = text.partition("#")
    path_part, query_sep, query_part = head.partition("?")
    match = _AUTH_PREFIX.match(path_part)
    prefix = match.group(0) if match else ""
    rest = path_part[len(prefix):]
    segments = []
    for segment in rest.split("/"):
        if ";" in segment:
            base, *params = segment.split(";")
            segments.append(";".join([base, *(_normalize_kv(p) for p in params)]))
        else:
            segments.append(segment)
    norm_path = prefix + "/".join(segments)
    norm_query = "&".join(_normalize_kv(p) for p in query_part.split("&")) if query_part else ""
    return f"{norm_path}{query_sep}{norm_query}{hash_sep}{fragment}"


def normalized_location(headers: Mapping[str, str]) -> str | None:
    """Look up Location case-insensitively, normalizing only volatile URL parameters."""
    return next((_normalize_location_url(v) for k, v in headers.items() if k.lower() == "location"), None)


def normalized_observation_digest(obs: ProtocolObservation) -> str:
    """Hash normalized HTTP status and text, or the exact raw transport bytes."""
    digest = hashlib.sha256(obs.transport.encode("ascii") + b"\0")
    if obs.transport in ("http", "https"):
        digest.update(f"{obs.status_code}\0".encode("ascii"))
        if obs.status_code is not None and 300 <= obs.status_code < 400:
            location = normalized_location(obs.headers)
            if location is not None:
                digest.update(b"location\0" + location.encode("utf-8") + b"\0")
        body = obs.response_text
        if (obs.status_code is not None and 200 <= obs.status_code < 300
                and _TOKEN_ENDPOINT.search(obs.target) and _BARE_TOKEN_BODY.fullmatch(body)):
            body = "<token>"
        digest.update(normalize_response_text(body).encode("utf-8"))
    else:
        digest.update(obs.raw_bytes())
    return digest.hexdigest()
