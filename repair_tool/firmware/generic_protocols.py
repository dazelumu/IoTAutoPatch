"""Generic HTTP, RTSP/TCP-framed, and SNMPv2c/UDP protocol drivers."""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import urlencode

from ..errors import RepairError

PROTOCOL_CAPABILITY_SCHEMA = "protocol-capability-v1"
HTTP_GENERIC = "http-generic"
RTSP_ASCII_PORT554 = "rtsp-ascii-port554"
UDP_SNMP_V2C_GET_PORT161 = "udp-snmp-v2c-get-port161"

MAX_GENERIC_HEADERS = 24
MAX_GENERIC_BODY_BYTES = 131072
MAX_SNMP_COMMUNITY_BYTES = 64
MAX_SNMP_OIDS = 16
MAX_RTSP_HEADER_BYTES = 4096

_HTTP_GENERIC_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"})
_RTSP_METHODS = frozenset({"OPTIONS", "DESCRIBE", "SETUP", "PLAY", "TEARDOWN"})
_OWNED_HEADERS = frozenset({"host", "content-length", "connection"})
_HEADER_NAME_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_OID_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)+$")


def _ascii_no_ctrl(value: object, label: str, *, allow_space: bool = False, max_bytes: int = 8192) -> str:
    if not isinstance(value, str) or not value:
        raise RepairError("preparation_failed", f"{label} must be a non-empty string")
    raw = value.encode("ascii", "strict") if all(ord(c) < 128 for c in value) else None
    if raw is None:
        raise RepairError("preparation_failed", f"{label} must be ASCII")
    if len(raw) > max_bytes:
        raise RepairError("preparation_failed", f"{label} exceeds {max_bytes} bytes")
    low = 31 if allow_space else 32
    if any(ord(c) <= low or ord(c) >= 127 or c in "\r\n" for c in value):
        raise RepairError("preparation_failed", f"{label} contains forbidden whitespace/control bytes")
    return value


def _validate_headers(raw_headers: object) -> dict[str, str]:
    if raw_headers is None:
        return {}
    if not isinstance(raw_headers, dict) or len(raw_headers) > MAX_GENERIC_HEADERS:
        raise RepairError("preparation_failed", f"headers must be a mapping of up to {MAX_GENERIC_HEADERS} items")
    clean: dict[str, str] = {}
    for k, v in raw_headers.items():
        if not isinstance(k, str) or not _HEADER_NAME_RE.fullmatch(k) or len(k) > 128:
            raise RepairError("preparation_failed", f"Invalid header name: {k!r}")
        if k.lower() in _OWNED_HEADERS:
            raise RepairError("preparation_failed", f"Driver manages {k} header deterministically")
        clean[k] = _ascii_no_ctrl(v, f"header {k}", allow_space=True, max_bytes=MAX_RTSP_HEADER_BYTES)
    return clean


def _encode_basic_auth(auth: object) -> str | None:
    if auth is None:
        return None
    if not isinstance(auth, dict) or set(auth) != {"username", "password"}:
        raise RepairError("preparation_failed", "basic_auth requires username and password")
    user = auth["username"]
    pwd = auth["password"]
    if not isinstance(user, str) or not isinstance(pwd, str) or len(user) > 64 or len(pwd) > 64:
        raise RepairError("preparation_failed", "basic_auth credentials must be <= 64 chars")
    if any(ord(c) < 32 or ord(c) >= 127 or c in "\r\n:" for c in user):
        raise RepairError("preparation_failed", "Invalid basic_auth username")
    if any(ord(c) < 32 or ord(c) >= 127 or c in "\r\n" for c in pwd):
        raise RepairError("preparation_failed", "Invalid basic_auth password")
    token = base64.b64encode(f"{user}:{pwd}".encode("ascii")).decode("ascii")
    return f"Basic {token}"


class HttpGenericDriver:
    """Universal bounded HTTP/1.1 encoder supporting form, JSON, XML, headers, and custom ports."""

    name = HTTP_GENERIC

    def capability_report(self) -> dict:
        """Describe the request schema and limits accepted by http-generic."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": HTTP_GENERIC,
            "transport": "tcp",
            "methods": sorted(_HTTP_GENERIC_METHODS),
            "ascii_path_only": True,
            "body": True,
            "ports": "1..65535",
            "multi_step": True,
            "body_modes": ["form", "json_body", "xml_body", "raw_body"],
            "raw_tcp": False,
        }

    def validate_request(self, request: dict) -> None:
        """Validate generic HTTP request fields without relaxing wire-level framing safety."""
        allowed = {
            "method", "path", "host", "port", "headers", "cookies", "referer",
            "user_agent", "basic_auth", "form", "content_type", "json_body",
            "xml_body", "raw_body", "soap_action", "soap_action_quoted", "hnap_auth",
        }
        if not isinstance(request, dict) or set(request) - allowed:
            raise RepairError("preparation_failed", "Invalid http-generic request fields")
        method = request.get("method", "GET")
        if method not in _HTTP_GENERIC_METHODS:
            raise RepairError("preparation_failed", f"Unsupported HTTP method: {method!r}")
        path = request.get("path", "/")
        if not isinstance(path, str) or not path.startswith("/"):
            raise RepairError("preparation_failed", "http-generic path must start with '/'")
        _ascii_no_ctrl(path, "path", allow_space=False, max_bytes=32768)
        _ascii_no_ctrl(request.get("host", "router"), "host", allow_space=False, max_bytes=256)
        port = request.get("port", 80)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise RepairError("preparation_failed", "port must be in 1..65535")
        _validate_headers(request.get("headers"))
        _encode_basic_auth(request.get("basic_auth"))
        body_kinds = [k for k in ("form", "json_body", "xml_body", "raw_body") if request.get(k) is not None]
        if len(body_kinds) > 1:
            raise RepairError("preparation_failed", "Specify at most one body representation")
        if "json_body" in request and request["json_body"] is not None:
            encoded = json.dumps(request["json_body"], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if len(encoded) > MAX_GENERIC_BODY_BYTES:
                raise RepairError("preparation_failed", "json_body exceeds limit")
        if "xml_body" in request and request["xml_body"] is not None:
            if not isinstance(request["xml_body"], str) or len(request["xml_body"].encode("utf-8")) > MAX_GENERIC_BODY_BYTES:
                raise RepairError("preparation_failed", "xml_body is invalid or too large")
        if "raw_body" in request and request["raw_body"] is not None:
            if not isinstance(request["raw_body"], str) or len(request["raw_body"].encode("utf-8")) > MAX_GENERIC_BODY_BYTES:
                raise RepairError("preparation_failed", "raw_body is invalid or too large")

    def encode_request(self, request: dict) -> bytes:
        """Encode validated generic HTTP request to wire bytes."""
        self.validate_request(request)
        method = request.get("method", "GET")
        path = request.get("path", "/")
        host = request.get("host", "router")
        headers = _validate_headers(request.get("headers"))
        lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
        if request.get("user_agent"):
            lines.append(f"User-Agent: {_ascii_no_ctrl(request['user_agent'], 'user_agent', allow_space=True)}")
        if request.get("referer"):
            lines.append(f"Referer: {_ascii_no_ctrl(request['referer'], 'referer', allow_space=False)}")
        auth_val = _encode_basic_auth(request.get("basic_auth"))
        if auth_val:
            lines.append(f"Authorization: {auth_val}")
        if request.get("soap_action") is not None:
            act = _ascii_no_ctrl(request["soap_action"], "soap_action", allow_space=True)
            lines.append(f'SOAPAction: "{act}"' if request.get("soap_action_quoted") else f"SOAPAction: {act}")
        if request.get("hnap_auth"):
            lines.append(f"HNAP_AUTH: {_ascii_no_ctrl(request['hnap_auth'], 'hnap_auth', allow_space=True)}")
        cookies = request.get("cookies")
        if isinstance(cookies, dict) and cookies:
            pairs = "; ".join(f"{k}={v}" for k, v in cookies.items())
            lines.append(f"Cookie: {pairs}")
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        body = b""
        content_type = request.get("content_type")
        if isinstance(request.get("form"), dict):
            body = urlencode([(str(k), str(v)) for k, v in request["form"].items()]).encode("utf-8")
            content_type = content_type or "application/x-www-form-urlencoded"
        elif request.get("json_body") is not None:
            body = json.dumps(request["json_body"], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            content_type = content_type or "application/json"
        elif request.get("xml_body") is not None:
            body = request["xml_body"].encode("utf-8")
            content_type = content_type or "text/xml"
        elif request.get("raw_body") is not None:
            body = request["raw_body"].encode("utf-8")
            content_type = content_type or "text/plain"
        if content_type:
            lines.append(f"Content-Type: {_ascii_no_ctrl(content_type, 'content_type', allow_space=True)}")
        if body or method in {"POST", "PUT"}:
            lines.append(f"Content-Length: {len(body)}")
        lines.append("Connection: close")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body

    def parse_response(self, raw: bytes, method: str = "GET"):
        """Parse HTTP/1.x response bytes using shared parser."""
        from .http import parse_response
        return parse_response(raw, method)


class RtspAsciiPort554Driver:
    """Bounded RTSP/1.0 over TCP protocol driver (port 554 by default)."""

    name = RTSP_ASCII_PORT554

    def capability_report(self) -> dict:
        """Describe the RTSP/1.0 request schema and limits."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": RTSP_ASCII_PORT554,
            "transport": "tcp",
            "default_port": 554,
            "methods": sorted(_RTSP_METHODS),
            "ascii_path_only": True,
            "body": False,
            "ports": [80, 554],
            "multi_step": True,
            "raw_tcp": False,
        }

    def validate_request(self, request: dict) -> None:
        """Validate RTSP method, URI path, CSeq, Session, Transport, and Basic Auth."""
        allowed = {"method", "path", "host", "port", "cseq", "session", "transport_hdr", "basic_auth", "headers", "user_agent"}
        if not isinstance(request, dict) or set(request) - allowed:
            raise RepairError("preparation_failed", "Invalid RTSP request fields")
        method = request.get("method", "OPTIONS")
        if method not in _RTSP_METHODS:
            raise RepairError("preparation_failed", f"Unsupported RTSP method: {method!r}")
        path = request.get("path", "/")
        if not isinstance(path, str) or (not path.startswith("/") and not path.startswith("rtsp://")):
            raise RepairError("preparation_failed", "RTSP path must start with '/' or 'rtsp://'")
        _ascii_no_ctrl(path, "rtsp path", allow_space=False, max_bytes=8192)
        _ascii_no_ctrl(request.get("host", "127.0.0.1"), "host", allow_space=False, max_bytes=256)
        port = request.get("port", 554)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise RepairError("preparation_failed", "RTSP port must be in 1..65535")
        cseq = request.get("cseq", 1)
        if isinstance(cseq, bool) or not isinstance(cseq, int) or cseq < 0:
            raise RepairError("preparation_failed", "cseq must be a non-negative integer")
        if request.get("session") is not None:
            _ascii_no_ctrl(request["session"], "session", allow_space=True, max_bytes=MAX_RTSP_HEADER_BYTES)
        if request.get("transport_hdr") is not None:
            _ascii_no_ctrl(request["transport_hdr"], "transport_hdr", allow_space=True, max_bytes=MAX_RTSP_HEADER_BYTES)
        _encode_basic_auth(request.get("basic_auth"))
        _validate_headers(request.get("headers"))

    def encode_request(self, request: dict) -> bytes:
        """Encode validated RTSP/1.0 request bytes."""
        self.validate_request(request)
        method = request.get("method", "OPTIONS")
        host = request.get("host", "127.0.0.1")
        port = request.get("port", 554)
        raw_path = request.get("path", "/")
        uri = raw_path if raw_path.startswith("rtsp://") else f"rtsp://{host}:{port}{raw_path}"
        lines = [f"{method} {uri} RTSP/1.0", f"CSeq: {request.get('cseq', 1)}"]
        if request.get("session") is not None:
            lines.append(f"Session: {request['session']}")
        if request.get("transport_hdr") is not None:
            lines.append(f"Transport: {request['transport_hdr']}")
        auth_val = _encode_basic_auth(request.get("basic_auth"))
        if auth_val:
            lines.append(f"Authorization: {auth_val}")
        if request.get("user_agent"):
            lines.append(f"User-Agent: {_ascii_no_ctrl(request['user_agent'], 'user_agent', allow_space=True)}")
        for k, v in _validate_headers(request.get("headers")).items():
            lines.append(f"{k}: {v}")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")

    def parse_response(self, raw: bytes, method: str = "OPTIONS"):
        """Parse RTSP/1.0 or HTTP/1.x response into ParsedResponse."""
        from .http import parse_response
        return parse_response(raw, method)


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes((n,))
    encoded = []
    while n:
        encoded.append(n & 0xFF)
        n >>= 8
    return bytes((0x80 | len(encoded),)) + bytes(reversed(encoded))


def _ber_tlv(tag: int, val: bytes) -> bytes:
    return bytes((tag,)) + _ber_len(len(val)) + val


def _ber_int(v: int) -> bytes:
    if v == 0:
        return b"\x02\x01\x00"
    out = bytearray()
    n = v
    while n:
        out.append(n & 0xFF)
        n >>= 8
    if out[-1] & 0x80:
        out.append(0)
    return _ber_tlv(0x02, bytes(reversed(out)))


def _ber_oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    if len(parts) < 2:
        raise RepairError("preparation_failed", f"Invalid OID: {dotted}")
    out = bytearray([40 * parts[0] + parts[1]])
    for arc in parts[2:]:
        if arc == 0:
            out.append(0)
            continue
        sub = []
        while arc:
            sub.append(arc & 0x7F)
            arc >>= 7
        for idx, b in enumerate(reversed(sub)):
            out.append(b | (0x80 if idx < len(sub) - 1 else 0))
    return _ber_tlv(0x06, bytes(out))


def _read_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int] | None:
    if pos + 2 > len(buf):
        return None
    tag = buf[pos]
    lb = buf[pos + 1]
    pos += 2
    if lb < 0x80:
        length = lb
    else:
        count = lb & 0x7F
        if count == 0 or pos + count > len(buf):
            return None
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    if pos + length > len(buf):
        return None
    return tag, buf[pos:pos + length], pos + length


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    arcs = [raw[0] // 40, raw[0] % 40]
    acc = 0
    for b in raw[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(acc)
            acc = 0
    return ".".join(str(x) for x in arcs)


def decode_snmp_response(datagram: bytes) -> str:
    """Decode SNMPv2c Response varbinds into deterministic printable ASCII lines."""
    outer = _read_tlv(datagram, 0)
    if outer is None or outer[0] != 0x30:
        return ""
    msg = outer[1]
    pos = 0
    for _ in range(2):
        item = _read_tlv(msg, pos)
        if item is None:
            return ""
        pos = item[2]
    pdu = _read_tlv(msg, pos)
    if pdu is None:
        return ""
    pbuf = pdu[1]
    ppos = 0
    for _ in range(3):
        item = _read_tlv(pbuf, ppos)
        if item is None:
            return ""
        ppos = item[2]
    vbl = _read_tlv(pbuf, ppos)
    if vbl is None or vbl[0] != 0x30:
        return ""
    lines: list[str] = []
    vpos = 0
    vbuf = vbl[1]
    while vpos < len(vbuf):
        vb = _read_tlv(vbuf, vpos)
        if vb is None or vb[0] != 0x30:
            break
        vpos = vb[2]
        oid_tlv = _read_tlv(vb[1], 0)
        if oid_tlv is None or oid_tlv[0] != 0x06:
            continue
        val_tlv = _read_tlv(vb[1], oid_tlv[2])
        if val_tlv is None:
            continue
        oid_s = _decode_oid(oid_tlv[1])
        vtag, vbytes, _ = val_tlv
        if vtag == 0x04:
            rendered = vbytes.decode("utf-8", "replace")
        elif vtag in {0x02, 0x41, 0x42, 0x43}:
            rendered = str(int.from_bytes(vbytes, "big", signed=(vtag == 0x02)))
        elif vtag == 0x06:
            rendered = _decode_oid(vbytes)
        elif vtag == 0x05:
            rendered = "NULL"
        else:
            rendered = vbytes.hex()
        lines.append(f"{oid_s} = {rendered}")
    return "\n".join(lines) + ("\n" if lines else "")


class UdpSnmpV2cGetPort161Driver:
    """Bounded SNMPv2c GET/GETNEXT over UDP (port 161) encoder and varbind parser."""

    name = UDP_SNMP_V2C_GET_PORT161

    def capability_report(self) -> dict:
        """Describe the SNMPv2c over UDP request schema and limits."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": "udp-snmp",
            "transport": "udp",
            "default_port": 161,
            "methods": ["GET", "GETNEXT"],
            "ascii_path_only": True,
            "body": False,
            "ports": [80, 161],
            "multi_step": True,
            "raw_tcp": False,
        }

    def validate_request(self, request: dict) -> None:
        """Validate SNMPv2c community, OIDs, port, and PDU method."""
        allowed = {"method", "path", "host", "port", "community", "oids", "request_id"}
        if not isinstance(request, dict) or set(request) - allowed:
            raise RepairError("preparation_failed", "Invalid SNMPv2c request fields")
        method = request.get("method", "GET")
        if method not in {"GET", "GETNEXT"}:
            raise RepairError("preparation_failed", "SNMP method must be GET or GETNEXT")
        port = request.get("port", 161)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise RepairError("preparation_failed", "SNMP port must be in 1..65535")
        _ascii_no_ctrl(request.get("community", "public"), "community", allow_space=True, max_bytes=MAX_SNMP_COMMUNITY_BYTES)
        oids = request.get("oids")
        if not isinstance(oids, list) or not 1 <= len(oids) <= MAX_SNMP_OIDS:
            raise RepairError("preparation_failed", f"oids must list 1..{MAX_SNMP_OIDS} OIDs")
        for oid in oids:
            if not isinstance(oid, str) or not _OID_RE.fullmatch(oid):
                raise RepairError("preparation_failed", f"Invalid OID syntax: {oid!r}")

    def encode_request(self, request: dict) -> bytes:
        """Encode a deterministic ASN.1 BER SNMPv2c GET/GETNEXT datagram."""
        self.validate_request(request)
        community = request.get("community", "public").encode("ascii")
        req_id = int(request.get("request_id", 1))
        pdu_tag = 0xA1 if request.get("method", "GET") == "GETNEXT" else 0xA0
        varbinds = b"".join(_ber_tlv(0x30, _ber_oid(oid) + b"\x05\x00") for oid in request["oids"])
        pdu = _ber_tlv(pdu_tag, _ber_int(req_id) + _ber_int(0) + _ber_int(0) + _ber_tlv(0x30, varbinds))
        return _ber_tlv(0x30, _ber_int(1) + _ber_tlv(0x04, community) + pdu)

    def parse_response(self, raw: bytes, method: str = "GET"):
        """Parse an HTTP-wrapped SNMP response datagram or raw BER datagram."""
        from .http import ParsedResponse, parse_response
        if raw.startswith(b"HTTP/"):
            parsed = parse_response(raw, "GET")
            if parsed is None:
                return None
            decoded = decode_snmp_response(parsed.body)
            if decoded:
                return ParsedResponse(parsed.status, parsed.headers, decoded.encode("utf-8"))
            return parsed
        decoded = decode_snmp_response(raw)
        if not decoded:
            return None
        return ParsedResponse(200, {}, decoded.encode("utf-8"))


HTTP_GENERIC_DRIVER = HttpGenericDriver()
RTSP_ASCII_PORT554_DRIVER = RtspAsciiPort554Driver()
UDP_SNMP_V2C_GET_PORT161_DRIVER = UdpSnmpV2cGetPort161Driver()
