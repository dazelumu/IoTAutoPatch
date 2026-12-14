"""Bounded UDP SSDP M-SEARCH protocol driver for port 1900 discovery targets.

Supports declarative M-SEARCH requests delivered over UDP to the rehosted
firmware service inside its private network namespace without raw sockets or
arbitrary payload injection exposed outside validated ASCII header fields.
"""
from __future__ import annotations

from ..errors import RepairError

PROTOCOL_CAPABILITY_SCHEMA = "protocol-capability-v1"
UDP_ASCII_SSDP_MSEARCH_PORT1900 = "udp-ascii-ssdp-msearch-port1900"
DEFAULT_SSDP_HOST = "239.255.255.250:1900"
DEFAULT_SSDP_MAN = '"ssdp:discover"'
DEFAULT_SSDP_MX = 2
MAX_SSDP_ST_BYTES = 1024
MAX_SSDP_MAN_BYTES = 128


class UdpAsciiSsdpMsearchPort1900Driver:
    """Bounded SSDP M-SEARCH datagram encoder and response parser."""

    name = UDP_ASCII_SSDP_MSEARCH_PORT1900

    def capability_report(self) -> dict:
        """Describe the request schema and limits accepted by this driver."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": "udp-ssdp",
            "transport": "udp",
            "methods": ["M-SEARCH"],
            "ascii_path_only": True,
            "body": False,
            "ports": [80, 1900],
            "multi_step": True,
            "max_st_bytes": MAX_SSDP_ST_BYTES,
            "marker_kinds": ["empty_file"],
            "raw_tcp": False,
        }

    @staticmethod
    def _printable_ascii(value: object, label: str, *, max_bytes: int) -> str:
        if not isinstance(value, str) or not value:
            raise RepairError("preparation_failed", f"{label} is required")
        encoded = value.encode("ascii", "strict")
        if len(encoded) > max_bytes:
            raise RepairError("preparation_failed", f"{label} exceeds {max_bytes} bytes")
        if any(ord(ch) < 32 or ord(ch) >= 127 or ch in "\r\n" for ch in value):
            raise RepairError(
                "preparation_failed",
                f"{label} must be printable ASCII without CR/LF control bytes")
        return value

    def validate_request(self, request: dict) -> None:
        """Raise RepairError if a request contains unsupported SSDP fields."""
        allowed = {"method", "path", "host", "port", "st", "man", "mx"}
        if not isinstance(request, dict) or set(request) - allowed:
            raise RepairError("preparation_failed", "Invalid SSDP request fields")
        method = request.get("method", "M-SEARCH")
        if method != "M-SEARCH":
            raise RepairError("preparation_failed", "SSDP requests require M-SEARCH")
        path = request.get("path", "*")
        if path not in ("*", "/"):
            raise RepairError("preparation_failed", "SSDP M-SEARCH path must be '*' or '/'")
        host = request.get("host", DEFAULT_SSDP_HOST)
        if not isinstance(host, str) or not host or any(
                ord(ch) <= 32 or ord(ch) >= 127 for ch in host):
            raise RepairError(
                "preparation_failed",
                "Host must be ASCII without whitespace/control bytes")
        port = request.get("port", 1900)
        if isinstance(port, bool) or not isinstance(port, int) or port != 1900:
            raise RepairError("preparation_failed", "SSDP M-SEARCH transport requires port 1900")
        self._printable_ascii(request.get("st"), "ST", max_bytes=MAX_SSDP_ST_BYTES)
        if request.get("man") is not None:
            self._printable_ascii(request.get("man"), "MAN", max_bytes=MAX_SSDP_MAN_BYTES)
        mx = request.get("mx", DEFAULT_SSDP_MX)
        if isinstance(mx, bool) or not isinstance(mx, int) or not 1 <= mx <= 10:
            raise RepairError("preparation_failed", "MX must be an integer in 1..10")

    def encode_request(self, request: dict) -> bytes:
        """Validate the request and return its SSDP M-SEARCH UDP datagram bytes."""
        self.validate_request(request)
        host = request.get("host", DEFAULT_SSDP_HOST)
        if ":" not in host:
            host = f"{host}:1900"
        man = request.get("man", DEFAULT_SSDP_MAN)
        mx = request.get("mx", DEFAULT_SSDP_MX)
        st = request["st"]
        return (
            "M-SEARCH * HTTP/1.1\r\n"
            f"HOST: {host}\r\n"
            f"MAN: {man}\r\n"
            f"MX: {mx}\r\n"
            f"ST: {st}\r\n\r\n"
        ).encode("ascii")

    def parse_response(self, raw: bytes, method: str = "M-SEARCH"):
        """Parse an HTTP-framed SSDP response datagram."""
        from .http import parse_response
        return parse_response(raw, "GET")


UDP_ASCII_SSDP_MSEARCH_PORT1900_DRIVER = UdpAsciiSsdpMsearchPort1900Driver()
