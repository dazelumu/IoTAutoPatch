"""Deterministic bounded UDP protocol drivers for DHCP, L2TPv2, and NetBIOS NBNS."""
from __future__ import annotations

import ipaddress
import re
import struct

from ..errors import RepairError

PROTOCOL_CAPABILITY_SCHEMA = "protocol-capability-v1"
UDP_DHCP_PORT67 = "udp-dhcp-port67"
UDP_L2TP_PORT1701 = "udp-l2tp-port1701"
UDP_NETBIOS_PORT137 = "udp-netbios-port137"

_DHCP_MSG_TYPES = {
    "DISCOVER": 1,
    "REQUEST": 3,
    "RELEASE": 7,
    "INFORM": 8,
}
_L2TP_MSG_TYPES = {
    "SCCRQ": 1,
    "SCCRP": 2,
    "SCCCN": 3,
    "STOPCCN": 4,
    "HELLO": 6,
    "ICRQ": 10,
}
_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]*$")
_DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"


def _uint16(value: object, label: str, default: int) -> int:
    val = default if value is None else value
    if isinstance(val, bool) or not isinstance(val, int) or not 0 <= val <= 65535:
        raise RepairError("preparation_failed", f"{label} must be an integer in 0..65535")
    return val


def _uint32(value: object, label: str, default: int) -> int:
    val = default if value is None else value
    if isinstance(val, bool) or not isinstance(val, int) or not 0 <= val <= 0xFFFFFFFF:
        raise RepairError("preparation_failed", f"{label} must be an integer in 0..4294967295")
    return val


def _port(value: object, default: int) -> int:
    val = default if value is None else value
    if isinstance(val, bool) or not isinstance(val, int) or not 1 <= val <= 65535:
        raise RepairError("preparation_failed", "port must be an integer in 1..65535")
    return val


def _ipv4_bytes(value: object, label: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise RepairError("preparation_failed", f"{label} must be a non-empty IPv4 string")
    try:
        return ipaddress.IPv4Address(value).packed
    except ipaddress.AddressValueError as exc:
        raise RepairError("preparation_failed", f"Invalid IPv4 address for {label}: {value!r}") from exc


def _ascii_bytes(value: object, label: str, *, max_bytes: int, allow_empty: bool = False) -> bytes:
    if not isinstance(value, str):
        raise RepairError("preparation_failed", f"{label} must be a string")
    if not value and not allow_empty:
        raise RepairError("preparation_failed", f"{label} must be non-empty")
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise RepairError("preparation_failed", f"{label} must be ASCII") from exc
    if len(raw) > max_bytes:
        raise RepairError("preparation_failed", f"{label} exceeds {max_bytes} bytes")
    return raw


def _hex_bytes(value: object, label: str, *, max_bytes: int) -> bytes:
    if not isinstance(value, str) or len(value) % 2 != 0 or not _HEX_RE.fullmatch(value):
        raise RepairError("preparation_failed", f"{label} must be an even-length hex string")
    raw = bytes.fromhex(value)
    if len(raw) > max_bytes:
        raise RepairError("preparation_failed", f"{label} exceeds {max_bytes} bytes")
    return raw


def _tunnel_empty_udp_ok(raw: bytes, label: str):
    """Return synthetic 200 OK when the UDP tunnel confirmed delivery with no reply."""
    if not raw.startswith(b"HTTP/"):
        return None
    from .http import ParsedResponse, parse_response
    parsed = parse_response(raw, "GET")
    if parsed is not None and parsed.status == 200 and parsed.body == b"":
        return ParsedResponse(200, {}, f"{label}\n".encode("ascii"))
    return None


def _unwrap_http_payload(raw: bytes) -> bytes:
    if raw.startswith(b"HTTP/"):
        from .http import parse_response
        parsed = parse_response(raw, "GET")
        if parsed is None:
            return b""
        return parsed.body
    return raw


class UdpDhcpPort67Driver:
    """Bounded RFC 2131 DHCPv4 client request encoder and reply parser (UDP port 67)."""

    name = UDP_DHCP_PORT67

    def capability_report(self) -> dict:
        """Describe the DHCPv4 over UDP request schema and limits."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": "udp-dhcp",
            "transport": "udp",
            "default_port": 67,
            "methods": sorted(_DHCP_MSG_TYPES),
            "ascii_path_only": True,
            "body": False,
            "ports": [80, 67, 68],
            "multi_step": True,
            "raw_tcp": False,
        }

    def validate_request(self, request: dict) -> None:
        """Validate DHCPv4 message fields, MAC/IP syntax, and bounded options."""
        allowed = {
            "method", "path", "host", "port", "client_mac", "xid", "ciaddr",
            "broadcast", "hostname", "requested_ip", "server_id", "vendor_specific_hex",
        }
        if not isinstance(request, dict) or set(request) - allowed:
            raise RepairError("preparation_failed", "Invalid DHCP request fields")
        method = request.get("method", "DISCOVER")
        if method not in _DHCP_MSG_TYPES:
            raise RepairError("preparation_failed", f"Unsupported DHCP method: {method!r}")
        _port(request.get("port"), 67)
        mac = request.get("client_mac", "00:11:22:33:44:55")
        if not isinstance(mac, str) or not _MAC_RE.fullmatch(mac):
            raise RepairError("preparation_failed", "client_mac must be aa:bb:cc:dd:ee:ff")
        _uint32(request.get("xid"), "xid", 0x12345678)
        if request.get("ciaddr") is not None:
            _ipv4_bytes(request["ciaddr"], "ciaddr")
        if request.get("broadcast") is not None and not isinstance(request["broadcast"], bool):
            raise RepairError("preparation_failed", "broadcast must be boolean")
        if request.get("hostname") is not None:
            _ascii_bytes(request["hostname"], "hostname", max_bytes=255, allow_empty=True)
        if request.get("requested_ip") is not None:
            _ipv4_bytes(request["requested_ip"], "requested_ip")
        if request.get("server_id") is not None:
            _ipv4_bytes(request["server_id"], "server_id")
        if request.get("vendor_specific_hex") is not None:
            _hex_bytes(request["vendor_specific_hex"], "vendor_specific_hex", max_bytes=255)

    def encode_request(self, request: dict) -> bytes:
        """Encode a deterministic RFC 2131 DHCPv4 UDP packet."""
        self.validate_request(request)
        method = request.get("method", "DISCOVER")
        mac_bytes = bytes.fromhex(request.get("client_mac", "00:11:22:33:44:55").replace(":", ""))
        xid = _uint32(request.get("xid"), "xid", 0x12345678)
        flags = 0x8000 if request.get("broadcast") else 0
        ciaddr = _ipv4_bytes(request["ciaddr"], "ciaddr") if request.get("ciaddr") else b"\x00\x00\x00\x00"
        header = bytearray(236)
        header[0] = 1  # BOOTREQUEST
        header[1] = 1  # Ethernet
        header[2] = 6  # HW addr len
        header[3] = 0
        struct.pack_into(">I", header, 4, xid)
        struct.pack_into(">HH", header, 8, 0, flags)
        header[12:16] = ciaddr
        header[28:34] = mac_bytes
        options = bytearray(_DHCP_MAGIC_COOKIE)
        options.extend(bytes((53, 1, _DHCP_MSG_TYPES[method])))
        if request.get("hostname") is not None:
            hbytes = _ascii_bytes(request["hostname"], "hostname", max_bytes=255, allow_empty=True)
            options.extend(bytes((12, len(hbytes))) + hbytes)
        if request.get("requested_ip") is not None:
            options.extend(bytes((50, 4)) + _ipv4_bytes(request["requested_ip"], "requested_ip"))
        if request.get("server_id") is not None:
            options.extend(bytes((54, 4)) + _ipv4_bytes(request["server_id"], "server_id"))
        if request.get("vendor_specific_hex") is not None:
            vbytes = _hex_bytes(request["vendor_specific_hex"], "vendor_specific_hex", max_bytes=255)
            options.extend(bytes((125, len(vbytes))) + vbytes)
        options.append(255)
        return bytes(header) + bytes(options)

    def parse_response(self, raw: bytes, method: str = "DISCOVER"):
        """Parse a raw or tunnel-wrapped DHCPv4 BOOTREPLY datagram or empty UDP delivery."""
        from .http import ParsedResponse
        empty_ok = _tunnel_empty_udp_ok(raw, "DHCP_DATAGRAM_DELIVERED")
        if empty_ok is not None:
            return empty_ok
        payload = _unwrap_http_payload(raw)
        if len(payload) < 240 or payload[0] != 2 or payload[236:240] != _DHCP_MAGIC_COOKIE:
            return None
        xid = struct.unpack_from(">I", payload, 4)[0]
        yiaddr = ".".join(str(b) for b in payload[16:20])
        summary = f"BOOTREPLY xid=0x{xid:08x} yiaddr={yiaddr}\n".encode("ascii")
        return ParsedResponse(200, {}, summary)


class UdpL2tpPort1701Driver:
    """Bounded RFC 2661 L2TPv2 control datagram encoder and reply parser (UDP port 1701)."""

    name = UDP_L2TP_PORT1701

    def capability_report(self) -> dict:
        """Describe the L2TPv2 control message schema and limits."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": "udp-l2tp",
            "transport": "udp",
            "default_port": 1701,
            "methods": sorted(_L2TP_MSG_TYPES),
            "ascii_path_only": True,
            "body": False,
            "ports": [80, 1701],
            "multi_step": True,
            "raw_tcp": False,
        }

    def validate_request(self, request: dict) -> None:
        """Validate L2TPv2 control message type, header IDs, and AVP lengths."""
        allowed = {
            "method", "path", "host", "port", "tunnel_id", "session_id",
            "ns", "nr", "host_name", "assigned_tunnel_id",
            "receive_window_size", "vendor_name", "await_peer_sccrq",
        }
        if not isinstance(request, dict) or set(request) - allowed:
            raise RepairError("preparation_failed", "Invalid L2TPv2 request fields")
        method = request.get("method", "SCCRQ")
        if method not in _L2TP_MSG_TYPES:
            raise RepairError("preparation_failed", f"Unsupported L2TPv2 method: {method!r}")
        _port(request.get("port"), 1701)
        _uint16(request.get("tunnel_id"), "tunnel_id", 0)
        _uint16(request.get("session_id"), "session_id", 0)
        _uint16(request.get("ns"), "ns", 0)
        _uint16(request.get("nr"), "nr", 0)
        if request.get("assigned_tunnel_id") is not None:
            _uint16(request["assigned_tunnel_id"], "assigned_tunnel_id", 1)
        if request.get("receive_window_size") is not None:
            _uint16(request["receive_window_size"], "receive_window_size", 4)
        for field in ("host_name", "vendor_name"):
            if request.get(field) is not None:
                val = request[field]
                if not isinstance(val, str) or len(val.encode("utf-8")) > 1017:
                    raise RepairError("preparation_failed", f"{field} must be a string <= 1017 bytes")
        if request.get("await_peer_sccrq") is not None and not isinstance(request["await_peer_sccrq"], bool):
            raise RepairError("preparation_failed", "await_peer_sccrq must be boolean")

    @staticmethod
    def _avp(avp_type: int, value: bytes, *, mandatory: bool = True) -> bytes:
        total_len = 6 + len(value)
        flags_len = (0x8000 if mandatory else 0) | (total_len & 0x03FF)
        return struct.pack(">HHH", flags_len, 0, avp_type) + value

    def encode_request(self, request: dict) -> bytes:
        """Encode a deterministic RFC 2661 L2TPv2 control message."""
        self.validate_request(request)
        method = request.get("method", "SCCRQ")
        msg_code = _L2TP_MSG_TYPES[method]
        avps = bytearray()
        avps.extend(self._avp(0, struct.pack(">H", msg_code)))
        if method in {"SCCRQ", "SCCRP"}:
            avps.extend(self._avp(2, struct.pack(">H", 0x0100)))
            avps.extend(self._avp(3, struct.pack(">I", 3)))
        if request.get("host_name") is not None:
            avps.extend(self._avp(7, request["host_name"].encode("utf-8")))
        if request.get("vendor_name") is not None:
            avps.extend(self._avp(8, request["vendor_name"].encode("utf-8"), mandatory=False))
        if request.get("assigned_tunnel_id") is not None:
            avps.extend(self._avp(9, struct.pack(">H", int(request["assigned_tunnel_id"]))))
        if request.get("receive_window_size") is not None:
            avps.extend(self._avp(10, struct.pack(">H", int(request["receive_window_size"]))))
        total_len = 12 + len(avps)
        header = struct.pack(
            ">HHHHHH",
            0xC802,  # T=1, L=1, S=1, Ver=2
            total_len,
            _uint16(request.get("tunnel_id"), "tunnel_id", 0),
            _uint16(request.get("session_id"), "session_id", 0),
            _uint16(request.get("ns"), "ns", 0),
            _uint16(request.get("nr"), "nr", 0),
        )
        return header + bytes(avps)

    def parse_response(self, raw: bytes, method: str = "SCCRQ"):
        """Parse a raw or tunnel-wrapped L2TPv2 control message reply or empty UDP delivery."""
        from .http import ParsedResponse
        empty_ok = _tunnel_empty_udp_ok(raw, "L2TP_DATAGRAM_DELIVERED")
        if empty_ok is not None:
            return empty_ok
        payload = _unwrap_http_payload(raw)
        if len(payload) < 12 or not (payload[0] & 0x80) or (payload[1] & 0x0F) != 2:
            return None
        tid, sid = struct.unpack_from(">HH", payload, 4)
        summary = f"L2TPv2 tid={tid} sid={sid} bytes={len(payload)}\n".encode("ascii")
        return ParsedResponse(200, {}, summary)


class UdpNetbiosPort137Driver:
    """Bounded RFC 1002 NetBIOS Name Service query encoder and reply parser (UDP port 137)."""

    name = UDP_NETBIOS_PORT137

    def capability_report(self) -> dict:
        """Describe the NetBIOS Name Service over UDP schema and limits."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": "udp-netbios",
            "transport": "udp",
            "default_port": 137,
            "methods": ["QUERY"],
            "ascii_path_only": True,
            "body": False,
            "ports": [80, 137],
            "multi_step": True,
            "raw_tcp": False,
        }

    def validate_request(self, request: dict) -> None:
        """Validate NetBIOS name query fields and bounded lengths."""
        allowed = {
            "method", "path", "host", "port", "name", "name_type",
            "pad_char", "transaction_id", "flags", "extra_payload_hex",
        }
        if not isinstance(request, dict) or set(request) - allowed:
            raise RepairError("preparation_failed", "Invalid NetBIOS NBNS request fields")
        method = request.get("method", "QUERY")
        if method != "QUERY":
            raise RepairError("preparation_failed", f"Unsupported NetBIOS method: {method!r}")
        _port(request.get("port"), 137)
        name = request.get("name", "ROUTER")
        _ascii_bytes(name, "name", max_bytes=15)
        nt = request.get("name_type", 0x00)
        if isinstance(nt, bool) or not isinstance(nt, int) or not 0 <= nt <= 255:
            raise RepairError("preparation_failed", "name_type must be an integer in 0..255")
        pad = request.get("pad_char", " ")
        if not isinstance(pad, str) or len(_ascii_bytes(pad, "pad_char", max_bytes=1)) != 1:
            raise RepairError("preparation_failed", "pad_char must be a single ASCII character")
        _uint16(request.get("transaction_id"), "transaction_id", 0x1337)
        _uint16(request.get("flags"), "flags", 0x0110)
        if request.get("extra_payload_hex") is not None:
            _hex_bytes(request["extra_payload_hex"], "extra_payload_hex", max_bytes=512)

    @staticmethod
    def _encode_nbns_name(name: str, name_type: int, pad_char: str) -> bytes:
        raw_name = name.upper().encode("ascii").ljust(15, pad_char.encode("ascii")) + bytes((name_type,))
        encoded = bytearray([0x20])
        for byte in raw_name:
            encoded.append((byte >> 4) + ord("A"))
            encoded.append((byte & 0x0F) + ord("A"))
        encoded.append(0)
        return bytes(encoded)

    def encode_request(self, request: dict) -> bytes:
        """Encode a deterministic RFC 1002 NBNS UDP query datagram."""
        self.validate_request(request)
        txid = _uint16(request.get("transaction_id"), "transaction_id", 0x1337)
        flags = _uint16(request.get("flags"), "flags", 0x0110)
        header = struct.pack(">HHHHHH", txid, flags, 1, 0, 0, 0)
        qname = self._encode_nbns_name(
            request.get("name", "ROUTER"),
            int(request.get("name_type", 0x00)),
            request.get("pad_char", " "),
        )
        question = qname + struct.pack(">HH", 0x0020, 0x0001)
        extra = (
            _hex_bytes(request["extra_payload_hex"], "extra_payload_hex", max_bytes=512)
            if request.get("extra_payload_hex") is not None
            else b""
        )
        return header + question + extra

    def parse_response(self, raw: bytes, method: str = "QUERY"):
        """Parse a raw or tunnel-wrapped NetBIOS Name Service reply."""
        from .http import ParsedResponse
        payload = _unwrap_http_payload(raw)
        if len(payload) < 12:
            return None
        txid, flags, _qd, an = struct.unpack_from(">HHHH", payload, 0)
        summary = f"NBNS txid=0x{txid:04x} flags=0x{flags:04x} answers={an}\n".encode("ascii")
        return ParsedResponse(200, {}, summary)


UDP_DHCP_PORT67_DRIVER = UdpDhcpPort67Driver()
UDP_L2TP_PORT1701_DRIVER = UdpL2tpPort1701Driver()
UDP_NETBIOS_PORT137_DRIVER = UdpNetbiosPort137Driver()
