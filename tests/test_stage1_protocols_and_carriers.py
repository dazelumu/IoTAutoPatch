"""Stage 1 self-acceptance tests: generic protocols, RTSP, SNMPv2c BER, and recursive CarrierPath."""
from __future__ import annotations

import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware.carrier_path import mutate_carrier_path, resolve_carrier_path
from repair_tool.firmware.equivalence_cases import extract_trigger_info, mutate_request_field
from repair_tool.firmware.generic_protocols import (
    HTTP_GENERIC,
    RTSP_ASCII_PORT554,
    UDP_SNMP_V2C_GET_PORT161,
    _ber_int,
    _ber_oid,
    _ber_tlv,
    decode_snmp_response,
)
from repair_tool.firmware.http import http_status, parse_response
from repair_tool.firmware.http_multi_step import validate_steps
from repair_tool.firmware.plan import validate_plan
from repair_tool.firmware.protocol import protocol_driver, protocol_names
from repair_tool.firmware.runtime import capability_report, supports_protocol


def test_stage1_protocols_registered_and_bound_to_all_native_runtimes() -> None:
    names = protocol_names()
    assert HTTP_GENERIC in names
    assert RTSP_ASCII_PORT554 in names
    assert UDP_SNMP_V2C_GET_PORT161 in names
    for rt in ("native-proot-mips32be", "native-proot-mips32le", "native-proot-arm32le"):
        assert supports_protocol(rt, HTTP_GENERIC)
        assert supports_protocol(rt, RTSP_ASCII_PORT554)
        assert supports_protocol(rt, UDP_SNMP_V2C_GET_PORT161)
        assert HTTP_GENERIC in capability_report(rt)["supported_protocols"]


def test_http_generic_wire_encoding_and_safety() -> None:
    drv = protocol_driver(HTTP_GENERIC)
    wire = drv.encode_request({
        "method": "POST",
        "path": "/api/config?k=1",
        "port": 8080,
        "headers": {"X-Custom": "abc"},
        "json_body": {"clientMac": "00:11:22:33:44:55"},
    })
    assert wire.startswith(b"POST /api/config?k=1 HTTP/1.1\r\n")
    assert b"X-Custom: abc\r\n" in wire
    assert b"Content-Type: application/json\r\n" in wire
    assert wire.endswith(b'{"clientMac":"00:11:22:33:44:55"}')
    with pytest.raises(RepairError):
        drv.validate_request({"method": "POST", "path": "/", "headers": {"Content-Length": "5"}})


def test_rtsp_protocol_wire_and_response_parser() -> None:
    drv = protocol_driver(RTSP_ASCII_PORT554)
    wire = drv.encode_request({
        "method": "DESCRIBE",
        "path": "/play1.sdp",
        "host": "127.0.0.1",
        "port": 554,
        "cseq": 2,
        "basic_auth": {"username": "admin", "password": "x:?*"},
    })
    assert b"DESCRIBE rtsp://127.0.0.1:554/play1.sdp RTSP/1.0\r\n" in wire
    assert b"CSeq: 2\r\n" in wire
    assert b"Authorization: Basic " in wire

    raw_resp = b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Length: 5\r\n\r\nhello"
    parsed = drv.parse_response(raw_resp, "DESCRIBE")
    assert parsed is not None
    assert parsed.status == 200
    assert parsed.body == b"hello"
    assert http_status(raw_resp) == 200
    assert parse_response(raw_resp, "DESCRIBE") is not None


def test_snmpv2c_ber_encode_and_decode_varbinds() -> None:
    drv = protocol_driver(UDP_SNMP_V2C_GET_PORT161)
    pkt = drv.encode_request({
        "method": "GET",
        "community": "public",
        "oids": ["1.3.6.1.4.1.171.10.37.37.1"],
        "request_id": 42,
    })
    assert pkt[0] == 0x30
    # Construct synthetic SNMPv2c GetResponse carrying secret string
    vb = _ber_tlv(0x30, _ber_oid("1.3.6.1.4.1.171.10.37.37.1") + _ber_tlv(0x04, b"admin:s3cr3t"))
    pdu = _ber_tlv(0xA2, _ber_int(42) + _ber_int(0) + _ber_int(0) + _ber_tlv(0x30, vb))
    resp = _ber_tlv(0x30, _ber_int(1) + _ber_tlv(0x04, b"public") + pdu)
    decoded = decode_snmp_response(resp)
    assert "1.3.6.1.4.1.171.10.37.37.1 = admin:s3cr3t" in decoded
    http_wrapped = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(resp)).encode() + b"\r\n\r\n" + resp
    parsed = drv.parse_response(http_wrapped, "GET")
    assert parsed is not None and b"admin:s3cr3t" in parsed.body


def test_carrier_path_and_step_validation_for_stage1_protocols() -> None:
    req = {"method": "POST", "path": "/api", "json_body": {"mac": "00:11:22:33:44:55", "target": "A" * 120}}
    node = resolve_carrier_path(req)
    assert node is not None and node.path == ("json_body", "target")
    mutated = mutate_carrier_path(req, node.path, "ok")
    assert mutated is not None and mutated["json_body"]["target"] == "ok"

    plan = validate_plan({
        "analysis": "RTSP unauthenticated SETUP session",
        "protocol": RTSP_ASCII_PORT554,
        "outcome": "semantic_response_violation",
        "requests": [
            {"id": "auth_ok", "method": "OPTIONS", "path": "/play1.sdp", "cseq": 1, "expect": "response", "statuses": [200]},
            {"id": "bypass", "method": "SETUP", "path": "/play1.sdp", "cseq": 2, "session": "1",
             "expect": "violation_observed", "violation_statuses": [200], "safe_statuses": [401, 454]},
        ],
        "confirmations": ["bypass"],
    })
    assert plan["protocol"] == RTSP_ASCII_PORT554

    steps = validate_steps([{"id": "q1", "method": "GET", "oids": ["1.3.6.1.2.1.1.1.0"]}], protocol=UDP_SNMP_V2C_GET_PORT161)
    assert len(steps) == 1

    info = extract_trigger_info(
        {"protocol": HTTP_GENERIC, "outcome": "fatal_exit", "requests": [
            {"id": "t", "method": "POST", "path": "/api", "json_body": {"token": "A" * 160}, "expect": "fatal_exit"}
        ], "confirmations": ["t"]},
    )
    assert info is not None and info.carrier_path == ("json_body", "token")
    m = mutate_request_field(info, value="safe")
    assert m["json_body"]["token"] == "safe"
