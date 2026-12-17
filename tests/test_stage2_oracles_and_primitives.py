"""Stage 2 unit tests: generalized semantic oracles and declarative PatchPrimitives."""
from __future__ import annotations

import json
import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware.evidence import EvidenceLedger
from repair_tool.firmware.generic_protocols import UdpSnmpV2cGetPort161Driver
from repair_tool.firmware.http import parse_response
from repair_tool.firmware.patch_primitives import (
    compile_patch_primitive,
    validate_patch_primitive,
)
from repair_tool.firmware.plan import validate_plan
from repair_tool.firmware.propose import validate_proposal
from repair_tool.firmware.semantic_oracle import (
    AUTH_BOUNDARY_VIOLATION,
    INFO_DISCLOSURE_VIOLATION,
    SEMANTIC_RESPONSE_VIOLATION,
    evaluate_semantic_violation,
    is_semantic_violation_outcome,
    semantic_repair_guidance,
    semantic_scenario_passed,
    validate_violation_step_fields,
)


def _sample_snmp_response() -> bytes:
    """Build a synthetic SNMPv2c GetResponse packet containing a leaked password."""
    def tlv(tag: int, val: bytes) -> bytes:
        return bytes((tag, len(val))) + val

    oid = bytes((0x06, 10, 0x2b, 6, 1, 4, 1, 0x81, 0x2b, 10, 1, 1))
    vb = tlv(0x30, oid + tlv(0x04, b"admin_secret_123"))
    vbl = tlv(0x30, vb)
    pdu = tlv(0xa2, tlv(0x02, b"\x01") + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + vbl)
    return tlv(0x30, tlv(0x02, b"\x01") + tlv(0x04, b"public") + pdu)


def test_auth_boundary_plan_and_safe_statuses_gate() -> None:
    """auth_boundary_violation preserves outcome and candidate rejects non-safe HTTP status."""
    plan = validate_plan({
        "analysis": "Unauthenticated GET returns device secrets without login.",
        "protocol": "http-generic",
        "outcome": AUTH_BOUNDARY_VIOLATION,
        "requests": [
            {
                "id": "ctrl",
                "method": "GET",
                "path": "/",
                "expect": "response",
                "statuses": [200, 401],
            },
            {
                "id": "unauth-leak",
                "method": "GET",
                "path": "/common/info.cgi",
                "expect": "violation_observed",
                "violation_statuses": [200],
                "violation_contains": ["Model="],
                "safe_statuses": [401, 403],
            },
        ],
        "confirmations": ["unauth-leak"],
    })
    assert plan["outcome"] == AUTH_BOUNDARY_VIOLATION
    assert is_semantic_violation_outcome(plan["outcome"]) is True
    guidance = semantic_repair_guidance({"outcome": AUTH_BOUNDARY_VIOLATION})
    assert guidance is not None and guidance["outcome"] == AUTH_BOUNDARY_VIOLATION

    baseline_report = {
        "passed": True,
        "stable_identity": True,
        "results": [
            {"id": "ctrl", "expect": "response", "status": "ok", "http_status": 200},
            {
                "id": "unauth-leak",
                "expect": "violation_observed",
                "status": "ok",
                "http_status": 200,
                "violation_observed": True,
                "safe_statuses": [401, 403],
            },
        ],
    }
    assert semantic_scenario_passed(baseline_report, phase="baseline") is True

    # Candidate returns 401 -> pass
    good_candidate = {
        "passed": True,
        "stable_identity": True,
        "results": [
            {"id": "ctrl", "expect": "response", "status": "ok", "http_status": 200},
            {
                "id": "unauth-leak",
                "expect": "violation_observed",
                "status": "ok",
                "http_status": 401,
                "violation_observed": False,
                "safe_statuses": [401, 403],
            },
        ],
    }
    assert semantic_scenario_passed(good_candidate, phase="candidate") is True

    # Candidate returns 500 or None (crash / broken stub) -> fail safe_statuses gate
    for bad_status in (500, None):
        bad_candidate = {
            "passed": True,
            "stable_identity": True,
            "results": [
                {"id": "ctrl", "expect": "response", "status": "ok", "http_status": 200},
                {
                    "id": "unauth-leak",
                    "expect": "violation_observed",
                    "status": "ok",
                    "http_status": bad_status,
                    "violation_observed": False,
                    "safe_statuses": [401, 403],
                },
            ],
        }
        assert semantic_scenario_passed(bad_candidate, phase="candidate") is False


def test_info_disclosure_violation_regex_and_snmp_body() -> None:
    """violation_regex validates regex syntax and matches HTTP + decoded SNMP varbinds."""
    with pytest.raises(RepairError, match="invalid regex"):
        validate_violation_step_fields({
            "expect": "violation_observed",
            "violation_regex": ["(unclosed"],
        })

    step = validate_violation_step_fields({
        "expect": "violation_observed",
        "violation_statuses": [200],
        "violation_regex": r"admin_[a-z]+_\d+",
    })
    assert step["violation_regex"] == [r"admin_[a-z]+_\d+"]

    raw_http = b"HTTP/1.1 200 OK\r\nContent-Length: 26\r\n\r\npass=admin_secret_123&ok=1"
    parsed_http = parse_response(raw_http, "GET")
    ev_http = evaluate_semantic_violation(raw_http, parsed_http, step)
    assert ev_http["observed"] is True
    assert ev_http["matched_regex"] == [r"admin_[a-z]+_\d+"]

    raw_snmp = _sample_snmp_response()
    parsed_snmp = UdpSnmpV2cGetPort161Driver().parse_response(raw_snmp, "GET")
    ev_snmp = evaluate_semantic_violation(raw_snmp, parsed_snmp, step)
    assert ev_snmp["observed"] is True
    assert parsed_snmp.status == 200

    plan = validate_plan({
        "analysis": "SNMP GET leaks credential value",
        "protocol": "udp-snmp-v2c-get-port161",
        "outcome": INFO_DISCLOSURE_VIOLATION,
        "requests": [
            {"id": "ctrl", "method": "GET", "oids": ["1.3.6.1.2.1.1.1.0"], "expect": "response", "statuses": [200]},
            {
                "id": "leak",
                "method": "GET",
                "oids": ["1.3.6.1.4.1.171.10.1.1"],
                "expect": "violation_observed",
                "violation_regex": r"admin_secret_\d+",
            },
        ],
        "confirmations": ["leak"],
    })
    assert plan["outcome"] == INFO_DISCLOSURE_VIOLATION
    assert is_semantic_violation_outcome(SEMANTIC_RESPONSE_VIOLATION) is True


def test_patch_primitives_compile_and_propose_validation(tmp_path) -> None:
    """All 5 PatchPrimitives compile to valid freestanding C and integrate with validate_proposal."""
    specs = [
        {"kind": "bounds_guard", "arg_index": 1, "max_len": 128},
        {"kind": "charset_guard", "arg_index": 0, "blocked_chars": ";|&"},
        {"kind": "bounded_copy", "arg_index": 1, "max_len": 64},
        {"kind": "auth_gate", "arg_index": 2},
        {"kind": "const_return", "allow": False},
    ]
    for spec in specs:
        norm = validate_patch_primitive(spec)
        compiled = compile_patch_primitive(norm)
        assert "int repair_entry(" in compiled["source"]
        assert set(compiled["contract"]) == {"abi", "bounds", "preserve", "invalid"}

    with pytest.raises(RepairError):
        validate_patch_primitive({"kind": "unknown_kind"})

    target_file = tmp_path / "target.bin"
    target_file.write_bytes(b"\x7fELF")
    ledger = EvidenceLedger(tmp_path / "ledger", target_file)
    e1 = ledger.add(
        "model_code_site",
        {
            "site": 0x00401200,
            "site_hex": "0x00401200",
            "bytes_hex": "0c10050000000000",
            "callee": "strcpy",
        },
    )
    ledger.add(
        "patch_site_probe",
        {
            "site": 0x00401200,
            "site_hex": "0x00401200",
            "outcome": "hit",
        },
    )
    proposal = validate_proposal(
        {
            "edits": [
                {
                    "site": 0x00401200,
                    "expected_hex": "0c10050000000000",
                    "evidence": [e1],
                    "mode": "wrapper",
                    "primitive": {"kind": "bounds_guard", "arg_index": 1, "max_len": 96},
                }
            ]
        },
        ledger,
        require_runtime_hit=True,
    )
    edit = proposal["edits"][0]
    assert "n < 96" in edit["source"]
    assert edit["primitive"]["kind"] == "bounds_guard"
    assert edit["contract"]["abi"]
