"""Unit tests for semantic_response_violation oracle and coverage recovery gates."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware.coverage import CoverageMixin
from repair_tool.firmware.coverage_gates import CoverageGatesMixin
from repair_tool.firmware.http import parse_response
from repair_tool.firmware.http_multi_step import execute_steps, validate_steps
from repair_tool.firmware.plan import validate_plan
from repair_tool.firmware.propose import proposal_prompt
from repair_tool.firmware.protocol import (
    HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
    HTTP_ASCII_SOAP_MULTI_PORT,
)
from repair_tool.firmware.semantic_oracle import (
    SEMANTIC_RESPONSE_VIOLATION,
    evaluate_semantic_violation,
    semantic_repair_guidance,
    semantic_scenario_passed,
    validate_violation_step_fields,
)
from repair_tool.firmware.tests import required_trigger_scenarios, validate_tests
from repair_tool.firmware.verify import replay_plan


class _FakeSessionControl:
    """Minimal fake SessionControl serving canned raw HTTP responses per request."""

    def __init__(self, responses: list[bytes], *, session_dir: Path) -> None:
        self._responses = list(responses)
        self.session = session_dir
        self._index = 0

    def current_target(self) -> dict:
        return {"pid": 100, "sha256": "a" * 64, "lifecycle": "resident-daemon"}

    def target_exits(self) -> list:
        return []

    def deliver(self, request: dict, **_kwargs) -> dict:
        raw = self._responses[self._index]
        self._index += 1
        return {
            "sent": True,
            "bytes": len(raw),
            "sha256": "b" * 64,
            "receive": "eof",
            "protocol": "http-ascii-auth-form-multi-step-port80",
            "http_complete": True,
            "response_hex": raw.hex(),
        }


def test_validate_and_evaluate_semantic_violation_fields() -> None:
    with pytest.raises(RepairError):
        validate_violation_step_fields({"expect": "response", "violation_statuses": [200]})
    with pytest.raises(RepairError):
        validate_violation_step_fields({"expect": "violation_observed"})

    norm = validate_violation_step_fields({
        "expect": "violation_observed",
        "violation_statuses": [200],
        "violation_contains": "model=DCS-5020L",
        "violation_headers_contains": ["Content-Type: text/plain"],
        "safe_statuses": [401, 403],
    })
    assert norm["violation_contains"] == ["model=DCS-5020L"]

    raw_hit = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nmodel=DCS-5020L\n"
    res_hit = evaluate_semantic_violation(raw_hit, parse_response(raw_hit, "GET"), norm)
    assert res_hit["observed"] is True

    raw_blocked = b"HTTP/1.1 401 Unauthorized\r\nContent-Type: text/html\r\n\r\nDenied\n"
    res_safe = evaluate_semantic_violation(raw_blocked, parse_response(raw_blocked, "GET"), norm)
    assert res_safe["observed"] is False


def test_validate_plan_and_execute_steps_semantic_baseline_vs_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from repair_tool.firmware import http_multi_step

    monkeypatch.setattr(http_multi_step.rehost, "observe_exits", lambda *_a, **_kw: [])
    plan = validate_plan({
        "analysis": "Unauthenticated /common/info.cgi discloses model info.",
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "outcome": SEMANTIC_RESPONSE_VIOLATION,
        "requests": [
            {"id": "ctrl", "method": "GET", "path": "/", "expect": "response", "statuses": [200]},
            {
                "id": "leak",
                "method": "GET",
                "path": "/common/info.cgi",
                "expect": "violation_observed",
                "violation_statuses": [200],
                "violation_contains": "model=",
                "safe_statuses": [401, 403],
            },
        ],
        "confirmations": ["leak"],
    })
    assert plan["outcome"] == SEMANTIC_RESPONSE_VIOLATION

    ok_home = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nhome"
    vuln_info = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nmodel=test"
    fixed_info = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 6\r\n\r\ndenied"

    base_ctl = _FakeSessionControl([ok_home, vuln_info], session_dir=tmp_path)
    base_exec = execute_steps(
        base_ctl, plan["requests"],
        protocol=HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80, phase="baseline",
    )
    assert semantic_scenario_passed(base_exec, phase="baseline") is True

    cand_ctl = _FakeSessionControl([ok_home, fixed_info], session_dir=tmp_path)
    cand_exec = execute_steps(
        cand_ctl, plan["requests"],
        protocol=HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80, phase="candidate",
    )
    assert semantic_scenario_passed(cand_exec, phase="candidate") is True
    replay_ctl = _FakeSessionControl([ok_home, fixed_info], session_dir=tmp_path)
    replay = replay_plan(replay_ctl, plan, tmp_path)
    assert replay["outcome"] == SEMANTIC_RESPONSE_VIOLATION
    assert replay["violations"] == []

    unfixed_ctl = _FakeSessionControl([ok_home, vuln_info], session_dir=tmp_path)
    with pytest.raises(RepairError) as exc:
        replay_plan(unfixed_ctl, plan, tmp_path)
    assert getattr(exc.value, "verification_class", None) == "semantic_violation_persisted"


def test_required_trigger_scenarios_and_validate_tests_for_semantic_plan() -> None:
    plan = validate_plan({
        "analysis": "Reflected Location header in seama.cgi.",
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "outcome": SEMANTIC_RESPONSE_VIOLATION,
        "requests": [
            {"id": "ctrl", "method": "POST", "path": "/seama.cgi", "host": "192.168.0.1", "port": 80,
             "form": {"REPORT": "index.php"}, "expect": "response", "statuses": [200, 301]},
            {"id": "xss", "method": "POST", "path": "/seama.cgi", "host": "192.168.0.1", "port": 80,
             "form": {"REPORT": "x"}, "expect": "violation_observed", "violation_headers_contains": "Location:"},
        ],
        "confirmations": ["xss"],
    })
    repro = {"outcome": SEMANTIC_RESPONSE_VIOLATION, "confirmed_ids": ["xss"], "requests": plan["requests"]}
    scenarios = required_trigger_scenarios(repro, plan)
    assert len(scenarios) == 1
    assert scenarios[0]["protocol"] == HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80

    batch = {
        "tests": [
            {
                "id": "reg-1",
                "kind": "regression",
                "expect": "pass",
                "basis": "Control request still responds.",
                "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                "steps": plan["requests"][:1],
                "response": {"statuses": [200, 301], "contains": ""},
            },
            {
                "id": "vuln-1",
                "kind": "vulnerability",
                "expect": "violation_eliminated",
                "basis": "Semantic header injection eliminated.",
                "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                "steps": plan["requests"],
            },
            {
                "id": "ind-1",
                "kind": "independent",
                "expect": "pass",
                "basis": "Normal flow unaffected.",
                "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                "steps": plan["requests"][:1],
                "response": {"statuses": [200, 301], "contains": ""},
            },
        ],
    }
    cleaned = validate_tests(batch, required_trigger_scenarios=scenarios)
    assert len(cleaned) == 3
    assert semantic_repair_guidance({"outcome": SEMANTIC_RESPONSE_VIOLATION}) is not None
    assert validate_steps(plan["requests"], protocol=HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80)[1]["violation_headers_contains"] == ["Location:"]


class _CombinedGates(CoverageGatesMixin, CoverageMixin):
    pass


def test_coverage_gates_recovery_allows_request_chain_and_register_offset() -> None:
    deferred = {
        0x0040DF60: {
            "site": 0x0040DF60,
            "missing": ["request_data_reference", "handler_table_context", "recovered_handler"],
            "entry": {"site": 0x0040DF60},
        }
    }
    assert _CombinedGates._registration_recovery_gate(
        {"op": "data_references", "address": 0x00420F00},
        deferred,
    ) is None
    assert _CombinedGates._registration_recovery_gate(
        {"op": "ascii_search", "text": "soap.cgi"},
        deferred,
    ) is None

    # Producer with register_offset/caller_argument argument feeds marker call_arguments check
    entry = {"site": 0x0040DF60, "callee": "system"}
    answers = [{
        "query": {"op": "call_arguments", "address": 0x0040DF60},
        "answer": {
            "arguments": [
                {
                    "name": "$a0",
                    "kind": "call_output_buffer",
                    "produced_by": {
                        "callee": "sprintf",
                        "arguments": [
                            {"kind": "global_pointer"},
                            {"kind": "register_offset", "register": "$a1"},
                        ],
                    },
                }
            ]
        },
    }]
    fake_session = SimpleNamespace(answers=answers)
    res = _CombinedGates._marker_site_evidence_eligibility(
        entry,
        {"outcome": "command_injection_marker", "request": {"method": "POST", "path": "/soap.cgi?service=x"}},
        fake_session,
        None,
        None,
    )
    assert res["decision"] == "accepted"


def test_proposal_prompt_includes_semantic_wrapper_guidance() -> None:
    loc = {
        "target_sha256": "a" * 64,
        "model_code_sites": [{
            "evidence": "e1",
            "site": 0x00417474,
            "bytes_hex": "00" * 12,
        }],
    }
    sem_fault = {
        "outcome": SEMANTIC_RESPONSE_VIOLATION,
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "request": {"method": "GET", "path": "/common/info.cgi"},
    }
    sem_prompt = proposal_prompt(loc, sem_fault, rounds_left=4)
    assert "Non-crash HTTP semantic violation" in sem_prompt
    assert "inplace_normalization.authorization` are NOT required" in sem_prompt
    assert "causes semantic response violation" in sem_prompt

    crash_fault = {
        "outcome": "fatal_exit",
        "signal": "SIGSEGV",
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "request": {"method": "POST", "path": "/apply.cgi"},
    }
    crash_prompt = proposal_prompt(loc, crash_fault, rounds_left=4)
    assert "Non-crash HTTP semantic violation" not in crash_prompt
    assert "causes SIGSEGV" in crash_prompt
