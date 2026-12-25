from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import MethodType, SimpleNamespace

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.equivalence import (
    compare_normal_responses,
    equivalence_evidence_from_run,
    extract_response_signature,
    extract_trigger_info,
    generate_equivalence_cases,
    minimize_trigger_request,
    run_bounded_mutation,
    run_equivalence_validation,
)
from repair_tool.firmware.loop import FirmwareWorkflow
from repair_tool.firmware.protocol import (
    HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
    HTTP_ASCII_GET_HEAD_PORT80,
    HTTP_ASCII_HNAP_SOAPACTION_PORT80,
)
from repair_tool.firmware.verify import redeploy_and_verify, verify_candidate


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _http_resp(status: int = 200, body: bytes = b"ok", headers: dict[str, str] | None = None) -> bytes:
    hdrs = {"Content-Type": "text/html", "Content-Length": str(len(body))}
    if headers:
        hdrs.update(headers)
    head = f"HTTP/1.1 {status} OK\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("latin-1") + body


class _FakeSessionControl:
    def __init__(self, tmp_path: Path, baseline_bytes: bytes, candidate_bytes: bytes, responder):
        self.session = tmp_path / "session"
        self.rootfs = self.session / "rootfs"
        self.rootfs.mkdir(parents=True, exist_ok=True)
        self.target_rel = "bin/httpd"
        (self.rootfs / "bin").mkdir(parents=True, exist_ok=True)
        self.baseline_bytes = baseline_bytes
        self.candidate_bytes = candidate_bytes
        self.current_bytes = candidate_bytes
        (self.rootfs / self.target_rel).write_bytes(self.current_bytes)
        self.pid = 100
        self.exits: list[dict] = []
        self.responder = responder
        self.restart_count = 0
        self.corrupt_on_restart = False
        self.timeout = 2.0

    def current_target(self) -> dict:
        return {"pid": self.pid, "sha256": _sha(self.current_bytes)}

    def target_sha(self) -> str:
        return _sha(self.current_bytes)

    def target_exits(self) -> list[dict]:
        return list(self.exits)

    def restart(self, transaction: str | None = None) -> dict:
        self.restart_count += 1
        self.pid += 1
        if self.corrupt_on_restart:
            self.current_bytes = b"CORRUPTED"
        else:
            self.current_bytes = (self.rootfs / self.target_rel).read_bytes()
        return self.current_target()

    def replace(self, rel_path: str, data: bytes, transaction: str | None = None) -> dict:
        target = self.rootfs / rel_path
        target.write_bytes(data)
        self.current_bytes = data
        self.pid += 1
        return self.current_target()

    def replace_target(self, source_path: Path, transaction: str | None = None,
                       target_rel: str | None = None) -> dict:
        data = Path(source_path).read_bytes()
        return self.replace(target_rel or self.target_rel, data, transaction=transaction)

    def deliver(self, request: dict, protocol: str | None = None, **_kwargs) -> dict:
        is_baseline = self.current_bytes == self.baseline_bytes
        raw_resp, crashed = self.responder(request, is_baseline=is_baseline)
        if crashed:
            self.exits.append({
                "pid": self.pid,
                "sha256": _sha(self.current_bytes),
                "signal_name": "SIGSEGV",
                "intentional": False,
            })
        return {
            "bytes": len(raw_resp),
            "sha256": _sha(raw_resp),
            "receive": "eof" if raw_resp else "empty",
            "response_hex": raw_resp.hex(),
        }


def test_generate_equivalence_cases_complete_and_incomplete():
    hnap_plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {
                "id": "poc",
                "method": "POST",
                "path": "/HNAP1/",
                "soap_action": '"http://purenetworks.com/HNAP1/SetWanSettings"',
                "body": "<SetWanSettings><Primary>" + ("A" * 200) + "</Primary><Secondary>1.1.1.1</Secondary></SetWanSettings>",
                "expect": "fatal_exit",
            }
        ],
    }

    complete = generate_equivalence_cases(
        hnap_plan,
        capacity=32,
        capacity_status="established",
        sibling_fields=["Secondary"],
    )
    assert complete["evidence_complete"] is True
    assert complete["uncovered_classes"] == []
    attack_classes = {c["equivalence_class"] for c in complete["attack"]}
    assert "boundary:c_minus_1" in attack_classes
    assert "boundary:c_10x" in attack_classes
    assert "content:nul_byte" in attack_classes
    assert "encoding:double_url_encoded" in attack_classes
    assert "sibling:Secondary" in attack_classes
    normal_classes = {c["equivalence_class"] for c in complete["normal"]}
    assert {"normal:truncated", "normal:max_valid", "normal:empty", "normal:omitted"} <= normal_classes

    incomplete = generate_equivalence_cases(
        hnap_plan,
        capacity=None,
        capacity_status="not_established",
        sibling_fields=[],
    )
    assert incomplete["evidence_complete"] is False
    assert "boundary_length" in incomplete["uncovered_classes"]
    assert "sibling_migration" in incomplete["uncovered_classes"]
    assert "capacity_not_established" in incomplete["missing_reasons"]
    assert "argument_flow_empty" in incomplete["missing_reasons"]


def test_differential_denoising_tolerates_dynamic_tokens_and_catches_regressions():
    base_samples = [
        extract_response_signature(_http_resp(200, b"X" * 1000, {"Set-Cookie": "sid=sid=aaa111; Path=/; HttpOnly", "Date": "Mon"})),
        extract_response_signature(_http_resp(200, b"X" * 1020, {"Set-Cookie": "sid=sid=bbb222; Path=/; HttpOnly", "Date": "Tue"})),
        extract_response_signature(_http_resp(200, b"X" * 1010, {"Set-Cookie": "sid=sid=ccc333; Path=/; HttpOnly", "Date": "Wed"})),
    ]
    ok_cand = extract_response_signature(_http_resp(200, b"Y" * 1080, {"Set-Cookie": "sid=sid=zzz999; Path=/; HttpOnly", "Date": "Thu"}))
    assert compare_normal_responses(base_samples, ok_cand, length_tolerance=0.10)["passed"] is True

    bad_len = extract_response_signature(_http_resp(200, b"Y" * 1500, {"Set-Cookie": "sid=sid=sid=zzz999; Path=/; HttpOnly"}))
    res_len = compare_normal_responses(base_samples, bad_len, length_tolerance=0.10)
    assert res_len["passed"] is False
    assert res_len["reason"] == "body_length_out_of_tolerance"

    bad_cookie = extract_response_signature(_http_resp(200, b"Y" * 1010, {"Set-Cookie": "sid=sid=sid=zzz999; Path=/"}))
    res_cookie = compare_normal_responses(base_samples, bad_cookie, length_tolerance=0.10)
    assert res_cookie["passed"] is False
    assert res_cookie["reason"] == "cookie_attribute_mismatch"

    bad_status = extract_response_signature(_http_resp(500, b"Y" * 1010, {"Set-Cookie": "sid=sid=sid=zzz999; Path=/; HttpOnly"}))
    res_status = compare_normal_responses(base_samples, bad_status, length_tolerance=0.10)
    assert res_status["passed"] is False
    assert res_status["reason"] == "status_mismatch"


def test_bounded_mutation_triage_equivalence_and_regression(tmp_path: Path):
    baseline_path = tmp_path / "baseline.bin"
    baseline_bytes = b"BASELINE"
    candidate_bytes = b"CANDIDATE"
    baseline_path.write_bytes(baseline_bytes)

    plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "requests": [{"id": "poc", "method": "GET", "path": "/goform/set?dns=" + ("A" * 100), "expect": "fatal_exit"}],
        "confirmations": ["poc"],
    }
    bundle = generate_equivalence_cases(plan, capacity=16, capacity_status="established", sibling_fields=["alt_dns"])

    def eq_fail_responder(request: dict, *, is_baseline: bool):
        path = request.get("path", "")
        if "alt_dns=" in path or len(path) > 30:
            return _http_resp(500, b""), True
        return _http_resp(200, b"ok"), False

    ctrl = _FakeSessionControl(tmp_path, baseline_bytes, candidate_bytes, eq_fail_responder)
    with pytest.raises(RepairError) as exc_info:
        run_bounded_mutation(
            ctrl,
            plan=plan,
            equivalence_bundle=bundle,
            attack_results=[],
            logs=tmp_path / "logs-eq",
            baseline=baseline_path,
            target_rel="bin/httpd",
            max_requests=20,
            batch_size=5,
            exit_timeout=0.01,
            sibling_fields=["alt_dns"],
            seed=42,
        )
    assert getattr(exc_info.value, "verification_class", None) == "validation_failed_equivalence"
    assert (tmp_path / "logs-eq" / "archived-mutations.json").is_file()

    def reg_fail_responder(request: dict, *, is_baseline: bool):
        if is_baseline:
            return _http_resp(200, b"ok"), False
        return _http_resp(500, b""), True

    ctrl2 = _FakeSessionControl(tmp_path / "reg", baseline_bytes, candidate_bytes, reg_fail_responder)
    with pytest.raises(RepairError) as exc_info2:
        run_bounded_mutation(
            ctrl2,
            plan=plan,
            equivalence_bundle=bundle,
            attack_results=[],
            logs=tmp_path / "logs-reg",
            baseline=baseline_path,
            target_rel="bin/httpd",
            max_requests=10,
            batch_size=5,
            exit_timeout=0.01,
            seed=7,
        )
    assert getattr(exc_info2.value, "verification_class", None) == "validation_failed_regression"


def test_bounded_mutation_batch_restart_sha_check_and_incomplete(tmp_path: Path):
    baseline_path = tmp_path / "baseline.bin"
    candidate_path = tmp_path / "candidate.bin"
    baseline_bytes = b"BASELINE"
    candidate_bytes = b"CANDIDATE"
    baseline_path.write_bytes(baseline_bytes)
    candidate_path.write_bytes(candidate_bytes)

    plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "requests": [{"id": "poc", "method": "GET", "path": "/goform/set?dns=" + ("A" * 80), "expect": "fatal_exit"}],
        "confirmations": ["poc"],
    }

    def healthy_responder(request: dict, *, is_baseline: bool):
        return _http_resp(200, b"healthy-response"), False

    ctrl = _FakeSessionControl(tmp_path / "corrupt", baseline_bytes, candidate_bytes, healthy_responder)
    ctrl.corrupt_on_restart = True
    bundle = generate_equivalence_cases(plan, capacity=16, capacity_status="established", sibling_fields=["alt_dns"])
    with pytest.raises(RepairError) as exc_info:
        run_bounded_mutation(
            ctrl,
            plan=plan,
            equivalence_bundle=bundle,
            attack_results=[],
            logs=tmp_path / "logs-corrupt",
            max_requests=10,
            batch_size=3,
            exit_timeout=0.01,
            seed=1,
        )
    assert exc_info.value.status == "infrastructure_failed"

    ctrl_ok = _FakeSessionControl(tmp_path / "inc", baseline_bytes, candidate_bytes, healthy_responder)
    incomplete = run_equivalence_validation(
        ctrl_ok,
        plan=plan,
        logs=tmp_path / "logs-inc",
        capacity=None,
        capacity_status="not_established",
        sibling_fields=[],
        baseline=baseline_path,
        candidate=candidate_path,
        target_rel="bin/httpd",
        exit_timeout=0.01,
        mutation_max_requests=5,
    )
    assert incomplete["status"] == "skipped_incomplete_evidence"
    assert "capacity_not_established" in incomplete["missing_reasons"]


def test_verify_candidate_and_loop_triage_integration(tmp_path: Path):
    baseline_path = tmp_path / "baseline.bin"
    candidate_path = tmp_path / "candidate.bin"
    baseline_bytes = b"BASELINE"
    candidate_bytes = b"CANDIDATE"
    baseline_path.write_bytes(baseline_bytes)
    candidate_path.write_bytes(candidate_bytes)

    def ok_responder(request: dict, *, is_baseline: bool):
        return _http_resp(200, b"steady-body"), False

    ctrl = _FakeSessionControl(tmp_path / "vc", baseline_bytes, candidate_bytes, ok_responder)
    plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "requests": [{"id": "poc", "method": "GET", "path": "/ping?host=" + ("A" * 40), "expect": "fatal_exit"}],
        "confirmations": ["poc"],
    }
    checks = [{"id": "chk", "request": {"method": "GET", "path": "/health"}, "statuses": [200]}]
    tests = [{"id": "t1", "kind": "functional", "expect": "pass", "protocol": HTTP_ASCII_GET_HEAD_PORT80,
              "request": {"method": "GET", "path": "/health"}, "response": {"statuses": [200]}}]

    def deliver_with_health(request: dict, protocol: str | None = None, **_kwargs):
        if request.get("path") == "/health":
            resp = _http_resp(200, b"ok")
            return {"bytes": len(resp), "sha256": _sha(resp), "receive": "eof", "response_hex": resp.hex()}
        return _FakeSessionControl.deliver(ctrl, request, protocol=protocol)

    ctrl.deliver = deliver_with_health
    result = verify_candidate(
        ctrl,
        checks=checks,
        plan=plan,
        tests=tests,
        logs=tmp_path / "vc-logs",
        exit_timeout=0.05,
        equivalence_evidence={
            "capacity": 16,
            "capacity_status": "established",
            "sibling_fields": ["alt_host"],
            "mutation_max_requests": 4,
            "mutation_batch_size": 2,
            "baseline_repeats": 2,
        },
        baseline=baseline_path,
        candidate=candidate_path,
        target_rel="bin/httpd",
    )
    assert result["equivalence"]["status"] == "passed"
    assert result["equivalence"]["mutation"]["executed"] == 4


def test_compare_normal_responses_uses_consensus_across_baseline_samples():
    sample = lambda cookie: extract_response_signature(
        _http_resp(200, b"Z" * 100, {"Set-Cookie": f"sid={cookie}; Path=/; HttpOnly"}))
    baseline = [sample("{{SECRET_a}}"), sample("{{SECRET_b}}"), sample("{{SECRET_c}}")]
    # A flaky first sample with a missing HttpOnly must not poison the verdict.
    baseline[0] = extract_response_signature(
        _http_resp(200, b"Z" * 100, {"Set-Cookie": "sid={{SECRET_a}}; Path=/"}))
    cand = sample("{{SECRET_d}}")
    assert compare_normal_responses(baseline, cand)["passed"] is True
    # Candidate differs from every baseline sample (e.g. lost Path) -> reject.
    bad = extract_response_signature(
        _http_resp(200, b"Z" * 100, {"Set-Cookie": "sid={{SECRET_d}}; Domain=example.com"}))
    assert compare_normal_responses(baseline, bad)["passed"] is False


def test_minimize_trigger_request_removes_interior_bytes(tmp_path: Path):
    info = extract_trigger_info({
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "requests": [{"id": "poc", "method": "GET",
                      "path": "/goform/set?dns=" + ("A" * 40), "expect": "fatal_exit"}],
        "confirmations": ["poc"],
    })
    # Crash only when the payload carries the exact token "NUL%00" in the middle.
    def responder(request: dict, *, is_baseline: bool):
        value = request["path"].split("dns=", 1)[1]
        crashed = "NUL%2500" in value
        return _http_resp(500 if crashed else 200, b""), crashed

    ctrl = _FakeSessionControl(tmp_path, b"B", b"C", responder)
    payload = "A" * 20 + "NUL%00" + "B" * 20
    min_val, min_case = minimize_trigger_request(
        ctrl, info, "dns", payload,
        expected_sha=ctrl.target_sha(), exit_timeout=0.01,
    )
    assert "NUL%00" in min_val
    assert len(min_val) < len(payload)
    assert min_case["trigger_request"]["path"].endswith("dns=" + min_val.replace("%", "%25"))


def test_collect_equivalence_evidence_falls_back_to_capacity_claim_and_ledger():
    class _Ledger:
        entries = [
            {"query": {"op": "argument_flow", "field": "SOAPAction"}, "answer": {}},
            {"query": {"op": "argument_flow", "field": "SOAPAction"}, "answer": {}},
            {"query": {"op": "request_source_dataflow", "field": "PrimaryDNS"}, "answer": {}},
            {"query": {"op": "disassemble", "address": "0x400000"}, "answer": {}},
        ]

    wf = SimpleNamespace(ledger_for_target=lambda: _Ledger())
    wf._argument_flow_sibling_fields = MethodType(
        FirmwareWorkflow._argument_flow_sibling_fields, wf)
    built = {"record": {"edits": [{"capacity_claim": {"safe_write_limit": 63}}]}}
    evidence = FirmwareWorkflow._collect_equivalence_evidence(
        wf, built, {"equivalence_validation": {"enabled": True}})
    assert evidence["capacity"] == 63
    assert evidence["capacity_status"] == "established"
    assert evidence["sibling_fields"] == ["SOAPAction", "PrimaryDNS"]

    assert FirmwareWorkflow._collect_equivalence_evidence(
        wf, built, {"equivalence_validation": {"enabled": False}}) is None

    # No config and no capacity_claim: fall back to the statically recovered
    # stack-frame capacity of the patched site from the ledger.
    class _StaticLedger:
        entries = [
            {"kind": "model_query",
             "query": {"op": "call_arguments", "address": "0x404154"},
             "status": "answered",
             "answer": {"arguments": [{
                 "register": 4,
                 "kind": "register_offset",
                 "offset": 116,
                 "capacity": {"decision": "destination_stack_frame_established",
                              "bytes": 84412, "frame_size": 84568},
             }]}},
            {"kind": "model_query",
             "query": {"op": "call_arguments", "address": "0x40413c"},
             "status": "answered",
             "answer": {"arguments": [{
                 "capacity": {"decision": "destination_stack_frame_established",
                              "bytes": 716}}]}},
        ]

    wf_static = SimpleNamespace(ledger_for_target=lambda: _StaticLedger())
    wf_static._argument_flow_sibling_fields = MethodType(
        FirmwareWorkflow._argument_flow_sibling_fields, wf_static)
    wf_static._call_arguments_frame_capacity = MethodType(
        FirmwareWorkflow._call_arguments_frame_capacity, wf_static)
    wf_static._static_destination_capacity = MethodType(
        FirmwareWorkflow._static_destination_capacity, wf_static)
    wf_static.localization = {"selected_sites": [{"site": 0x404154}]}
    evidence = FirmwareWorkflow._collect_equivalence_evidence(
        wf_static, {"record": {"edits": []}},
        {"equivalence_validation": {"enabled": True}})
    assert evidence["capacity"] == 84412
    assert evidence["capacity_status"] == "established_static"


def test_unextractable_trigger_field_is_incomplete_not_crash(tmp_path: Path):
    """Path-length triggers (no query/form/XML field) cannot be mutated
    field-wise.  The stage must report the gap and let the candidate pass:
    it has already cleared fixed checks, replay and generated tests."""
    plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "requests": [{"id": "poc", "method": "GET",
                      "path": "/" + "A" * 205 + ".gif", "expect": "fatal_exit"}],
        "confirmations": ["poc"],
    }
    ctrl = _FakeSessionControl(
        tmp_path, b"BASE", b"CAND",
        lambda request, *, is_baseline: (_http_resp(200, b"ok"), False))
    report = run_equivalence_validation(
        ctrl, plan=plan, logs=tmp_path / "logs",
        capacity=64, capacity_status="established", sibling_fields=["alt"],
        baseline=tmp_path / "b.bin", candidate=tmp_path / "c.bin",
        target_rel="bin/httpd", exit_timeout=0.01, mutation_max_requests=2,
    )
    assert report["status"] == "skipped_incomplete_evidence"
    assert "trigger_field_not_extracted" in report["missing_reasons"]
    report = json.loads((tmp_path / "logs" / "equivalence-report.json").read_text())
    assert report["status"] == "skipped_incomplete_evidence"
    assert report["mutation"]["executed"] == 0


def test_unknown_capacity_skips_boundary_but_keeps_content_cases(tmp_path: Path):
    """A candidate without a capacity oracle must still be exercised by the
    content / encoding / sibling variants; only the c-dependent boundary
    cases are reported as uncovered, and the candidate is not rejected."""
    plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "requests": [{"id": "poc", "method": "GET",
                      "path": "/goform/set?dns=" + ("A" * 4000),
                      "expect": "fatal_exit"}],
        "confirmations": ["poc"],
    }
    ctrl = _FakeSessionControl(
        tmp_path, b"BASE", b"CAND",
        lambda request, *, is_baseline: (_http_resp(200, b"ok"), False))
    (tmp_path / "b.bin").write_bytes(b"BASE")
    (tmp_path / "c.bin").write_bytes(b"CAND")
    report = run_equivalence_validation(
        ctrl, plan=plan, logs=tmp_path / "logs",
        capacity=None, capacity_status="not_established", sibling_fields=["alt"],
        baseline=tmp_path / "b.bin", candidate=tmp_path / "c.bin",
        target_rel="bin/httpd", exit_timeout=0.01, mutation_max_requests=2,
    )
    assert report["status"] == "skipped_incomplete_evidence"
    assert "capacity_not_established" in report["missing_reasons"]
    assert "boundary_length" in report["uncovered_classes"]
    # Content and encoding variants do not need c and must still have run.
    assert report["attack_count"] >= 8
    assert report["mutation"]["executed"] >= 1


def test_soap_action_header_trigger_preserves_prefix_and_filters_unsafe_variants():
    """GO-RT-AC750 shape: the trigger lives in the SOAPAction header suffix.

    Variants must keep the ``http://purenetworks.com/HNAP1/`` prefix so the
    firmware still dispatches to the handler, and header-illegal payloads
    (NUL, non-ASCII) are reported as inapplicable instead of being sent.
    """
    plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [{
            "id": "poc", "method": "POST", "path": "/HNAP1",
            "soap_action": {"prefix": "http://purenetworks.com/HNAP1/GetDeviceSettings/",
                            "text": "A", "count": 4000},
            "xml_body": "<soap:Envelope/>",
            "expect": "fatal_exit",
        }],
        "confirmations": ["poc"],
    }
    bundle = generate_equivalence_cases(plan, capacity=48, capacity_status="established",
                                       sibling_fields=[])
    info = bundle["trigger_info"]
    assert info.field_kind == "soap_action"
    assert info.value_prefix == "http://purenetworks.com/HNAP1/GetDeviceSettings/"
    assert info.original_value == "A" * 4000
    by_class = {c["equivalence_class"]: c for c in bundle["attack"]}
    assert by_class["boundary:c_10x"]["trigger_request"]["soap_action"] == (
        info.value_prefix + "A" * 480)
    assert "content:nul_byte" in bundle["inapplicable_classes"]
    assert "content:utf8_multi" in bundle["inapplicable_classes"]
    assert "content:nul_byte" not in by_class
    omitted = next(c for c in bundle["normal"] if c["id"] == "eq-normal-omitted")
    assert "soap_action" not in omitted["trigger_request"]


def test_normal_case_where_baseline_faults_is_not_a_regression(tmp_path: Path):
    """GO-RT-AC750: the baseline dies on any SOAPAction suffix, so a normal
    case (truncated suffix) has no valid baseline answer.  The fixed
    candidate answering 200 must be reported as an unusable oracle, not as
    a regression."""
    baseline_path = tmp_path / "b.bin"
    candidate_path = tmp_path / "c.bin"
    baseline_path.write_bytes(b"BASE")
    candidate_path.write_bytes(b"CAND")
    plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [{"id": "poc", "method": "POST", "path": "/HNAP1",
                      "soap_action": "http://x/HNAP1/Act/" + "A" * 4000,
                      "xml_body": "<e/>", "expect": "fatal_exit"}],
        "confirmations": ["poc"],
    }

    def responder(request: dict, *, is_baseline: bool):
        if is_baseline:
            return b"", False            # baseline: no answer at all
        return _http_resp(200, b"fixed"), False

    ctrl = _FakeSessionControl(tmp_path, b"BASE", b"CAND", responder)
    report = run_equivalence_validation(
        ctrl, plan=plan, logs=tmp_path / "logs",
        capacity=48, capacity_status="established", sibling_fields=["alt"],
        baseline=baseline_path, candidate=candidate_path,
        target_rel="bin/httpd", exit_timeout=0.01, mutation_max_requests=2,
        baseline_repeats=1,
    )
    reasons = {item["id"]: item.get("reason") for item in report["normal_results"]}
    assert reasons["eq-normal-truncated"] == "baseline_faults_on_normal_case"
    assert reasons["eq-normal-max-valid"] == "baseline_faults_on_normal_case"


def test_extract_and_mutate_xml_body_tag_name_form_dict_and_path():
    # 1. xml_body carrier (DCS-960L Login Action)
    xml_body_plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [{
            "id": "poc",
            "method": "POST",
            "path": "/HNAP1/",
            "soap_action": "http://purenetworks.com/HNAP1/Login",
            "xml_body": "<soap:Envelope><soap:Body><Login><Action>" + ("A" * 200) + "</Action></Login></soap:Body></soap:Envelope>",
            "expect": "fatal_exit",
        }],
        "confirmations": ["poc"],
    }
    info_xml = extract_trigger_info(xml_body_plan)
    assert info_xml is not None
    assert info_xml.field_kind == "xml"
    assert info_xml.body_key == "xml_body"
    assert info_xml.field_name == "Action"

    # 2. xml_tag_name carrier (DCS-960L soap:Body child element name)
    tag_name = "T" + ("B" * 99)
    xml_tag_plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [{
            "id": "poc",
            "method": "POST",
            "path": "/HNAP1/",
            "soap_action": "http://purenetworks.com/HNAP1/Login",
            "xml_body": f"<soap:Envelope><soap:Body><{tag_name}/></soap:Body></soap:Envelope>",
            "expect": "fatal_exit",
        }],
        "confirmations": ["poc"],
    }
    tag_bundle = generate_equivalence_cases(xml_tag_plan, capacity=64, capacity_status="established")
    assert tag_bundle["trigger_info"].field_kind == "xml_tag_name"
    assert tag_bundle["trigger_info"].field_name == tag_name
    c_10x = next(c for c in tag_bundle["attack"] if c["equivalence_class"] == "boundary:c_10x")
    assert ("T" + ("A" * 639)) in c_10x["trigger_request"]["xml_body"] or ("A" * 640) in c_10x["trigger_request"]["xml_body"]
    assert "encoding:url_encoded" in tag_bundle["inapplicable_classes"]

    # 3. Multi-step form_dict carrier (DIR-825 command injection / status pollution)
    form_plan = {
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "outcome": "command_injection_marker",
        "marker": "/Q",
        "requests": [
            {"id": "home", "method": "GET", "path": "/"},
            {
                "id": "trigger",
                "method": "POST",
                "path": "/apply.cgi",
                "form": {"wps_pin": "';>/Q ;#", "html_response_page": {"capture": "page"}},
                "expect": "marker_created",
            },
        ],
        "confirmations": ["trigger"],
    }
    form_bundle = generate_equivalence_cases(form_plan, capacity=None, capacity_status="not_established", sibling_fields=["alt_pin"])
    assert form_bundle["trigger_info"].field_kind == "form_dict"
    assert form_bundle["trigger_info"].field_name == "wps_pin"
    assert form_bundle["evidence_complete"] is True
    eq_classes = {c["equivalence_class"] for c in form_bundle["attack"]}
    assert {"cmd_injection:cmd_semicolon", "cmd_injection:cmd_pipe", "cmd_injection:cmd_subshell", "sibling:alt_pin"} <= eq_classes
    normal_classes = {c["equivalence_class"] for c in form_bundle["normal"]}
    assert "normal:cmd_benign" in normal_classes
    for case in form_bundle["attack"]:
        assert case["steps"][-1]["form"]["html_response_page"] == {"capture": "page"}

    # 4. Explicit PATH trigger
    path_plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [{"id": "poc", "method": "GET", "path": "/" + ("A" * 120) + ".gif", "expect": "fatal_exit"}],
        "confirmations": ["poc"],
    }
    path_bundle = generate_equivalence_cases(path_plan, capacity=64, capacity_status="established", trigger_field="PATH")
    assert path_bundle["trigger_info"].field_kind == "path_segment"
    assert any(c["trigger_request"]["path"].endswith(".gif") for c in path_bundle["attack"])


def test_deterministic_attack_failure_triage_and_baseline_crash_recovery(tmp_path: Path):
    bpath = tmp_path / "b.bin"
    cpath = tmp_path / "c.bin"
    bpath.write_bytes(b"BASE")
    cpath.write_bytes(b"CAND")
    plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [{"id": "poc", "method": "GET", "path": "/set?x=" + ("A" * 60), "expect": "fatal_exit"}],
        "confirmations": ["poc"],
    }

    # Candidate still crashes on c_2x, and baseline also crashes -> validation_failed_equivalence
    def eq_crash(request: dict, *, is_baseline: bool):
        if len(request.get("path", "")) > 40:
            return _http_resp(500, b""), True
        return _http_resp(200, b"ok"), False

    ctrl = _FakeSessionControl(tmp_path / "eq", b"BASE", b"CAND", eq_crash)
    with pytest.raises(RepairError) as exc_info:
        run_equivalence_validation(
            ctrl, plan=plan, logs=tmp_path / "logs-eq",
            capacity=16, capacity_status="established", sibling_fields=["alt"],
            baseline=bpath, candidate=cpath, target_rel="bin/httpd",
            exit_timeout=0.01, mutation_max_requests=4,
        )
    assert getattr(exc_info.value, "verification_class", None) == "validation_failed_equivalence"
    assert (tmp_path / "logs-eq" / "archived-attacks.json").is_file()

    # Normal baseline crashes on first normal probe: must restart baseline for subsequent repeats.
    def baseline_flaky(request: dict, *, is_baseline: bool):
        if is_baseline and "a" * 16 in request.get("path", ""):
            return b"", True
        return _http_resp(200, b"normal-ok"), False

    ctrl2 = _FakeSessionControl(tmp_path / "rec", b"BASE", b"CAND", baseline_flaky)
    restarts_before = ctrl2.restart_count
    report = run_equivalence_validation(
        ctrl2, plan=plan, logs=tmp_path / "logs-rec",
        capacity=16, capacity_status="established", sibling_fields=["alt"],
        baseline=bpath, candidate=cpath, target_rel="bin/httpd",
        exit_timeout=0.01, mutation_max_requests=2, baseline_repeats=2,
    )
    assert report["status"] == "passed"
    assert report["trigger_carrier"] == "query"
    assert ctrl2.restart_count > restarts_before + 2


def test_equivalence_evidence_from_run_and_redeploy_forwarding(tmp_path: Path):
    run_root = tmp_path / "run"
    (run_root / "evidence").mkdir(parents=True)
    (run_root / "evidence" / "evidence-ledger.json").write_text(json.dumps({
        "entries": [
            {"kind": "model_query", "status": "answered", "query": {"op": "argument_flow", "address": "0x401000", "field": "AltField"}, "answer": {}},
        ]
    }), encoding="utf-8")
    ev = equivalence_evidence_from_run(
        run_root,
        {"equivalence_validation": {"enabled": True}},
        {"edits": [{"site": "0x401000", "capacity_claim": {"safe_write_limit": 48}}]},
    )
    assert ev is not None
    assert ev["capacity"] == 48
    assert ev["capacity_status"] == "established"
    assert ev["sibling_fields"] == ["AltField"]
    assert equivalence_evidence_from_run(run_root, {"equivalence_validation": {"enabled": False}}, {}) is None

    # redeploy_and_verify forwards equivalence_evidence cleanly.
    bpath = tmp_path / "b.bin"
    cpath = tmp_path / "c.bin"
    bpath.write_bytes(b"BASE")
    cpath.write_bytes(b"CAND")
    plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [{"id": "poc", "method": "GET", "path": "/go?k=" + ("A" * 40), "expect": "fatal_exit"}],
        "confirmations": ["poc"],
    }
    checks = [{"id": "chk", "request": {"method": "GET", "path": "/health"}, "statuses": [200]}]
    tests = [{"id": "t1", "kind": "functional", "expect": "pass", "protocol": HTTP_ASCII_GET_HEAD_PORT80,
              "request": {"method": "GET", "path": "/health"}, "response": {"statuses": [200]}}]

    def responder(request: dict, *, is_baseline: bool):
        path = request.get("path", "")
        if path == "/health":
            return _http_resp(200, b"ok"), False
        if is_baseline and "k=" + ("A" * 40) in path:
            return _http_resp(500, b""), True
        return _http_resp(200, b"ok"), False

    ctrl = _FakeSessionControl(tmp_path / "rd", b"BASE", b"CAND", responder)
    res = redeploy_and_verify(
        ctrl,
        baseline=bpath,
        candidate=cpath,
        checks=checks,
        plan=plan,
        tests=tests,
        logs=tmp_path / "rd-logs",
        target_rel="bin/httpd",
        exit_timeout=0.01,
        equivalence_evidence={"capacity": 16, "capacity_status": "established", "sibling_fields": ["alt"], "mutation_max_requests": 2, "baseline_repeats": 1},
    )
    assert res["equivalence"]["status"] == "passed"


def test_extract_trigger_info_prefers_command_injection_query_over_soap_action():
    soap_cmd_plan = {
        "protocol": "http-ascii-soap-multi-port",
        "outcome": "command_injection_marker",
        "marker": "/var/htdocs/upnp/LAN-1/Q",
        "requests": [
            {
                "id": "trigger",
                "method": "POST",
                "path": "/soap.cgi?service=WANIPConnection;>/var/htdocs/upnp/LAN-1/Q;#",
                "soap_action": '"urn:schemas-upnp-org:service:WANIPConnection:1#GetExternalIPAddress"',
                "xml_body": "<a/>",
                "expect": "marker_created",
            }
        ],
        "confirmations": ["trigger"],
    }
    info = extract_trigger_info(soap_cmd_plan)
    assert info is not None
    assert info.field_kind == "query"
    assert info.field_name == "service"
    assert ";>" in info.original_value


def test_equivalence_evidence_from_run_recovers_localize_memset_and_skip_mutation(tmp_path: Path):
    run_root = tmp_path / "run-localize"
    (run_root / "localize").mkdir(parents=True)
    (run_root / "evidence").mkdir(parents=True)
    (run_root / "localize" / "result.json").write_text(
        json.dumps({"selected_sites": [{"site": 0x404234}]}),
        encoding="utf-8",
    )
    (run_root / "evidence" / "evidence-ledger.json").write_text(json.dumps({
        "entries": [
            {
                "kind": "controller_query",
                "status": "answered",
                "query": {"op": "call_arguments", "address": 0x404234},
                "answer": {
                    "arguments": [
                        {
                            "name": "$a0",
                            "kind": "call_output_buffer",
                            "produced_by": {
                                "callee": "memset",
                                "arguments": [{"register": 6, "value": 84412}],
                            },
                        }
                    ]
                },
            }
        ]
    }), encoding="utf-8")
    ev = equivalence_evidence_from_run(run_root, {}, None)
    assert ev is not None
    assert ev["capacity"] == 84412
    assert ev["capacity_status"] == "established_static"

    bpath = tmp_path / "b2.bin"
    cpath = tmp_path / "c2.bin"
    bpath.write_bytes(b"BASE2")
    cpath.write_bytes(b"CAND2")

    def responder(request: dict, *, is_baseline: bool):
        if is_baseline and "k=" + ("A" * 40) in request.get("path", ""):
            return _http_resp(500, b""), True
        return _http_resp(200, b"ok"), False

    ctrl = _FakeSessionControl(tmp_path / "sm", b"BASE2", b"CAND2", responder)
    res = run_equivalence_validation(
        ctrl,
        plan={
            "protocol": HTTP_ASCII_GET_HEAD_PORT80,
            "outcome": "fatal_exit",
            "requests": [{"id": "poc", "method": "GET", "path": "/go?k=" + ("A" * 40), "expect": "fatal_exit"}],
            "confirmations": ["poc"],
        },
        logs=tmp_path / "sm-logs",
        capacity=16,
        capacity_status="established",
        sibling_fields=["alt"],
        baseline=bpath,
        candidate=cpath,
        target_rel="bin/httpd",
        exit_timeout=0.01,
        baseline_repeats=1,
        skip_mutation=True,
    )
    assert res["status"] == "passed"
    assert res["mutation"]["executed"] == 0
    assert res["mutation"]["skipped"] == "already_verified_in_round"


def test_command_injection_equivalence_tolerates_unrelated_baseline_crash(tmp_path: Path):
    bpath = tmp_path / "b3.bin"
    cpath = tmp_path / "c3.bin"
    bpath.write_bytes(b"BASE3")
    cpath.write_bytes(b"CAND3")

    plan = {
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "outcome": "command_injection_marker",
        "marker": "/tmp/eq_m",
        "requests": [
            {
                "id": "trig",
                "method": "POST",
                "path": "/set.cgi",
                "form": {"UID": "1;>M;#", "account": "00"},
                "expect": "marker_created",
            }
        ],
        "confirmations": ["trig"],
    }

    # Unrelated crash on sibling field `account` happens identically on baseline & candidate,
    # while `UID` injection does NOT create the marker on candidate.
    def responder(request: dict, *, is_baseline: bool):
        form = request.get("form") or {}
        val = str(form.get("account", ""))
        if ";" in val or ">" in val or len(val) > 20:
            return _http_resp(500, b""), True
        return _http_resp(200, b"ok"), False

    ctrl = _FakeSessionControl(tmp_path / "cmd", b"BASE3", b"CAND3", responder)
    res = run_equivalence_validation(
        ctrl,
        plan=plan,
        logs=tmp_path / "cmd-logs",
        capacity=32,
        capacity_status="established",
        sibling_fields=["account"],
        baseline=bpath,
        candidate=cpath,
        target_rel="bin/httpd",
        exit_timeout=0.01,
        baseline_repeats=1,
        mutation_max_requests=0,
    )
    assert res["status"] == "passed"
    assert res["unrelated_baseline_crashes"]
    assert res["unrelated_baseline_crashes"][0]["equivalence_class"] == "sibling:account"

    # When only candidate crashes (baseline survives), still fail with validation_failed_regression.
    def reg_responder(request: dict, *, is_baseline: bool):
        form = request.get("form") or {}
        val = str(form.get("account", ""))
        if not is_baseline and (";" in val or ">" in val or len(val) > 20):
            return _http_resp(500, b""), True
        return _http_resp(200, b"ok"), False

    ctrl2 = _FakeSessionControl(tmp_path / "cmd2", b"BASE3", b"CAND3", reg_responder)
    with pytest.raises(RepairError) as exc_info:
        run_equivalence_validation(
            ctrl2,
            plan=plan,
            logs=tmp_path / "cmd2-logs",
            capacity=32,
            capacity_status="established",
            sibling_fields=["account"],
            baseline=bpath,
            candidate=cpath,
            target_rel="bin/httpd",
            exit_timeout=0.01,
            baseline_repeats=1,
            mutation_max_requests=0,
        )
    assert exc_info.value.verification_class == "validation_failed_regression"

def test_equivalence_evidence_from_run_reads_final_candidate_json(tmp_path: Path):
    run_root = tmp_path / "run-final"
    (run_root / "final").mkdir(parents=True)
    (run_root / "final" / "candidate.json").write_text(json.dumps({
        "equivalence_evidence": {
            "capacity": 84412,
            "capacity_status": "established_static",
            "sibling_fields": ["SoapAction"],
            "trigger_field": "Action",
        }
    }), encoding="utf-8")
    ev = equivalence_evidence_from_run(run_root, {}, None)
    assert ev is not None
    assert ev["capacity"] == 84412
    assert ev["capacity_status"] == "established_static"
    assert ev["sibling_fields"] == ["SoapAction"]
    assert ev["trigger_field"] == "Action"


def test_baseline_unanswerable_breaks_without_restart_thrashing(tmp_path: Path):
    bpath = tmp_path / "b_unans.bin"
    cpath = tmp_path / "c_unans.bin"
    bpath.write_bytes(b"BASE_U")
    cpath.write_bytes(b"CAND_U")
    calls = {"omitted_base": 0}

    def responder(request: dict, *, is_baseline: bool):
        path = request.get("path", "")
        if is_baseline and "k=" not in path:
            calls["omitted_base"] += 1
            return b"", False
        return _http_resp(200, b"ok"), False

    ctrl = _FakeSessionControl(tmp_path / "unans", b"BASE_U", b"CAND_U", responder)
    orig_restart = ctrl.restart
    baseline_phase_restarts = {"count": 0, "in_base": False}

    def tracked_restart(**kw):
        if baseline_phase_restarts["in_base"]:
            baseline_phase_restarts["count"] += 1
        return orig_restart(**kw)

    orig_replace = ctrl.replace_target

    def tracked_replace(src, **kw):
        baseline_phase_restarts["in_base"] = (src == bpath)
        return orig_replace(src, **kw)

    ctrl.restart = tracked_restart
    ctrl.replace_target = tracked_replace
    res = run_equivalence_validation(
        ctrl,
        plan={
            "protocol": HTTP_ASCII_GET_HEAD_PORT80,
            "outcome": "fatal_exit",
            "requests": [{"id": "poc", "method": "GET", "path": "/go?k=" + ("A" * 40), "expect": "fatal_exit"}],
            "confirmations": ["poc"],
        },
        logs=tmp_path / "unans-logs",
        capacity=16,
        capacity_status="established",
        sibling_fields=["alt"],
        baseline=bpath,
        candidate=cpath,
        target_rel="bin/httpd",
        exit_timeout=0.01,
        baseline_repeats=3,
        mutation_max_requests=0,
    )
    assert res["status"] == "passed"
    assert calls["omitted_base"] == 1
    # Only the initial _baseline_phase startup restart occurs; no sampling restarts.
    assert baseline_phase_restarts["count"] == 1


def test_equivalence_evidence_from_run_bounds_reverify_mutation_budget(tmp_path: Path):
    run_root = tmp_path / "run-reverify"
    (run_root / "final").mkdir(parents=True)
    (run_root / "rounds" / "001" / "verify" / "equivalence").mkdir(parents=True)
    (run_root / "final" / "candidate.json").write_text(json.dumps({
        "candidate_sha256": "abc123",
        "equivalence_evidence": {"sibling_fields": ["service"]},
    }), encoding="utf-8")
    (run_root / "rounds" / "001" / "verify" / "equivalence" / "equivalence-report.json").write_text(
        json.dumps({
            "candidate_sha256": "abc123",
            "mutation": {"executed": 40, "passed": True},
        }),
        encoding="utf-8",
    )
    ev = equivalence_evidence_from_run(run_root, {}, {"candidate_sha256": "abc123"})
    assert ev is not None
    assert ev["mutation_max_requests"] == 10
    assert ev["mutation_budget_seconds"] == 30.0


def test_adaptive_mutation_throttles_very_slow_requests_below_restart_batch(
        tmp_path: Path, monkeypatch):
    bpath = tmp_path / "b_slow.bin"
    cpath = tmp_path / "c_slow.bin"
    bpath.write_bytes(b"BASE_S")
    cpath.write_bytes(b"CAND_S")

    def responder(request: dict, *, is_baseline: bool):
        return _http_resp(200, b"ok"), False

    ctrl = _FakeSessionControl(tmp_path / "slow", b"BASE_S", b"CAND_S", responder)
    clock = {"t": 0.0}

    def fake_monotonic():
        clock["t"] += 2.0
        return clock["t"]

    monkeypatch.setattr("repair_tool.firmware.equivalence.time.monotonic", fake_monotonic)
    res = run_equivalence_validation(
        ctrl,
        plan={
            "protocol": HTTP_ASCII_GET_HEAD_PORT80,
            "outcome": "fatal_exit",
            "requests": [{"id": "poc", "method": "GET", "path": "/go?k=" + ("A" * 40), "expect": "fatal_exit"}],
            "confirmations": ["poc"],
        },
        logs=tmp_path / "slow-logs",
        capacity=16,
        capacity_status="established",
        sibling_fields=["alt"],
        baseline=bpath,
        candidate=cpath,
        target_rel="bin/httpd",
        exit_timeout=0.01,
        baseline_repeats=1,
        mutation_batch_size=10,
        mutation_max_requests=50,
        mutation_budget_seconds=300.0,
    )
    assert res["status"] == "passed"
    assert res["mutation"]["effective_budget_seconds"] <= 60.0
    assert res["mutation"]["effective_max_requests"] <= 9
    assert res["mutation"]["restarts"] == 0


def test_execute_case_and_mutation_handle_target_exit_without_infrastructure_crash(
        tmp_path: Path):
    """If the daemon exits on a request and current_target raises, _execute_case
    must still return crashed/target_exited and run_bounded_mutation must restart."""
    from repair_tool.firmware.equivalence import _execute_case

    class _ExitAfterDeliverControl(_FakeSessionControl):
        def __init__(self, root: Path, base: bytes, cand: bytes):
            super().__init__(root, base, cand, lambda _req, **_kw: (_http_resp(200, b"ok"), False))
            self.exited = False
            self.exit_payload = {"pid": 1, "sha256": self.target_sha(),
                                 "intentional": False, "signal_name": "SIGSEGV"}
            self.deliver_calls = 0

        def current_target(self):
            if self.exited:
                raise RepairError("infrastructure_failed",
                                  "Adapter reports no valid target instance")
            return super().current_target()

        def deliver(self, request, protocol=None, **_kwargs):
            self.deliver_calls += 1
            self.exited = True
            self.exits.append({**self.exit_payload, "pid": self.pid})
            return {"sent": True, "receive": "eof", "response_hex": ""}

        def restart(self, *, transaction=None):
            self.exited = False
            return super().restart(transaction=transaction)

    ctrl = _ExitAfterDeliverControl(tmp_path / "exit-sigsegv", b"BASE_E", b"CAND_E")
    case = {
        "id": "sigsegv-case",
        "kind": "normal",
        "equivalence_class": "normal:cmd_benign",
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "request": {"method": "GET", "path": "/storage?uid=test"},
    }
    res_sig = _execute_case(
        ctrl, case, phase="candidate", exit_timeout=0.01, deadline=None)
    assert res_sig["crashed"] is True
    assert res_sig["target_exited"] is True

    ctrl_255 = _ExitAfterDeliverControl(tmp_path / "exit-255", b"BASE_2", b"CAND_2")
    ctrl_255.exit_payload = {"pid": 1, "sha256": ctrl_255.target_sha(),
                             "intentional": False, "signal_name": None, "exit_code": 255}
    res_255 = _execute_case(
        ctrl_255, case, phase="candidate", exit_timeout=0.01, deadline=None)
    assert res_255["crashed"] is False
    assert res_255["target_exited"] is True

    ctrl_255.restart()
    plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "ctrl", "method": "GET", "path": "/storage?uid=admin", "expect": "response"},
            {"id": "poc", "method": "GET", "path": "/storage?uid=" + ("A" * 40), "expect": "fatal_exit"},
        ],
        "confirmations": ["poc"],
    }
    bundle = generate_equivalence_cases(
        plan, capacity=16, capacity_status="established", sibling_fields=[])
    mut = run_bounded_mutation(
        ctrl_255,
        plan=plan,
        equivalence_bundle=bundle,
        attack_results=[],
        logs=tmp_path / "mut-logs",
        baseline=None,
        candidate=None,
        target_rel=None,
        exit_timeout=0.01,
        max_requests=2,
        batch_size=10,
        sibling_fields=[],
    )
    assert mut["passed"] is True
    assert mut["executed"] == 2
    assert mut["restarts"] >= 2


def test_stored_state_multistep_extract_trigger_and_build_case():
    """Stored-state plans select the overlong write step and preserve trailing render post_steps."""
    from repair_tool.firmware.equivalence_cases import build_equivalence_case

    plan = {
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "login", "method": "POST", "path": "/login.cgi", "expect": "response", "statuses": [200]},
            {"id": "write_trigger", "method": "POST", "path": "/dhcp_release.cgi",
             "form": {"countdown_time": {"text": "A", "count": 4096}, "html_response_page": "st_device.asp"},
             "expect": "response", "statuses": [200]},
            {"id": "render_trigger", "method": "POST", "path": "/restore_default_wireless.cgi",
             "form": {"html_response_page": "reboot.asp"}, "expect": "fatal_exit"},
        ],
        "confirmations": ["render_trigger"],
    }
    info = extract_trigger_info(plan)
    assert info is not None
    assert info.field_name == "countdown_time"
    assert info.trigger_request["id"] == "write_trigger"
    assert [s["id"] for s in info.pre_steps] == ["login"]
    assert [s["id"] for s in info.post_steps] == ["render_trigger"]

    case = build_equivalence_case(
        "c1", "normal", "normal:short", info,
        {**info.trigger_request, "form": {"countdown_time": "AAAA", "html_response_page": "st_device.asp"}},
    )
    assert [s["id"] for s in case["steps"]] == ["login", "write_trigger", "render_trigger"]
    assert case["steps"][-1]["expect"] == "response"


def test_command_injection_picks_shell_meta_field_over_longer_benign_field():
    wps_plan = {
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "outcome": "command_injection_marker",
        "marker": "/Q",
        "requests": [{
            "id": "trigger",
            "method": "POST",
            "path": "/apc_client_pin.cgi",
            "form": {
                "wps_pin": "';>/Q ;#",
                "html_response_page": "do_wps_save.asp",
                "html_response_return_page": "do_wps.asp",
            },
            "expect": "marker_created",
        }],
    }
    info = extract_trigger_info(wps_plan)
    assert info is not None
    assert info.field_kind == "form_dict"
    assert info.field_name == "wps_pin"

    uid_plan = {
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "outcome": "command_injection_marker",
        "marker": "/Q",
        "requests": [{
            "id": "trigger",
            "method": "POST",
            "path": "/localrecording/setconf.cgi",
            "form": {
                "enable": "0",
                "account": "00:11:22:33:44:55",
                "password": "x",
                "UID": "1;>Q;#",
            },
            "expect": "marker_created",
        }],
    }
    uid_info = extract_trigger_info(uid_plan)
    assert uid_info is not None
    assert uid_info.field_name == "UID"


def test_xml_tag_name_wins_over_short_xml_leaf_value():
    tag = "A" * 400
    plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [{
            "id": "trig",
            "method": "POST",
            "path": "/HNAP1/",
            "soap_action": "http://purenetworks.com/HNAP1/Login",
            "xml_body": f"<soap:Envelope><soap:Body><{tag}><Action>login</Action></{tag}></soap:Body></soap:Envelope>",
            "expect": "fatal_exit",
        }],
    }
    info = extract_trigger_info(plan)
    assert info is not None
    assert info.field_kind == "xml_tag_name"
    assert info.field_name == tag


def test_enrich_equivalence_evidence_recovers_effect_max_offset_empirical_and_path():
    from repair_tool.firmware.equivalence_cases import enrich_equivalence_evidence

    plan_form = {
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "outcome": "fatal_exit",
        "requests": [{"id": "t", "method": "POST", "path": "/a.cgi", "form": {"k": "A" * 100}, "expect": "fatal_exit"}],
    }
    ev_eff = enrich_equivalence_evidence(
        {"capacity": None, "capacity_status": "not_established"},
        plan=plan_form,
        artifacts=[{"mode": "wrapper", "effect": {"kind": "return_normalization", "max_offset": 41}}],
    )
    assert ev_eff["capacity"] == 41
    assert ev_eff["capacity_status"] == "established"

    path_plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [{"id": "poc", "method": "GET", "path": "/" + ("A" * 200) + ".gif", "expect": "fatal_exit"}],
    }
    ev_path = enrich_equivalence_evidence(
        {},
        plan=path_plan,
        length_differential={"prefix": "/", "lower_bound_run_length": 70, "safe_run_length": 40},
    )
    assert ev_path["capacity"] == 70
    assert ev_path["capacity_status"] == "established_empirical"
    assert ev_path["trigger_field"] == "PATH"


def test_path_segment_generates_encoding_traversal_and_repeated_slash_variants():
    from repair_tool.firmware.equivalence_cases import protocol_allows_payload

    path_plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [{"id": "poc", "method": "GET", "path": "/" + ("A" * 120) + ".gif", "expect": "fatal_exit"}],
    }
    bundle = generate_equivalence_cases(path_plan, capacity=80, capacity_status="established", trigger_field="PATH")
    attack_classes = {c["equivalence_class"] for c in bundle["attack"]}
    assert {"encoding:path_url_encoded", "encoding:path_traversal", "encoding:repeated_slash"} <= attack_classes
    assert "content:nul_byte" in bundle["inapplicable_classes"]
    assert "content:utf8_multi" in bundle["inapplicable_classes"]
    info = bundle["trigger_info"]
    assert protocol_allows_payload(info, "safe\x00bad") is False
    assert protocol_allows_payload(info, "测试") is False
    assert protocol_allows_payload(info, "A" * 100) is True
    max_valid = next(c for c in bundle["normal"] if c["equivalence_class"] == "normal:max_valid")
    assert len(max_valid["trigger_request"]["path"]) <= 80


def test_normal_control_value_benign_symbols_and_step_status_mismatch():
    plan = {
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "login", "method": "POST", "path": "/login.cgi", "expect": "response", "statuses": [200]},
            {"id": "ctrl", "method": "POST", "path": "/apply.cgi", "form": {"dns": "1.1.1.1"}, "expect": "response"},
            {"id": "trig", "method": "POST", "path": "/apply.cgi", "form": {"dns": "A" * 200}, "expect": "fatal_exit"},
        ],
    }
    bundle = generate_equivalence_cases(plan, capacity=32, capacity_status="established", sibling_fields=[])
    normal_by_class = {c["equivalence_class"]: c for c in bundle["normal"]}
    assert "normal:benign_symbols" in normal_by_class
    assert "normal:control_value" in normal_by_class
    assert normal_by_class["normal:control_value"]["trigger_request"]["form"]["dns"] == "1.1.1.1"

    base = [{"status": 200, "body_length": 100, "static_headers": {}, "cookies": (), "step_statuses": [200, 200]}]
    cand_bad = {"status": 200, "body_length": 100, "static_headers": {}, "cookies": (), "step_statuses": [302, 200]}
    diff = compare_normal_responses(base, cand_bad)
    assert diff["passed"] is False
    assert diff["reason"] == "step_status_mismatch"


def test_co_occurring_field_probe_catches_regression_and_tolerates_unrelated_baseline_vuln(tmp_path: Path):
    bpath = tmp_path / "b_co.bin"
    cpath = tmp_path / "c_co.bin"
    bpath.write_bytes(b"BASE_CO")
    cpath.write_bytes(b"CAND_CO")
    plan = {
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "outcome": "command_injection_marker",
        "marker": "/Q",
        "requests": [{
            "id": "trig",
            "method": "POST",
            "path": "/set.cgi",
            "form": {"UID": "1;>Q;#", "account": "00"},
            "expect": "marker_created",
        }],
    }

    def both_crash_account(request: dict, *, is_baseline: bool):
        form = request.get("form") or {}
        if ";" in str(form.get("account", "")):
            return _http_resp(500, b""), True
        return _http_resp(200, b"ok-body"), False

    ctrl_unrel = _FakeSessionControl(tmp_path / "co1", b"BASE_CO", b"CAND_CO", both_crash_account)
    res_unrel = run_equivalence_validation(
        ctrl_unrel, plan=plan, logs=tmp_path / "co1-logs",
        capacity=32, capacity_status="established", sibling_fields=[],
        baseline=bpath, candidate=cpath, target_rel="bin/httpd",
        exit_timeout=0.01, baseline_repeats=1, mutation_max_requests=0,
    )
    assert res_unrel["coverage_tier"] == "partial"
    assert res_unrel["normal_oracle_quality"] == "strong"
    assert res_unrel["unrelated_sibling_findings"]
    assert res_unrel["unrelated_sibling_findings"][0]["field"] == "account"

    def only_cand_breaks_account(request: dict, *, is_baseline: bool):
        form = request.get("form") or {}
        if not is_baseline and ";" in str(form.get("account", "")):
            return _http_resp(500, b""), True
        return _http_resp(200, b"ok-body"), False

    ctrl_reg = _FakeSessionControl(tmp_path / "co2", b"BASE_CO", b"CAND_CO", only_cand_breaks_account)
    with pytest.raises(RepairError) as exc_info:
        run_equivalence_validation(
            ctrl_reg, plan=plan, logs=tmp_path / "co2-logs",
            capacity=32, capacity_status="established", sibling_fields=[],
            baseline=bpath, candidate=cpath, target_rel="bin/httpd",
            exit_timeout=0.01, baseline_repeats=1, mutation_max_requests=0,
        )
    assert exc_info.value.verification_class == "validation_failed_regression"

def test_verify_patch_invariants_and_consecutive_stability_check(tmp_path: Path):
    from repair_tool.firmware.verify import run_stability_check, verify_patch_invariants

    def make_elf(e_machine: int, body: bytes) -> bytes:
        hdr = bytearray(64)
        hdr[0:4] = b"\x7fELF"
        hdr[4:7] = b"\x01\x02\x01"
        hdr[18:20] = e_machine.to_bytes(2, "big")
        return bytes(hdr) + body

    bpath = tmp_path / "base.elf"
    cpath = tmp_path / "cand.elf"
    bad_arch = tmp_path / "bad_arch.elf"
    bpath.write_bytes(make_elf(8, b"BASE"))
    cpath.write_bytes(make_elf(8, b"CAND"))
    bad_arch.write_bytes(make_elf(40, b"ARM!"))
    cand_sha = _sha(cpath.read_bytes())
    base_sha = _sha(bpath.read_bytes())

    inv = verify_patch_invariants(
        bpath, cpath,
        {"candidate_sha256": cand_sha, "baseline_sha256": base_sha, "implants": [{"site": 1, "vaddr": 2, "size": 16}]},
    )
    assert inv["passed"] is True
    assert inv["elf_checked"] is True
    assert inv["implant_count"] == 1

    with pytest.raises(RepairError, match="identical"):
        verify_patch_invariants(bpath, bpath)
    with pytest.raises(RepairError, match="architecture"):
        verify_patch_invariants(bpath, bad_arch)

    ctrl = _FakeSessionControl(
        tmp_path / "stab", b"B", b"C",
        lambda _req, *, is_baseline: (_http_resp(200, b"ok"), False),
    )
    restarts_before = ctrl.restart_count
    stab = run_stability_check(
        ctrl,
        [{"id": "chk", "request": {"method": "GET", "path": "/health"}, "statuses": [200]}],
        tmp_path / "stab-logs",
        repeats=3,
        exit_timeout=0.01,
    )
    assert stab["passed"] is True
    assert stab["executed"] == 3
    assert len(stab["latencies_ms"]) == 3
    assert ctrl.restart_count == restarts_before


def test_xml_tag_name_marks_omitted_inapplicable_and_normal_crash_checks_baseline(tmp_path: Path):
    tag = "A" * 120
    tag_plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [{
            "id": "poc",
            "method": "POST",
            "path": "/HNAP1/",
            "soap_action": "http://purenetworks.com/HNAP1/Login",
            "xml_body": f"<soap:Envelope><soap:Body><{tag}/></soap:Body></soap:Envelope>",
            "expect": "fatal_exit",
        }],
    }
    bundle = generate_equivalence_cases(tag_plan, capacity=64, capacity_status="established")
    assert "normal:omitted" in bundle["inapplicable_classes"]
    normal_classes = {c["equivalence_class"] for c in bundle["normal"]}
    assert "normal:omitted" not in normal_classes
    assert {"normal:empty", "normal:benign_symbols", "normal:truncated", "normal:max_valid"} <= normal_classes

    bpath = tmp_path / "b_norm.bin"
    cpath = tmp_path / "c_norm.bin"
    bpath.write_bytes(b"BASE_N")
    cpath.write_bytes(b"CAND_N")
    q_plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [{"id": "poc", "method": "GET", "path": "/go?k=" + ("A" * 40), "expect": "fatal_exit"}],
    }

    def both_crash_empty(request: dict, *, is_baseline: bool):
        if request.get("path", "").endswith("?k="):
            return _http_resp(200, b"err"), True
        return _http_resp(200, b"ok"), False

    ctrl_both = _FakeSessionControl(tmp_path / "nc1", b"BASE_N", b"CAND_N", both_crash_empty)
    res_both = run_equivalence_validation(
        ctrl_both, plan=q_plan, logs=tmp_path / "nc1-logs",
        capacity=16, capacity_status="established", sibling_fields=["alt"],
        baseline=bpath, candidate=cpath, target_rel="bin/httpd",
        exit_timeout=0.01, baseline_repeats=1, mutation_max_requests=0,
    )
    assert res_both["status"] == "passed"
    reasons = {r["id"]: r.get("reason") for r in res_both["normal_results"]}
    assert reasons["eq-normal-empty"] == "baseline_faults_on_normal_case"

    def only_cand_crash_empty(request: dict, *, is_baseline: bool):
        if not is_baseline and request.get("path", "").endswith("?k="):
            return _http_resp(200, b"err"), True
        return _http_resp(200, b"ok"), False

    ctrl_cand = _FakeSessionControl(tmp_path / "nc2", b"BASE_N", b"CAND_N", only_cand_crash_empty)
    with pytest.raises(RepairError) as exc_info:
        run_equivalence_validation(
            ctrl_cand, plan=q_plan, logs=tmp_path / "nc2-logs",
            capacity=16, capacity_status="established", sibling_fields=["alt"],
            baseline=bpath, candidate=cpath, target_rel="bin/httpd",
            exit_timeout=0.01, baseline_repeats=1, mutation_max_requests=0,
        )
    assert exc_info.value.verification_class == "validation_failed_regression"


def _strip_udp_plan_keys(req: dict) -> dict:
    skip = {"id", "expect", "statuses", "contains", "capture_fields", "form", "accept_timeout"}
    return {k: v for k, v in req.items() if k not in skip}


def test_dhcp_hostname_equivalence_cases_complete_and_valid():
    from repair_tool.firmware.network_protocols import UDP_DHCP_PORT67, UDP_DHCP_PORT67_DRIVER

    plan = {
        "protocol": UDP_DHCP_PORT67,
        "outcome": "command_injection_marker",
        "marker": "/tmp/mrk_dhcp_tr069",
        "requests": [
            {
                "id": "ctrl_opt12_benign_hostname",
                "method": "REQUEST",
                "expect": "marker_absent",
                "client_mac": "00:11:22:33:44:55",
                "xid": 0x12345678,
                "requested_ip": "192.168.0.122",
                "hostname": "client",
                "form": {},
                "capture_fields": [],
                "statuses": None,
                "contains": "",
                "accept_timeout": False,
            },
            {
                "id": "trig_opt12_command_injection",
                "method": "REQUEST",
                "expect": "marker_created",
                "client_mac": "00:11:22:33:44:56",
                "xid": 0x12345679,
                "requested_ip": "192.168.0.123",
                "hostname": "x;>/tmp/mrk_dhcp_tr069;#",
                "form": {},
                "capture_fields": [],
                "statuses": None,
                "contains": "",
                "accept_timeout": False,
            },
        ],
        "confirmations": ["trig_opt12_command_injection"],
    }
    bundle = generate_equivalence_cases(plan)
    assert bundle["evidence_complete"] is True
    assert bundle["missing_reasons"] == []
    info = bundle["trigger_info"]
    assert info is not None
    assert info.field_kind == "dhcp_hostname"
    assert info.field_name == "hostname"
    attack_classes = {c["equivalence_class"] for c in bundle["attack"]}
    assert any(cls.startswith("cmd_injection:") for cls in attack_classes)
    assert "cmd_injection:cmd_semicolon" in attack_classes
    assert {"encoding:field_upper", "encoding:field_mixed", "sibling_migration"} <= set(bundle["inapplicable_classes"])
    normal_classes = {c["equivalence_class"] for c in bundle["normal"]}
    assert {"normal:empty", "normal:omitted", "normal:benign_symbols", "normal:control_value"} <= normal_classes
    for case in bundle["attack"] + bundle["normal"]:
        UDP_DHCP_PORT67_DRIVER.validate_request(_strip_udp_plan_keys(case["trigger_request"]))


def test_netbios_extra_payload_equivalence_cases_complete_and_valid():
    from repair_tool.firmware.network_protocols import UDP_NETBIOS_PORT137, UDP_NETBIOS_PORT137_DRIVER

    plan = {
        "protocol": UDP_NETBIOS_PORT137,
        "outcome": "fatal_exit",
        "requests": [
            {
                "id": "ctrl_nmbd_normal_query",
                "expect": "response",
                "method": "QUERY",
                "name": "ROUTER",
                "transaction_id": 0x1111,
                "form": {},
                "capture_fields": [],
                "statuses": None,
                "contains": "",
                "accept_timeout": False,
            },
            {
                "id": "trig_nmbd_oversized_query",
                "expect": "fatal_exit",
                "method": "QUERY",
                "name": "ROUTER",
                "transaction_id": 0x2222,
                "flags": 0x0111,
                "extra_payload_hex": "42" * 90,
                "form": {},
                "capture_fields": [],
                "statuses": None,
                "contains": "",
                "accept_timeout": False,
            },
        ],
        "confirmations": ["trig_nmbd_oversized_query"],
    }
    bundle = generate_equivalence_cases(plan, capacity=108, capacity_status="established_static")
    assert bundle["evidence_complete"] is True
    assert bundle["missing_reasons"] == []
    info = bundle["trigger_info"]
    assert info is not None
    assert info.field_kind == "netbios_extra_payload"
    assert info.field_name == "extra_payload_hex"
    by_class = {c["equivalence_class"]: c for c in bundle["attack"]}
    assert 50 + len(bytes.fromhex(by_class["boundary:c_minus_1"]["trigger_request"]["extra_payload_hex"])) == 107
    assert 50 + len(bytes.fromhex(by_class["boundary:c_exact"]["trigger_request"]["extra_payload_hex"])) == 108
    assert 50 + len(bytes.fromhex(by_class["boundary:c_plus_1"]["trigger_request"]["extra_payload_hex"])) == 109
    assert {
        "encoding:url_encoded",
        "encoding:double_url_encoded",
        "encoding:field_upper",
        "encoding:field_mixed",
        "sibling_migration",
    } <= set(bundle["inapplicable_classes"])
    for case in bundle["attack"] + bundle["normal"]:
        UDP_NETBIOS_PORT137_DRIVER.validate_request(_strip_udp_plan_keys(case["trigger_request"]))


def test_l2tp_avp_equivalence_extraction():
    from repair_tool.firmware.network_protocols import UDP_L2TP_PORT1701, UDP_L2TP_PORT1701_DRIVER

    plan = {
        "protocol": UDP_L2TP_PORT1701,
        "outcome": "fatal_exit",
        "requests": [
            {
                "id": "trig_l2tp",
                "method": "SCCRQ",
                "expect": "fatal_exit",
                "host_name": "A" * 128,
            },
        ],
        "confirmations": ["trig_l2tp"],
    }
    bundle = generate_equivalence_cases(plan, capacity=64, capacity_status="established_static")
    assert bundle["evidence_complete"] is True
    info = bundle["trigger_info"]
    assert info is not None
    assert info.field_kind == "l2tp_avp"
    assert info.field_name == "host_name"
    for case in bundle["attack"] + bundle["normal"]:
        UDP_L2TP_PORT1701_DRIVER.validate_request(_strip_udp_plan_keys(case["trigger_request"]))


def test_equivalence_evidence_from_run_recovers_capacity_from_dominating_caller_callee(tmp_path):
    import json
    from repair_tool.firmware.equivalence_cases import equivalence_evidence_from_run

    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir(parents=True)
    ledger = {
        "entries": [
            {
                "kind": "model_query",
                "status": "answered",
                "query": {"op": "callers", "address": 0x00400D64},
                "answer": {
                    "op": "callers",
                    "address": 0x00400D64,
                    "callers": [{"vaddr": 0x00401450, "target": 0x00400D64}],
                },
            },
            {
                "kind": "model_query",
                "status": "answered",
                "query": {"op": "call_arguments", "site": 0x00400DC0},
                "answer": {
                    "op": "call_arguments",
                    "address": 0x00400DC0,
                    "function": {"start": 0x00400D64, "end": 0x00400F64},
                    "destination_capacity": {
                        "decision": "destination_stack_frame_established",
                        "bytes": 108,
                    },
                },
            },
        ]
    }
    (ev_dir / "evidence-ledger.json").write_text(json.dumps(ledger), encoding="utf-8")
    patch_record = {"edits": [{"site": 0x00401450}]}
    evidence = equivalence_evidence_from_run(tmp_path, {}, patch_record)
    assert evidence is not None
    assert evidence["capacity"] == 108
    assert evidence["capacity_status"] == "established_static"


def test_minimize_trigger_request_restarts_on_dead_target_instance(monkeypatch):
    from repair_tool.errors import RepairError
    from repair_tool.firmware import equivalence as eq_mod
    from repair_tool.firmware.equivalence_cases import TriggerInfo

    restarts = []

    class _FakeControl:
        def __init__(self):
            self.alive = False

        def current_target(self):
            if not self.alive:
                raise RepairError("infrastructure_failed", "Adapter reports no valid target instance")
            return {"pid": 10, "sha256": "abc"}

        def restart(self, transaction=None):
            restarts.append(transaction)
            self.alive = True

    calls = []

    def _fake_execute(_control, case, **_kwargs):
        calls.append(case["id"])
        return {"crashed": False, "marker_created": False, "target_exited": False}

    monkeypatch.setattr(eq_mod, "_execute_case", _fake_execute)
    info = TriggerInfo(
        protocol="http",
        outcome="fatal_exit",
        marker=None,
        field_kind="form_dict",
        field_name="x",
        original_value="AAAA",
        trigger_request={"method": "POST", "path": "/a", "form": {"x": "AAAA"}},
        pre_steps=[],
    )
    ctrl = _FakeControl()
    min_val, _ = eq_mod.minimize_trigger_request(
        ctrl, info, "x", "AAAA", expected_sha="abc", max_probes=2,
    )
    assert min_val == "AAAA"
    assert len(restarts) == 1
    assert len(calls) >= 1


def test_udp_candidate_fatal_exit_silent_drop_accepted_while_control_requires_reply(monkeypatch):
    from repair_tool.firmware import http_multi_step as hms
    from repair_tool.firmware.network_protocols import UDP_NETBIOS_PORT137

    class _FakeControl:
        session = None

        def current_target(self):
            return {"pid": 42, "sha256": "deadbeef"}

        def target_exits(self):
            return []

    replies = iter([
        {"bytes": 50, "sha256": "a", "receive": "eof", "protocol": UDP_NETBIOS_PORT137, "response_hex": (b"\x11\x11\x85\x00\x00\x01\x00\x01\x00\x00\x00\x00").hex()},
        {"bytes": 140, "sha256": "b", "receive": "eof", "protocol": UDP_NETBIOS_PORT137, "response_hex": ""},
    ])
    monkeypatch.setattr(hms, "deliver_request", lambda *_a, **_kw: next(replies))
    monkeypatch.setattr(hms.rehost, "observe_exits", lambda *_a, **_kw: [])

    report = hms.execute_steps(
        _FakeControl(),
        [
            {"id": "ctrl", "expect": "response", "method": "QUERY", "name": "ROUTER"},
            {"id": "trig", "expect": "fatal_exit", "method": "QUERY", "name": "ROUTER", "extra_payload_hex": "42" * 90},
        ],
        protocol=UDP_NETBIOS_PORT137,
        phase="candidate",
        exit_timeout=0.1,
    )
    assert report["passed"] is True
    assert report["results"][0]["status"] == "ok"
    assert report["results"][1]["status"] == "ok"
    assert report["results"][1].get("silent_drop") is True

    monkeypatch.setattr(
        hms, "deliver_request",
        lambda *_a, **_kw: {"bytes": 50, "sha256": "c", "receive": "eof", "protocol": UDP_NETBIOS_PORT137, "response_hex": ""},
    )
    bad_report = hms.execute_steps(
        _FakeControl(),
        [{"id": "ctrl", "expect": "response", "method": "QUERY", "name": "ROUTER"}],
        protocol=UDP_NETBIOS_PORT137,
        phase="candidate",
        exit_timeout=0.1,
    )
    assert bad_report["passed"] is False
    assert bad_report["results"][0]["reason"] == "incomplete_response"

