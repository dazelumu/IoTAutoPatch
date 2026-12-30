"""ARM32 runtime registration, doctor checks, fault parsing, and pfrm2.0 boot-plan tests."""
from __future__ import annotations

import hashlib
import json
import shutil
import struct
from pathlib import Path

import pytest

from repair_tool.arch.registry import architecture_backend
from repair_tool.firmware.capacity_planner import CapacityPlannerMixin
from repair_tool.firmware.coverage import CoverageMixin
from repair_tool.firmware.propose import _site_hex, proposal_prompt
from repair_tool.firmware.source_boundary import SourceBoundaryMixin

from repair_tool.firmware.profiles.auto_profile_schema import (
    build_auto_profile,
    validate_auto_profile,
)
from repair_tool.firmware.profiles.boot_plan import infer_boot_plan
from repair_tool.firmware.profiles.daemon_runtime import (
    DaemonRuntimeMixin,
    parse_gdb_registers,
    probe_unaligned_emulation,
)
from repair_tool.firmware.runtime import (
    NATIVE_PROOT_ARM32LE,
    capability_report,
    is_authoritative,
    runtime_names,
    supports_architecture,
)
from tests.test_firmware_doctor_capabilities import (
    doctor_case,
    minimal_elf32,
    patch_doctor_environment,
)


def _arm32_eabi5_elf32() -> bytes:
    return minimal_elf32(machine=40, big_endian=False, e_flags=0x05000002)


def test_native_arm32le_runtime_is_registered_and_authoritative() -> None:
    assert "native-proot-arm32le" in runtime_names()
    rep = capability_report("native-proot-arm32le")
    assert rep["supported_architectures"] == ["arm32le"]
    assert is_authoritative("native-proot-arm32le")
    assert supports_architecture("native-proot-arm32le", "arm32le")
    assert not supports_architecture("native-proot-arm32le", "mips32le")
    assert NATIVE_PROOT_ARM32LE["capabilities"]["authoritative_verification"] is True


def test_doctor_supports_arm32le_with_auto_profile(tmp_path: Path, monkeypatch) -> None:
    from repair_tool.firmware.case import firmware_doctor

    patch_doctor_environment(monkeypatch)
    monkeypatch.setattr("sys.platform", "linux")
    elf_bytes = _arm32_eabi5_elf32()
    cfg = doctor_case(tmp_path, elf_bytes)
    auto_profile = {
        "schema": "auto-device-profile-v1",
        "profile_name": "auto/dlink/arm-test",
        "status": "verified",
        "brand": "dlink",
        "runtime": "native-proot-arm32le",
        "architecture": "arm32le",
        "protocol": "http-ascii-get-head-port80",
        "protocols": (),
        "target": "sbin/httpd",
        "target_sha256": hashlib.sha256(elf_bytes).hexdigest(),
        "firmware_sha256": "1" * 64,
        "rehost_run_id": "test",
        "supervisor_template": "generic-resident-http-daemon",
        "supervisor_config": {
            "argv": ["/sbin/httpd", "-D"],
            "port": 80,
            "readiness_path": "/",
            "readiness_statuses": [200],
            "fault_debug": False,
            "fault_debug_port": 0,
        },
        "verification": {"boot_trial": {"status": "ready"}, "ready_observed": True},
    }
    profile_path = tmp_path / "auto-profile.json"
    profile_path.write_text(json.dumps(auto_profile), encoding="utf-8")
    cfg["firmware"]["adapter"] = f"auto:{profile_path}"

    # Ensure clang probe matches arm target in doctor check
    import subprocess
    from types import SimpleNamespace
    monkeypatch.setattr(
        subprocess, "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="arm\nthumb\n", stderr=""),
    )

    result = firmware_doctor(cfg)
    assert result["status"] == "ready"
    assert result["tools"].get("qemu-arm") == "/usr/bin/qemu-arm"
    assert result["clang_backend"] is True
    assert result["capabilities"]["case"]["architecture"]["selected"] == "arm32le"


def test_arm32_daemon_runtime_probe_and_fault_parsers(tmp_path: Path) -> None:
    assert probe_unaligned_emulation("qemu-arm", "arm32le", tmp_path) == {
        "status": "not_applicable",
        "architecture": "arm32le",
    }

    words = [0] * 16
    words[0] = 0x11111111
    words[1] = 0x22222222
    words[2] = 0x33333333
    words[3] = 0x44444444
    words[13] = 0xBEFFF100
    words[14] = 0x00010400
    words[15] = 0x00010550
    payload = b"".join(struct.pack("<I", w) for w in words).hex().encode("ascii")
    regs = parse_gdb_registers(payload, little_endian=True, architecture="arm32le")
    assert regs["r0"] == 0x11111111
    assert regs["a0"] == 0x11111111
    assert regs["sp"] == 0xBEFFF100
    assert regs["lr"] == 0x00010400
    assert regs["ra"] == 0x00010400
    assert regs["pc"] == 0x00010550

    log = tmp_path / "fault.log"
    log.write_text(
        "R00=00000001 R01=41414141 R02=00000020 R03=00000000\n"
        "R13=407ff900 R14=40123450 R15=40123abc PSR=60000010\n",
        encoding="utf-8",
    )
    runtime_obj = object.__new__(DaemonRuntimeMixin)
    runtime_obj.root = tmp_path
    runtime_obj.target_rel = "missing"
    runtime_obj._mappings = []
    ctx = runtime_obj.parse_fault_context(log)
    assert ctx is not None
    assert ctx["pc"] == 0x40123ABC
    assert ctx["ra"] == 0x40123450
    assert ctx["sp"] == 0x407FF900
    assert ctx["a1"] == 0x41414141


def test_pfrm_lighttpd_boot_plan_and_auto_profile(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "pfrm2.0" / "bin").mkdir(parents=True)
    (rootfs / "pfrm2.0" / "etc").mkdir(parents=True)
    (rootfs / "pfrm2.0" / "lib" / "modules" / "lighttpd").mkdir(parents=True)
    (rootfs / "pfrm2.0" / "var" / "www").mkdir(parents=True)
    (rootfs / "pfrm2.0" / "bin" / "lighttpd").write_bytes(_arm32_eabi5_elf32())
    (rootfs / "pfrm2.0" / "var" / "www" / "platform.cgi").write_text("#!/bin/sh\n", encoding="utf-8")
    (rootfs / "pfrm2.0" / "etc" / "lighttpd.config").write_text(
        "INCLUDE_LIGHTTPD=y\n"
        "LIGHTTPD_BIN_DIR=/pfrm2.0/bin\n"
        "LIGHTTPD_MODULES_DIR=/pfrm2.0/lib/modules/lighttpd\n"
        "LIGHTTPD_ROOT_DIR=/pfrm2.0/var/www\n",
        encoding="utf-8",
    )

    plan = infer_boot_plan(rootfs, ["pfrm2.0/bin/lighttpd"])
    assert len(plan["targets"]) == 1
    tgt = plan["targets"][0]
    assert tgt["architecture"]["candidate"] == "arm32le"
    assert tgt["architecture"]["registered"] is True
    assert tgt["launch"]["argv"][:4] == ["/pfrm2.0/bin/lighttpd", "-D", "-f", "/var/lighttpd.conf"]
    assert tgt["launch"]["readiness_path"] == "/platform.cgi"
    assert tgt["launch"].get("sched_shim") is True
    assert any(item["path"] == "flash/tmp/lang.txt" for item in tgt["launch"]["runtime_state"])
    assert "/pfrm2.0/lib" in tgt["launch"]["library_path"]

    profile = build_auto_profile(
        rootfs, plan, firmware_sha256="2" * 64, rehost_run_id="r1", brand="dlink"
    )
    validate_auto_profile(profile, require_boot_trial=False)
    assert profile["runtime"] == "native-proot-arm32le"
    assert profile["architecture"] == "arm32le"
    assert profile["supervisor_config"]["sched_shim"] is True
    assert profile["supervisor_config"]["library_path"][0] == "/pfrm2.0/lib"


def test_arm32_diagnostic_syscall_probes_compile(tmp_path: Path) -> None:
    if shutil.which("clang") is None:
        pytest.skip("clang not installed")
    baseline = tmp_path / "target.elf"
    baseline.write_bytes(_arm32_eabi5_elf32())
    edit = {"site": 0x1000, "expected_hex": "00000000", "_baseline_path": str(baseline)}
    hit = CapacityPlannerMixin._patch_site_hit_proposal(edit, architecture="arm32le")
    cap = CapacityPlannerMixin._runtime_capacity_proposal(edit, 0, 128, architecture="arm32le")
    backend = architecture_backend("arm32le")
    for idx, proposal in enumerate((hit, cap)):
        src = proposal["edits"][0]["source"]
        assert "svc #0" in src
        assert "__asm__ volatile" in src
        assert "0x441" in src and "0x41" in src
        obj = backend.compile_repair(src, tmp_path / f"probe_{idx}")
        assert obj.is_file() and obj.stat().st_size > 0


def test_arm32_proposal_site_hex_and_target_label() -> None:
    assert _site_hex("92feffeb") is True
    assert _site_hex("1234") is False
    prompt = proposal_prompt(
        {"target_sha256": "a" * 64, "model_code_sites": []},
        {"signal": "SIGSEGV"},
        rounds_left=3,
        architecture="arm32le",
    )
    assert "Target: ARM32 little-endian ELF" in prompt


def test_coverage_recognizes_direct_bl_argument_flow() -> None:
    cov = CoverageMixin._marker_handler_coverage(
        {"outcome": "fatal_exit", "signal": "SIGSEGV"},
        None,
        None,
        [
            {
                "query": {"op": "argument_flow", "site": 6496, "field": "externalCpResult"},
                "answer": {
                    "op": "argument_flow",
                    "address": 6496,
                    "site": 6496,
                    "callee": "strcpy",
                    "call_sequence": "direct_bl",
                    "arguments": [],
                },
            }
        ],
    )
    assert 6496 in cov["model_inspected_fatal_calls"]


def test_shared_constraint_view_empty_hypotheses_allows_sink_guards() -> None:
    obj = object.__new__(SourceBoundaryMixin)
    obj._runtime_retired_sites = set()
    obj._source_boundary_probe_state = {}
    obj.ledger_for_target = lambda: (_ for _ in ()).throw(OSError("no ledger"))
    obj._unprobed_crash_function_sinks = lambda: []
    view = obj._shared_constraint_view(source_candidates=[], retired_downstream=[])
    assert view["hypotheses"] == []
    assert "do not nominate another downstream copy" not in view["controller_inference"]
    assert "evaluate and guard the selected buffer-copy sink site(s)" in view["controller_inference"]

    obj._semantically_rejected_sites = {0x18F4}
    obj._source_boundary_probe_state = {"0x000018f4": {"outcome": "inconclusive"}}
    view2 = obj._shared_constraint_view(
        source_candidates=[{"site": 0x18F4, "source_field": "externalCpResult", "source_evidence": "e8"}],
        retired_downstream=[],
    )
    assert view2["hypotheses"][0]["actionable"] is False
    assert view2["hypotheses"][0]["status"] == "rejected_or_inconclusive"
    assert "do not nominate another downstream copy" not in view2["controller_inference"]


def test_json_in_form_dict_equivalence_extraction_and_mutation() -> None:
    import json
    from repair_tool.firmware.equivalence import _extract_case_field_and_value
    from repair_tool.firmware.equivalence_cases import (
        _extract_control_field_value,
        build_equivalence_case,
        extract_trigger_info,
        generate_equivalence_cases,
        mutate_request_field,
        protocol_allows_payload,
    )

    plan = {
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "outcome": "fatal_exit",
        "requests": [
            {
                "id": "benign_control",
                "method": "POST",
                "path": "/platform.cgi",
                "form": {
                    "action": "duaLogout",
                    "externalCpResult": '{"clientMac":"00:11:22:33:44:55"}',
                },
                "expect": "response",
            },
            {
                "id": "trigger_overflow",
                "method": "POST",
                "path": "/platform.cgi",
                "form": {
                    "action": "duaLogout",
                    "externalCpResult": '{"clientMac":"' + ("A" * 160) + '"}',
                },
                "expect": "fatal_exit",
            },
        ],
    }

    info = extract_trigger_info(plan)
    assert info is not None
    assert info.field_name == "externalCpResult"
    assert info.field_kind == "form_dict"
    assert info.json_key == "clientMac"
    assert info.original_value == "A" * 160

    mut_norm = mutate_request_field(info, value="a" * 20)
    assert json.loads(mut_norm["form"]["externalCpResult"]) == {"clientMac": "a" * 20}

    mut_upper = mutate_request_field(info, field_name="EXTERNALCPRESULT", value="A" * 160)
    assert "externalCpResult" not in mut_upper["form"]
    assert json.loads(mut_upper["form"]["EXTERNALCPRESULT"]) == {"clientMac": "A" * 160}

    mut_sib_outer = mutate_request_field(
        info, field_name="action", value="B" * 80, replace_original_with_sibling=True,
    )
    assert json.loads(mut_sib_outer["form"]["externalCpResult"]) == {"clientMac": "1"}
    assert mut_sib_outer["form"]["action"] == "B" * 80

    assert protocol_allows_payload(info, 'bad"quote') is False
    assert protocol_allows_payload(info, "bad\x00nul") is False
    assert protocol_allows_payload(info, "safe-item_1") is True

    assert _extract_control_field_value(plan, info) == "00:11:22:33:44:55"

    bundle = generate_equivalence_cases(plan, capacity=54, sibling_fields=["clientIp"])
    eq_classes = {c["equivalence_class"] for c in bundle["attack"]}
    assert "content:xml_special" not in eq_classes
    assert "content:nul_byte" not in eq_classes
    assert "content:all_A" in eq_classes
    for case in bundle["attack"] + bundle["normal"]:
        form = case["trigger_request"]["form"]
        if case["equivalence_class"] == "normal:omitted":
            assert "externalCpResult" not in form
            continue
        key = "externalCpResult" if "externalCpResult" in form else next(
            k for k in form if k.lower() == "externalcpresult"
        )
        assert isinstance(json.loads(form[key]), dict)

    sib_case = build_equivalence_case(
        "sib",
        "attack",
        "sibling:clientIp",
        info,
        mutate_request_field(info, field_name="clientIp", value="C" * 80, replace_original_with_sibling=True),
    )
    assert _extract_case_field_and_value(sib_case, info) == ("clientIp", "C" * 80)


def test_reset_feedback_after_relocalize_drops_stale_site_errors(tmp_path: Path) -> None:
    import json
    from repair_tool.firmware.repair_stage import RepairStageMixin

    reloc = tmp_path / "relocalize"
    reloc.mkdir(parents=True)
    (reloc / "result.json").write_text(
        json.dumps({"selected_sites": [{"site": 6496, "bytes_hex": "7afeffeb"}]}),
        encoding="utf-8",
    )
    stale_feedback = {
        "stage": "repair-round-1",
        "error": "Candidate failed verification; preserve the nominated site and correct the repair behavior",
        "failure_triage": {"category": "trigger_still_crashes", "retry_scope": "relocalize"},
        "retry_scope": "relocalize",
        "rule": "A runtime marker hit proves execution, not repair.",
        "previous_attempts": [{"category": "verification_failed", "error": "The submitted model output was invalid"}],
        "internal_previous_patch_context": {"site": 6400, "callee": "strcpy"},
    }
    assert RepairStageMixin._reset_feedback_after_relocalize(tmp_path, stale_feedback) is None

    stale_same_site = {**stale_feedback, "internal_previous_patch_context": {"site": 6496}}
    assert RepairStageMixin._reset_feedback_after_relocalize(tmp_path, stale_same_site) == stale_same_site

    with_auth = {
        **stale_feedback,
        "controller_authorized_effect": {"site": 6496, "kind": "bounded_normalization"},
    }
    assert RepairStageMixin._reset_feedback_after_relocalize(tmp_path, with_auth) == {
        "stage": "relocalize",
        "controller_authorized_effect": {"site": 6496, "kind": "bounded_normalization"},
    }


def test_renamed_field_extraction_and_omitted_baseline_oracle(
    tmp_path: Path, monkeypatch,
) -> None:
    import hashlib
    from repair_tool.firmware import equivalence as eq_mod
    from repair_tool.firmware.equivalence import (
        _check_renamed_field_baseline_crash,
        _extract_case_field_and_value,
    )
    from repair_tool.firmware.equivalence_cases import (
        build_equivalence_case,
        extract_trigger_info,
        mutate_request_field,
    )

    plan = {
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "outcome": "fatal_exit",
        "requests": [
            {
                "id": "trigger_overflow",
                "method": "POST",
                "path": "/platform.cgi",
                "form": {
                    "action": "duaLogout",
                    "externalCpResult": '{"clientMac":"' + ("A" * 160) + '"}',
                },
                "expect": "fatal_exit",
            },
        ],
    }
    info = extract_trigger_info(plan)
    assert info is not None

    upper_case = build_equivalence_case(
        "eq-attack-enc-field_upper",
        "attack",
        "encoding:field_upper",
        info,
        mutate_request_field(info, field_name="EXTERNALCPRESULT", value="A" * 160),
    )
    assert _extract_case_field_and_value(upper_case, info) == ("EXTERNALCPRESULT", "A" * 160)

    mixed_name = "ExTeRnAlCpReSuLt"
    mixed_case = build_equivalence_case(
        "eq-attack-enc-field_mixed",
        "attack",
        "encoding:field_mixed",
        info,
        mutate_request_field(info, field_name=mixed_name, value="A" * 160),
    )
    assert _extract_case_field_and_value(mixed_case, info) == (mixed_name, "A" * 160)

    baseline = tmp_path / "baseline.so"
    candidate = tmp_path / "candidate.so"
    baseline.write_bytes(b"BASE")
    candidate.write_bytes(b"CAND")
    base_sha = hashlib.sha256(b"BASE").hexdigest()
    cand_sha = hashlib.sha256(b"CAND").hexdigest()

    class _FakeControl:
        def __init__(self) -> None:
            self.active_sha = cand_sha

        def restart(self, transaction: str | None = None) -> None:
            return None

        def target_sha(self) -> str:
            return self.active_sha

        def current_target(self) -> dict:
            return {"sha256": self.active_sha}

    ctrl = _FakeControl()

    def _fake_restore(_control, src: Path, _target_rel: str, transaction=None) -> None:
        ctrl.active_sha = base_sha if src == baseline else cand_sha

    monkeypatch.setattr(eq_mod, "restore", _fake_restore)
    baseline_crashes = {"val": True}

    def _fake_exec(_control, case: dict, *, phase: str, **_kwargs) -> dict:
        crashed = baseline_crashes["val"] if phase == "baseline" else False
        return {"id": case["id"], "crashed": crashed, "marker_created": False}

    monkeypatch.setattr(eq_mod, "_execute_case", _fake_exec)

    res1 = _check_renamed_field_baseline_crash(
        ctrl,
        case=upper_case,
        eq_class="encoding:field_upper",
        failing_field="EXTERNALCPRESULT",
        info=info,
        expected_sha=cand_sha,
        baseline=baseline,
        candidate=candidate,
        target_rel="pfrm2.0/lib/lua/5.1/captivePortalLib.so",
        transaction=None,
        exit_timeout=5.0,
        deadline=None,
    )
    assert res1 is not None
    assert res1["reason"] == "omitted_field_baseline_crash"
    assert res1["field"] == "EXTERNALCPRESULT"
    assert ctrl.target_sha() == cand_sha

    baseline_crashes["val"] = False
    res2 = _check_renamed_field_baseline_crash(
        ctrl,
        case=upper_case,
        eq_class="encoding:field_upper",
        failing_field="EXTERNALCPRESULT",
        info=info,
        expected_sha=cand_sha,
        baseline=baseline,
        candidate=candidate,
        target_rel="pfrm2.0/lib/lua/5.1/captivePortalLib.so",
        transaction=None,
        exit_timeout=5.0,
        deadline=None,
    )
    assert res2 is None
    assert ctrl.target_sha() == cand_sha


def test_equivalence_relocalize_allows_multisite_copatch_and_keeps_feedback(
    tmp_path: Path,
) -> None:
    import json
    from repair_tool.firmware.repair_stage import RepairStageMixin
    from repair_tool.firmware.source_boundary import SourceBoundaryMixin

    class _DummyReloc(SourceBoundaryMixin):
        def __init__(self) -> None:
            self._semantically_rejected_sites = {0x9999}
            self._runtime_not_observed_sites = {0x19B8}
            self._runtime_retired_sites = {0x1900}

        @staticmethod
        def _query_address(value):
            if isinstance(value, int) and not isinstance(value, bool):
                return value
            if isinstance(value, str):
                try:
                    return int(value, 0)
                except ValueError:
                    return None
            return None

        @staticmethod
        def _neutral_fault_context(ctx):
            return ctx

    dummy = _DummyReloc()
    eq_fb = {
        "verification_class": "validation_failed_equivalence",
        "equivalence_class": "mutation:power_len",
        "minimized_length": 512,
    }
    fb = {
        "stage": "repair-round-3",
        "category": "validation_failed_equivalence",
        "failure_triage": {"category": "validation_failed_equivalence", "retry_scope": "relocalize"},
        "equivalence_feedback": eq_fb,
        "partially_effective_sites": ["0x00001960"],
        "stacked_overflow_guidance": "Pair upstream and downstream sites.",
        "internal_previous_patch_context": {"site": 0x1960},
    }
    safe = dummy._safe_relocalization_feedback(fb)
    assert 0x1900 not in safe["rejected_sites"]
    assert 0x1960 not in safe["rejected_sites"]
    assert safe["rejected_sites"] == [0x19B8, 0x9999]
    assert safe["equivalence_feedback"] == eq_fb
    assert safe["partially_effective_sites"] == ["0x00001960"]
    assert "multiple call sites" in safe["relocalization_rule"]

    reloc = tmp_path / "relocalize"
    reloc.mkdir(parents=True)
    (reloc / "result.json").write_text(
        json.dumps({"selected_sites": [{"site": 0x1900}, {"site": 0x1960}]}),
        encoding="utf-8",
    )
    next_fb = RepairStageMixin._reset_feedback_after_relocalize(tmp_path, fb)
    assert next_fb == {
        "stage": "relocalize",
        "equivalence_feedback": eq_fb,
        "note": (
            "Relocalized to a multi-site set after equivalence failure; "
            "propose coordinated wrappers covering every selected site."
        ),
    }


def test_release_runtime_solo_rejections_preserves_true_semantic_rejections() -> None:
    from repair_tool.firmware.repair_stage import RepairStageMixin

    obj = object.__new__(RepairStageMixin)
    obj._semantically_rejected_sites = {0x1900, 0x2000}
    obj._runtime_solo_rejected_sites = {0x1900}
    obj._release_runtime_solo_rejections()
    assert obj._semantically_rejected_sites == {0x2000}
    assert obj._runtime_solo_rejected_sites == set()


