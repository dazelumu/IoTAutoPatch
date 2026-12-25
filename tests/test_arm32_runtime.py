"""ARM32 runtime registration, doctor checks, fault parsing, and pfrm2.0 boot-plan tests."""
from __future__ import annotations

import hashlib
import json
import shutil
import struct
from pathlib import Path

import pytest

from repair_tool.arch.registry import architecture_backend
from repair_tool.firmware.site_probe import SiteProbeMixin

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
    hit = SiteProbeMixin._patch_site_hit_proposal(edit, architecture="arm32le")
    backend = architecture_backend("arm32le")
    src = hit["edits"][0]["source"]
    assert "svc #0" in src
    assert "__asm__ volatile" in src
    assert "0x441" in src and "0x41" in src
    obj = backend.compile_repair(src, tmp_path / "probe_hit")
    assert obj.is_file() and obj.stat().st_size > 0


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


def test_arm32_pic_gotoff_string_xref_resolution(tmp_path: Path) -> None:
    # Build minimal ARM32LE ELF with .text containing:
    #   0x1000: ldr r1, [pc, #0x10]  (loads 0x9000 -> pool at 0x1018)
    #   0x1004: add r1, pc, r1       (r1 = 0x100c + 0x9000 = 0xa00c GOT base)
    #   0x1008: ldr r3, [pc, #0x0c]  (loads -0x8000 -> pool at 0x101c)
    #   0x100c: add r6, r1, r3       (r6 = 0xa00c - 0x8000 = 0x200c target string)
    #   0x1010: bx lr
    #   0x1014: nop
    #   0x1018: .word 0x00009000
    #   0x101c: .word 0xffff8000
    def _ldr_pc(rd: int, imm: int) -> int:
        return 0xE59F0000 | (rd << 12) | imm

    def _add_reg(rd: int, rn: int, rm: int) -> int:
        return 0xE0800000 | (rn << 16) | (rd << 12) | rm

    code_words = [
        _ldr_pc(1, 0x10),        # 0x1000
        _add_reg(1, 15, 1),      # 0x1004: r1 = 0x100c + 0x9000 = 0xa00c
        _ldr_pc(3, 0x0C),        # 0x1008
        _add_reg(6, 1, 3),       # 0x100c: r6 = 0xa00c + (-0x8000) = 0x200c
        0xE12FFF1E,              # 0x1010: bx lr
        0xE1A00000,              # 0x1014: nop
        0x00009000,              # 0x1018: literal
        0xFFFF8000,              # 0x101c: literal
    ]
    code_bytes = b"".join(struct.pack("<I", w) for w in code_words)
    e_ehsize, e_phentsize, e_phnum = 52, 32, 1
    phoff = e_ehsize
    text_off = phoff + e_phentsize
    ident = b"\x7fELF" + bytes((1, 1, 1)) + b"\x00" * 9
    header = struct.pack(
        "<HHIIIIIHHHHHH",
        3, 40, 1, 0x1000, phoff, 0, 0x05000002, e_ehsize, e_phentsize, e_phnum, 40, 0, 0,
    )
    ph = struct.pack("<IIIIIIII", 1, text_off, 0x1000, 0x1000, len(code_bytes), len(code_bytes), 5, 0x1000)
    elf_path = tmp_path / "pic_gotoff.so"
    elf_path.write_bytes(ident + header + ph + code_bytes)
    with architecture_backend("arm32le").analyze_elf(elf_path) as analysis:
        refs = analysis.data_references(0x200C)
    assert any(r["kind"] == "pic_gotoff_add" and r["vaddr"] == 0x100C for r in refs)

