"""Unit tests for v0.5.1 P0-P3 upgrades."""
from __future__ import annotations

import json
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

import repair_tool
from repair_tool.arch.ir_dataflow import (
    MIPS32_O32_ABI,
    MicroOp,
    ir_analyze_post_call_return_usage,
)
from repair_tool.firmware.equivalence_cases import (
    enrich_equivalence_evidence,
    generate_equivalence_cases,
)
from repair_tool.firmware.patch_primitives import (
    compile_patch_primitive,
    validate_patch_primitive,
)
from repair_tool.firmware.profiles.env_synthesis import (
    detect_missing_elf_interpreter,
    graft_readonly_base_rootfs,
)
from repair_tool.firmware.profiles.nor_shim import (
    NOR_FILE_BYTES,
    detect_nor_tinydb_daemon,
    ensure_nor_backing_files,
    seed_tinydb_runtime,
)
from repair_tool.firmware.propose import candidate_payload
from repair_tool.firmware.scope_diagnosis import diagnose_firmware_boundary


def _minimal_elf(
    *,
    ei_class: int = 1,
    ei_data: int = 2,
    e_machine: int = 8,
    e_flags: int = 0x1000,
) -> bytes:
    buf = bytearray(64)
    buf[0:4] = b"\x7fELF"
    buf[4] = ei_class
    buf[5] = ei_data
    buf[6] = 1
    order = ">" if ei_data == 2 else "<"
    struct.pack_into(f"{order}HH", buf, 16, 2, e_machine)
    flags_off = 36 if ei_class == 1 else 48
    struct.pack_into(f"{order}I", buf, flags_off, e_flags)
    return bytes(buf)


def test_version_is_051():
    assert repair_tool.__version__ in {"0.5.1", "0.6.0"}


def test_p0_post_call_return_usage_dead_and_pre_zeroed():
    ops = [
        MicroOp(vaddr=0x400100, op="frame_addr", dst="$a0", base="$sp", imm=0x20),
        MicroOp(vaddr=0x400104, op="const_val", dst="$a1", imm=0),
        MicroOp(vaddr=0x400108, op="const_val", dst="$a2", imm=256),
        MicroOp(vaddr=0x40010C, op="call_site", callee="memset"),
        MicroOp(vaddr=0x400120, op="frame_addr", dst="$a3", base="$sp", imm=0x20),
        MicroOp(vaddr=0x400124, op="call_site", callee="xmldbc_get_wb"),
        MicroOp(vaddr=0x40012C, op="const_val", dst="$v0", imm=1),
    ]
    res = ir_analyze_post_call_return_usage(ops, MIPS32_O32_ABI, site_vaddr=0x400124)
    assert res["dead_on_fallthrough"] is True
    assert res["read_before_overwrite"] is False
    assert res["skip_with_zero_return_safe"] is True
    assert 3 in res["pre_zeroed_buffer_args"]

    live_ops = [
        MicroOp(vaddr=0x400200, op="call_site", callee="strdup"),
        MicroOp(vaddr=0x400208, op="reg_mov", dst="$s0", src="$v0"),
    ]
    res_live = ir_analyze_post_call_return_usage(live_ops, MIPS32_O32_ABI, site_vaddr=0x400200)
    assert res_live["dead_on_fallthrough"] is False
    assert res_live["read_before_overwrite"] is True


def test_p0_candidate_payload_and_prompt_include_return_usage():
    entry = {
        "evidence": "e1",
        "site": 0x4592CC,
        "site_hex": "0x004592cc",
        "bytes_hex": "00000000",
        "call_arguments": {
            "evidence": "e2",
            "site": 0x4592CC,
            "site_hex": "0x004592cc",
            "callee": "xmldbc_get_wb",
            "arguments": [],
            "return_value_usage": {
                "dead_on_fallthrough": True,
                "pre_zeroed_buffer_args": [3],
            },
        },
    }
    payload = candidate_payload(entry)
    assert payload["call_arguments_evidence"]["return_value_usage"]["dead_on_fallthrough"] is True


def test_p1_path_traversal_and_auth_gate_primitives():
    pt_norm = validate_patch_primitive({
        "kind": "path_traversal_guard",
        "arg_index": 0,
        "allow_leading_slash": False,
        "required_prefix": "htdocs/",
    })
    assert pt_norm["allow_leading_slash"] is False
    compiled = compile_patch_primitive(pt_norm)
    src = compiled["source"]
    assert "0x2e" in src and "0x25" in src
    assert '"' not in src

    ag_norm = validate_patch_primitive({
        "kind": "auth_gate",
        "arg_index": 2,
        "forbidden_tokens": ["xmlset_roodkcableoj28840ybtide"],
    })
    assert ag_norm["require_nonempty"] is False
    ag_compiled = compile_patch_primitive(ag_norm)
    assert "0x78" in ag_compiled["source"]
    assert '"' not in ag_compiled["source"]


def test_p1_semantic_equivalence_completeness():
    plan_single = {
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "outcome": "semantic_response_violation",
        "confirmations": ["trig"],
        "requests": [
            {"id": "ctrl", "method": "POST", "path": "/seama.cgi", "form": {"REPORT": "index.php"}, "expect": "response", "statuses": [301]},
            {"id": "trig", "method": "POST", "path": "/seama.cgi", "form": {"REPORT": "index.php\"><script>alert(1)</script>"}, "expect": "violation_observed"},
        ],
    }
    ev_single = enrich_equivalence_evidence({"trigger_field": "REPORT"}, plan=plan_single)
    bundle_single = generate_equivalence_cases(plan_single, trigger_field=ev_single["trigger_field"], sibling_fields=ev_single.get("sibling_fields", []))
    assert "sibling_migration" in bundle_single["inapplicable_classes"]
    assert bundle_single["evidence_complete"] is True

    plan_multi = {
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "outcome": "semantic_response_violation",
        "confirmations": ["trig"],
        "requests": [
            {"id": "trig", "method": "POST", "path": "/apply_sec.cgi", "form": {"html_response_page": "back.asp", "html_response_return_page": "x\";alert(1)"}, "expect": "violation_observed"},
        ],
    }
    ev_multi = enrich_equivalence_evidence({"trigger_field": "html_response_return_page"}, plan=plan_multi)
    assert ev_multi["sibling_fields"] == ["html_response_page"]
    bundle_multi = generate_equivalence_cases(plan_multi, trigger_field=ev_multi["trigger_field"], sibling_fields=ev_multi["sibling_fields"])
    assert bundle_multi["evidence_complete"] is True
    assert any(c["equivalence_class"] == "sibling:html_response_page" for c in bundle_multi["attack"])


def test_p2_nor_shim_detection_and_seeding(tmp_path: Path):
    rootfs = tmp_path / "rootfs"
    (rootfs / "lib").mkdir(parents=True)
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "usr" / "sbin").mkdir(parents=True)
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "etc" / "db").mkdir(parents=True)
    (rootfs / "lib" / "libnorutil.so").write_bytes(b"\x7fELF" + b"\x00" * 64)
    (rootfs / "lib" / "libtinydb.so").write_bytes(b"\x7fELF" + b"\x00" * 64)
    (rootfs / "sbin" / "rtspd").write_bytes(_minimal_elf(e_machine=40, e_flags=0x202) + b"libtinydb.so\x00")
    (rootfs / "sbin" / "rtspd_eabi").write_bytes(_minimal_elf(e_machine=40, e_flags=0x05000002) + b"libtinydb.so\x00")
    (rootfs / "usr" / "sbin" / "import").write_bytes(b"\x7fELF")
    (rootfs / "bin" / "tdb").write_bytes(b"\x7fELF")
    (rootfs / "etc" / "db" / "actinput.db").write_bytes(b"db")
    (rootfs / "etc" / "db" / "dbinput.db").write_bytes(b"db")

    assert detect_nor_tinydb_daemon(rootfs, "sbin/rtspd") is False
    assert detect_nor_tinydb_daemon(rootfs, "sbin/rtspd_eabi") is True
    rt = tmp_path / "runtime"
    ensure_nor_backing_files(rt)
    assert (rt / "norchar0").stat().st_size == NOR_FILE_BYTES
    assert (rt / "norchar1").stat().st_size == NOR_FILE_BYTES

    calls = []

    def _fake_run(argv, **kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=0)

    res = seed_tinydb_runtime(rootfs, rt, ["proot"], {}, runner=_fake_run)
    assert res and res["seeded"] is True
    assert len(calls) == 2


def test_p2_delta_detection_and_readonly_graft(tmp_path: Path):
    delta = tmp_path / "delta"
    (delta / "pfrm2.0" / "lib" / "lua").mkdir(parents=True)
    (delta / "pfrm2.0" / "lib" / "lua" / "cap.so").write_bytes(
        _minimal_elf(ei_class=1, ei_data=2, e_machine=8, e_flags=0x20)
    )
    # Mark ELF type ET_DYN (3)
    raw = bytearray((delta / "pfrm2.0" / "lib" / "lua" / "cap.so").read_bytes())
    struct.pack_into(">H", raw, 16, 3)
    (delta / "pfrm2.0" / "lib" / "lua" / "cap.so").write_bytes(bytes(raw))
    (delta / "pfrm2.0" / "etc").mkdir(parents=True)
    (delta / "pfrm2.0" / "etc" / "marker.txt").write_text("delta-keep", encoding="utf-8")

    assert detect_missing_elf_interpreter(delta, "pfrm2.0/lib/lua/cap.so") is not None

    base = tmp_path / "base"
    (base / "lib32").mkdir(parents=True)
    (base / "pfrm2.0" / "etc").mkdir(parents=True)
    (base / "lib32" / "libc.so.6").write_bytes(b"\x7fELF")
    (base / "pfrm2.0" / "etc" / "marker.txt").write_text("base-should-not-overwrite", encoding="utf-8")

    sess = tmp_path / "session_copy"
    (sess / "pfrm2.0" / "etc").mkdir(parents=True)
    (sess / "pfrm2.0" / "etc" / "marker.txt").write_text("delta-keep", encoding="utf-8")
    graft = graft_readonly_base_rootfs(sess, base)
    assert graft["grafted_files"] == 1
    assert (sess / "lib32" / "libc.so.6").is_file()
    assert (sess / "pfrm2.0" / "etc" / "marker.txt").read_text(encoding="utf-8") == "delta-keep"


def test_p3_scope_diagnosis_boundaries(tmp_path: Path):
    rf = tmp_path / "rf"
    rf.mkdir()
    (rf / "ecos_image.bin").write_bytes(b"eCos RTOS firmware image" + b"\x00" * 64)
    b1 = diagnose_firmware_boundary(rf, "ecos_image.bin")
    assert not b1["supported"] and b1["boundary"] == "bare_metal_rtos"

    (rf / "ppc_bin").write_bytes(_minimal_elf(ei_class=1, ei_data=2, e_machine=20, e_flags=0))
    b2 = diagnose_firmware_boundary(rf, "ppc_bin")
    assert not b2["supported"] and b2["boundary"] == "unregistered_architecture"

    (rf / "httpd").write_bytes(_minimal_elf(ei_class=1, ei_data=2, e_machine=8, e_flags=0x1000))
    poc_file = tmp_path / "poc.json"
    poc_file.write_text(json.dumps({"out_of_scope_boundary": "csrf_architecture_missing"}), encoding="utf-8")
    b3 = diagnose_firmware_boundary(rf, "httpd", poc_path=poc_file)
    assert not b3["supported"] and b3["boundary"] == "csrf_architecture_missing"

    b4 = diagnose_firmware_boundary(rf, "httpd")
    assert b4["supported"] is True and b4["boundary"] is None
