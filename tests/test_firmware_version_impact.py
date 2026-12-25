"""Tests for vulnerability evidence signature extraction and L0-L3 version impact assessment."""
from __future__ import annotations

import json
import os
import struct
import sys
from pathlib import Path

import pytest

from repair_tool.cli import main as cli_main
from repair_tool.errors import RepairError
from repair_tool.firmware.version_impact import (
    VERSION_IMPACT_REPORT_SCHEMA,
    assess_single_target,
    assess_version_impact,
    load_impact_targets_manifest,
)
from repair_tool.firmware.vuln_signature import (
    VULN_SIGNATURE_SCHEMA,
    extract_signature_from_case,
    extract_signature_from_run,
    load_or_extract_signature,
    validate_vuln_signature,
    write_run_vuln_signature,
)
from repair_tool.storage import sha

ROOT = Path(__file__).resolve().parents[1]


def _build_synthetic_elf32(
    *,
    endian: str,
    e_machine: int,
    e_flags: int,
    base_vaddr: int,
    text_bytes: bytes,
    rodata_bytes: bytes,
    symbols: list[tuple[str, int, int, int]],
    rodata_vaddr: int,
    text_vaddr: int,
) -> bytes:
    """Build a minimal valid ELF32 image with .text, .rodata, .symtab, .strtab, .shstrtab."""
    assert text_vaddr >= base_vaddr and rodata_vaddr >= text_vaddr + len(text_bytes)
    text_off = text_vaddr - base_vaddr
    rodata_off = rodata_vaddr - base_vaddr
    rodata_end_off = rodata_off + len(rodata_bytes)

    strtab = bytearray(b"\x00")
    sym_entries = [b"\x00" * 16]
    for name, value, size, info in symbols:
        name_off = len(strtab)
        strtab.extend(name.encode("ascii") + b"\x00")
        sym_entries.append(struct.pack(endian + "IIIBBH", name_off, value, size, info, 0, 1))
    symtab_bytes = b"".join(sym_entries)

    shstr_names = ["", ".text", ".rodata", ".symtab", ".strtab", ".shstrtab"]
    shstrtab = bytearray()
    sh_name_offs: dict[str, int] = {}
    for name in shstr_names:
        sh_name_offs[name] = len(shstrtab)
        shstrtab.extend(name.encode("ascii") + b"\x00")

    symtab_off = (rodata_end_off + 3) & ~3
    strtab_off = symtab_off + len(symtab_bytes)
    shstrtab_off = strtab_off + len(strtab)
    shoff = (shstrtab_off + len(shstrtab) + 3) & ~3
    total_size = shoff + 6 * 40

    image = bytearray(total_size)
    # ELF32 header (52 bytes) + 1 PT_LOAD phdr (32 bytes at offset 52)
    ei_data = 2 if endian == ">" else 1
    e_ident = b"\x7fELF\x01" + bytes([ei_data, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        endian + "HHIIIIIHHHHHH",
        2,              # ET_EXEC
        e_machine,
        1,              # EV_CURRENT
        text_vaddr,     # e_entry
        52,             # e_phoff
        shoff,          # e_shoff
        e_flags,        # e_flags
        52,             # e_ehsize
        32,             # e_phentsize
        1,              # e_phnum
        40,             # e_shentsize
        6,              # e_shnum
        5,              # e_shstrndx
    )
    phdr = struct.pack(
        endian + "IIIIIIII",
        1,              # PT_LOAD
        0,              # p_offset
        base_vaddr,     # p_vaddr
        base_vaddr,     # p_paddr
        rodata_end_off, # p_filesz
        rodata_end_off, # p_memsz
        5,              # PF_R | PF_X
        0x1000,         # p_align
    )
    image[0:52] = ehdr
    image[52:84] = phdr
    image[text_off:text_off + len(text_bytes)] = text_bytes
    image[rodata_off:rodata_off + len(rodata_bytes)] = rodata_bytes
    image[symtab_off:symtab_off + len(symtab_bytes)] = symtab_bytes
    image[strtab_off:strtab_off + len(strtab)] = strtab
    image[shstrtab_off:shstrtab_off + len(shstrtab)] = shstrtab

    shdrs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sh_name_offs[".text"], 1, 6, text_vaddr, text_off, len(text_bytes), 0, 0, 4, 0),
        (sh_name_offs[".rodata"], 1, 2, rodata_vaddr, rodata_off, len(rodata_bytes), 0, 0, 4, 0),
        (sh_name_offs[".symtab"], 2, 0, 0, symtab_off, len(symtab_bytes), 4, 1, 4, 16),
        (sh_name_offs[".strtab"], 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0),
        (sh_name_offs[".shstrtab"], 3, 0, 0, shstrtab_off, len(shstrtab), 0, 0, 1, 0),
    ]
    for idx, fields in enumerate(shdrs):
        off = shoff + idx * 40
        image[off:off + 40] = struct.pack(endian + "IIIIIIIIII", *fields)
    return bytes(image)


def _mips32be_binary(
    *,
    rodata_str: str = "clientMac",
    func_name: str = "lua_duaLogoutInfoGet",
    callee_name: str = "strcpy",
    pre_guard_name: str | None = None,
) -> bytes:
    """Create a synthetic MIPS32BE ELF32 executable with literal xref + direct_jal calls."""
    base = 0x00400000
    text_vaddr = 0x00401000
    rodata_vaddr = 0x00402000
    rodata = rodata_str.encode("ascii") + b"\x00"

    func_start = text_vaddr
    stub_callee_vaddr = text_vaddr + 0x100
    stub_guard_vaddr = text_vaddr + 0x120

    def jal(target: int) -> int:
        return (3 << 26) | ((target >> 2) & 0x03FFFFFF)

    def lui(rt: int, imm: int) -> int:
        return (0x0F << 26) | (rt << 16) | (imm & 0xFFFF)

    def addiu(rt: int, rs: int, imm: int) -> int:
        return (0x09 << 26) | (rs << 21) | (rt << 16) | (imm & 0xFFFF)

    str_hi = (rodata_vaddr >> 16) & 0xFFFF
    str_lo = rodata_vaddr & 0xFFFF
    if str_lo & 0x8000:
        str_hi = (str_hi + 1) & 0xFFFF

    words = [
        addiu(29, 29, -64),     # addiu $sp, $sp, -64
        lui(5, str_hi),         # lui $a1, hi(str)
        addiu(5, 5, str_lo),    # addiu $a1, $a1, lo(str)
        addiu(4, 29, 16),       # addiu $a0, $sp, 16
    ]
    if pre_guard_name is not None:
        words.extend([jal(stub_guard_vaddr), 0])
    words.extend([
        jal(stub_callee_vaddr),
        0,                      # nop delay slot
        0x03E00008,             # jr $ra
        addiu(29, 29, 64),      # addiu $sp, $sp, 64
    ])

    text_buf = bytearray(0x160)
    for idx, w in enumerate(words):
        struct.pack_into(">I", text_buf, idx * 4, w)
    # Stub functions: jr $ra; nop
    for off in (0x100, 0x120):
        struct.pack_into(">II", text_buf, off, 0x03E00008, 0)

    symbols = [
        (func_name, func_start, 0x80, 0x12),
        (callee_name, stub_callee_vaddr, 8, 0x12),
    ]
    if pre_guard_name is not None:
        symbols.append((pre_guard_name, stub_guard_vaddr, 8, 0x12))

    return _build_synthetic_elf32(
        endian=">",
        e_machine=8,
        e_flags=0x50001007,
        base_vaddr=base,
        text_bytes=bytes(text_buf),
        rodata_bytes=rodata,
        symbols=symbols,
        text_vaddr=text_vaddr,
        rodata_vaddr=rodata_vaddr,
    )


def _arm32le_binary(
    *,
    rodata_str: str = "clientMac",
    func_name: str = "lua_duaLogoutInfoGet",
    callee_name: str = "strcpy",
    pre_guard_name: str | None = None,
) -> bytes:
    """Create a synthetic ARM32LE ELF32 executable with literal pool xref + BL call."""
    base = 0x00010000
    text_vaddr = 0x00011000
    rodata_vaddr = 0x00012000
    rodata = rodata_str.encode("ascii") + b"\x00"

    func_start = text_vaddr
    stub_callee_vaddr = text_vaddr + 0x100
    stub_guard_vaddr = text_vaddr + 0x120

    def bl(cur: int, target: int) -> int:
        imm24 = ((target - (cur + 8)) >> 2) & 0x00FFFFFF
        return 0xEB000000 | imm24

    text_buf = bytearray(0x160)
    # 0x00: push {r4, lr}; 0x04: sub sp, sp, #64; 0x08: add r0, sp, #16
    # 0x0c: ldr r1, [pc, #0x20] -> literal pool at cur + 8 + 0x20 = 0x34
    insns = [
        (0x00, 0xE92D4010),
        (0x04, 0xE24DD040),
        (0x08, 0xE28D0010),
        (0x0C, 0xE59F1020),
    ]
    cursor = 0x10
    if pre_guard_name is not None:
        insns.append((cursor, bl(text_vaddr + cursor, stub_guard_vaddr)))
        cursor += 4
    insns.append((cursor, bl(text_vaddr + cursor, stub_callee_vaddr)))
    cursor += 4
    insns.append((cursor, 0xE28DD040))  # add sp, sp, #64
    insns.append((cursor + 4, 0xE8BD8010))  # pop {r4, pc}
    insns.append((0x34, rodata_vaddr))  # literal pool word
    for off, w in insns:
        struct.pack_into("<I", text_buf, off, w)
    # Stub functions: bx lr
    struct.pack_into("<I", text_buf, 0x100, 0xE12FFF1E)
    struct.pack_into("<I", text_buf, 0x120, 0xE12FFF1E)

    symbols = [
        (func_name, func_start, 0x80, 0x12),
        (callee_name, stub_callee_vaddr, 4, 0x12),
    ]
    if pre_guard_name is not None:
        symbols.append((pre_guard_name, stub_guard_vaddr, 4, 0x12))

    return _build_synthetic_elf32(
        endian="<",
        e_machine=40,
        e_flags=0x05000002,
        base_vaddr=base,
        text_bytes=bytes(text_buf),
        rodata_bytes=rodata,
        symbols=symbols,
        text_vaddr=text_vaddr,
        rodata_vaddr=rodata_vaddr,
    )


def test_extract_signatures_from_real_case_archives() -> None:
    c1 = extract_signature_from_case(ROOT / "cases/dlink/dir825b-2.03/cve-2025-6291")
    assert c1["schema"] == VULN_SIGNATURE_SCHEMA
    assert c1["target_rel"] == "sbin/httpd"
    assert c1["architecture"] == "mips32be"
    assert c1["oracle"]["outcome"] == "fatal_exit"
    assert 64 in c1["patch_guards"]["max_lengths"]

    c2 = extract_signature_from_case(ROOT / "cases/dlink/go-rt-ac750-a1-1.01b03/cve-2024-27683")
    assert c2["target_rel"] == "htdocs/cgibin"
    assert "hnap_main" in c2["elf_anchors"]["functions"]
    assert 48 in c2["patch_guards"]["max_lengths"]
    assert "HTTP_SOAPACTION" in c2["oracle"]["trigger_fields"]

    c3 = extract_signature_from_case(ROOT / "cases/dlink/dsr-150n-a1-3.17b901c/cve-2024-57376")
    assert c3["architecture"] == "arm32le"
    assert len(c3["elf_anchors"]["sites"]) == 2
    assert c3["patch_guards"]["max_lengths"] == [50, 512]
    assert "clientMac" in c3["oracle"]["trigger_fields"]

    c4 = extract_signature_from_case(ROOT / "cases/dlink/dir-865l-a1-1.00b24/cve-2018-6530")
    assert "system" in c4["elf_anchors"]["callees"]
    assert "sprintf" in c4["elf_anchors"]["producer_callees"]
    assert ";" in c4["patch_guards"]["blocked_chars"]

    c5 = extract_signature_from_case(ROOT / "cases/dlink/dcs-5615/cve-2026-11497")
    assert c5["target_kind"] == "text_file"
    assert c5["target_rel"] == "etc/conf.d/boa/boa.conf"
    assert isinstance(c5["text_anchors"]["text_policy"], dict)


def test_extract_and_write_run_vuln_signature(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-001"
    (run_dir / "final").mkdir(parents=True)
    (run_dir / "evidence").mkdir()
    (run_dir / "poc-analysis").mkdir()
    (run_dir / "rounds" / "001").mkdir(parents=True)

    base_sha = "a" * 64
    cand_sha = "b" * 64
    (run_dir / "report.json").write_text(json.dumps({
        "run_id": "run-001",
        "status": "validated_candidate",
        "target": "htdocs/cgibin",
        "patch_record": {
            "sites": [0x401200],
            "baseline_sha256": base_sha,
            "candidate_sha256": cand_sha,
            "artifacts": [{"site": 0x401200, "source": "repair.c"}],
        },
    }), encoding="utf-8")
    (run_dir / "config.json").write_text(json.dumps({
        "firmware": {
            "target": "htdocs/cgibin",
            "architecture": "mips32le",
            "protocol": "http-ascii-soap-multi-port",
        }
    }), encoding="utf-8")
    (run_dir / "poc-analysis" / "plan.json").write_text(json.dumps({
        "outcome": "command_injection_marker",
        "requests": [{
            "id": "trig",
            "method": "POST",
            "path": "/soap.cgi?service=WANIPConn1;>Q;",
            "marker": "/var/Q",
        }],
    }), encoding="utf-8")
    (run_dir / "rounds" / "001" / "repair.c").write_text(
        "int repair_entry(const char *s){ for(int i=0; i<256; i++){ if(!s[i]) return 0; if(s[i]==';' || s[i]==0x7c) return 1; } return 0; }",
        encoding="utf-8",
    )
    (run_dir / "evidence" / "evidence-ledger.json").write_text(json.dumps([
        {
            "id": "e1",
            "status": "answered",
            "query": {"op": "request_source_dataflow", "field": "service"},
            "answer": {
                "field": "service",
                "input_lookups": [],
                "direct_source_consumers": [{
                    "callee": "system",
                    "site": 0x401200,
                    "site_hex": "0x00401200",
                    "function": {"name": "soapcgi_main", "start": 0x401000, "end": 0x401300},
                }],
            },
        },
        {
            "id": "e2",
            "kind": "model_code_site",
            "site": 0x401200,
            "callee": "system",
            "function": {"name": "soapcgi_main", "start": 0x401000, "end": 0x401300},
        },
    ]), encoding="utf-8")

    out_path = write_run_vuln_signature(run_dir)
    assert out_path == run_dir / "final" / "vuln-signature.json"
    assert out_path.is_file()
    sig = load_or_extract_signature(run_dir)
    assert sig["elf_anchors"]["functions"] == ["soapcgi_main"]
    assert sig["elf_anchors"]["repair_graph_summary"] is None
    assert ";" in sig["patch_guards"]["blocked_chars"]
    assert "|" in sig["patch_guards"]["blocked_chars"]

    # Non-validated run must not emit a signature unless explicitly requested.
    failed_dir = tmp_path / "run-fail"
    failed_dir.mkdir()
    (failed_dir / "report.json").write_text(json.dumps({"status": "localization_failed"}), encoding="utf-8")
    assert write_run_vuln_signature(failed_dir) is None
    with pytest.raises(RepairError):
        extract_signature_from_run(failed_dir)


def test_l0_sha_symlink_delta_and_text_policy_impact(tmp_path: Path) -> None:
    sig_boa = extract_signature_from_case(ROOT / "cases/dlink/dcs-5615/cve-2026-11497")

    vuln_fs = tmp_path / "fs-vuln"
    (vuln_fs / "bin").mkdir(parents=True)
    (vuln_fs / "lib").mkdir(parents=True)
    (vuln_fs / "etc" / "conf.d" / "boa").mkdir(parents=True)
    (vuln_fs / "etc" / "conf.d" / "boa" / "boa.conf").write_text("User root\nGroup root\n", encoding="utf-8")

    patched_fs = tmp_path / "fs-patched"
    (patched_fs / "bin").mkdir(parents=True)
    (patched_fs / "lib").mkdir(parents=True)
    (patched_fs / "etc" / "conf.d" / "boa").mkdir(parents=True)
    (patched_fs / "etc" / "conf.d" / "boa" / "boa.conf").write_text("User nobody\nGroup nogroup\n", encoding="utf-8")

    absent_fs = tmp_path / "fs-absent"
    (absent_fs / "bin").mkdir(parents=True)
    (absent_fs / "lib").mkdir(parents=True)

    delta_fs = tmp_path / "fs-delta"
    (delta_fs / "etc").mkdir(parents=True)

    assert assess_single_target(sig_boa, rootfs=vuln_fs)["verdict"] == "static_likely_affected"
    assert assess_single_target(sig_boa, rootfs=patched_fs)["verdict"] == "static_likely_patched"
    assert assess_single_target(sig_boa, rootfs=absent_fs)["verdict"] == "confirmed_absent"
    assert assess_single_target(sig_boa, rootfs=delta_fs)["verdict"] == "inconclusive_boundary"

    # Exact SHA256 matching & symlink alias resolution.
    bin_sig = validate_vuln_signature({
        "schema": VULN_SIGNATURE_SCHEMA,
        "source_kind": "manual",
        "target_kind": "elf",
        "target_rel": "www/cgi-bin/soap.cgi",
        "architecture": "mips32be",
        "baseline_sha256": None,
        "candidate_sha256": None,
        "oracle": {"outcome": "fatal_exit", "trigger_fields": ["service"], "source_literals": ["service"]},
        "elf_anchors": {"functions": ["soapcgi_main"], "sites": [], "callees": ["system"], "producer_callees": []},
        "patch_guards": {"max_lengths": [], "blocked_chars": [";"], "blocked_tokens": [], "primitive_kinds": []},
        "text_anchors": {"text_policy": None, "edits": []},
    })
    fs_link = tmp_path / "fs-link"
    (fs_link / "htdocs").mkdir(parents=True)
    (fs_link / "www" / "cgi-bin").mkdir(parents=True)
    (fs_link / "bin").mkdir()
    (fs_link / "lib").mkdir()
    cgibin = fs_link / "htdocs" / "cgibin"
    cgibin.write_bytes(b"baseline-bytes")
    if os.name != "nt":
        (fs_link / "www" / "cgi-bin" / "soap.cgi").symlink_to("../../htdocs/cgibin")
    else:
        # On Windows without symlink privileges, test exact direct match via candidate SHA256 too.
        (fs_link / "www" / "cgi-bin" / "soap.cgi").write_bytes(b"baseline-bytes")

    bin_sig["baseline_sha256"] = sha(cgibin)
    bin_sig["candidate_sha256"] = sha_cand = "f" * 64
    res_base = assess_single_target(bin_sig, rootfs=fs_link)
    assert res_base["verdict"] == "confirmed_exact_baseline"

    cand_fs = tmp_path / "fs-cand"
    (cand_fs / "bin").mkdir(parents=True)
    (cand_fs / "lib").mkdir()
    (cand_fs / "www" / "cgi-bin").mkdir(parents=True)
    (cand_fs / "www" / "cgi-bin" / "soap.cgi").write_bytes(b"patched-bytes")
    bin_sig["candidate_sha256"] = sha(cand_fs / "www" / "cgi-bin" / "soap.cgi")
    assert sha_cand != bin_sig["candidate_sha256"]
    assert assess_single_target(bin_sig, rootfs=cand_fs)["verdict"] == "confirmed_exact_patched"


def test_l1_l2_cross_version_and_cross_arch_elf_homology(tmp_path: Path) -> None:
    pytest.importorskip("elftools")

    sig = validate_vuln_signature({
        "schema": VULN_SIGNATURE_SCHEMA,
        "source_kind": "manual",
        "target_kind": "elf",
        "target_rel": "lib/captivePortalLib.so",
        "architecture": "mips32be",
        "baseline_sha256": None,
        "candidate_sha256": None,
        "oracle": {
            "outcome": "fatal_exit",
            "trigger_fields": ["clientMac"],
            "source_literals": ["clientMac"],
        },
        "elf_anchors": {
            "functions": ["lua_duaLogoutInfoGet"],
            "sites": [{"site": 0x401018, "callee": "strcpy", "function": "lua_duaLogoutInfoGet", "capacity_bytes": 50}],
            "callees": ["strcpy"],
            "producer_callees": [],
        },
        "patch_guards": {
            "strategy": "bounded-copy-transform",
            "max_lengths": [50],
            "blocked_chars": [],
            "blocked_tokens": [],
            "primitive_kinds": ["bounds_guard"],
        },
        "text_anchors": {"text_policy": None, "edits": []},
    })

    def make_rootfs(name: str, payload: bytes) -> Path:
        r = tmp_path / name
        (r / "bin").mkdir(parents=True)
        (r / "lib").mkdir(parents=True)
        (r / "lib" / "captivePortalLib.so").write_bytes(payload)
        return r

    # 1. Recompiled MIPS32BE vulnerable version -> static_likely_affected
    mips_vuln = make_rootfs("mips-vuln", _mips32be_binary(callee_name="strcpy"))
    res_mips_v = assess_single_target(sig, rootfs=mips_vuln)
    assert res_mips_v["verdict"] == "static_likely_affected"
    assert res_mips_v["layers"]["l1"]["best_candidate"]["function"] == "lua_duaLogoutInfoGet"

    # 2. Cross-architecture ARM32LE vulnerable version assessed with MIPS32BE signature -> static_likely_affected
    arm_vuln = make_rootfs("arm-vuln", _arm32le_binary(callee_name="strcpy"))
    res_arm_v = assess_single_target(sig, rootfs=arm_vuln)
    assert res_arm_v["verdict"] == "static_likely_affected"
    assert res_arm_v["layers"]["l0"]["architecture"] == "arm32le"

    # 3. Patched MIPS32BE replacing strcpy -> strncpy -> static_likely_patched (bounded_callee_replacement)
    mips_bounded = make_rootfs("mips-bounded", _mips32be_binary(callee_name="strncpy"))
    res_mips_b = assess_single_target(sig, rootfs=mips_bounded)
    assert res_mips_b["verdict"] == "static_likely_patched"
    assert "bounded_callee_replacement" in res_mips_b["layers"]["l2"]["signals"]

    # 4. Patched ARM32LE inserting check_mac_length before strcpy -> static_likely_patched (pre_sink_guard_call)
    arm_guarded = make_rootfs("arm-guarded", _arm32le_binary(callee_name="strcpy", pre_guard_name="check_mac_length"))
    res_arm_g = assess_single_target(sig, rootfs=arm_guarded)
    assert res_arm_g["verdict"] == "static_likely_patched"
    assert "pre_sink_guard_call" in res_arm_g["layers"]["l2"]["signals"]

    # 5. Refactored binary without anchor literals or sinks -> not_affected_refactored
    refactored = make_rootfs(
        "refactored",
        _mips32be_binary(rodata_str="unrelated_str", func_name="other_handler", callee_name="puts"),
    )
    assert assess_single_target(sig, rootfs=refactored)["verdict"] == "not_affected_refactored"


def test_l3_hybrid_disambiguation_and_cli_impact(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sig = validate_vuln_signature({
        "schema": VULN_SIGNATURE_SCHEMA,
        "source_kind": "manual",
        "target_kind": "elf",
        "target_rel": "sbin/httpd",
        "architecture": "mips32be",
        "baseline_sha256": None,
        "candidate_sha256": None,
        "oracle": {"outcome": "fatal_exit", "trigger_fields": ["uid"], "source_literals": ["uid"]},
        "elf_anchors": {
            "functions": ["httpd_main"],
            "sites": [{"site": 0x401000, "callee": "strcpy", "function": "httpd_main"}],
            "callees": ["strcpy"],
            "producer_callees": [],
        },
        "patch_guards": {"max_lengths": [64], "blocked_chars": [], "blocked_tokens": [], "primitive_kinds": ["bounds_guard"]},
        "text_anchors": {"text_policy": None, "edits": []},
        "poc_plan": {"protocol": "http-ascii-get-head-port80", "requests": [{"id": "t", "method": "GET", "path": "/?uid=" + "A" * 100, "expect": "fatal_exit"}], "confirmations": ["t"]},
    })
    fs = tmp_path / "fs"
    (fs / "sbin").mkdir(parents=True)
    (fs / "bin").mkdir()
    (fs / "lib").mkdir()
    (fs / "sbin" / "httpd").write_bytes(b"fixture")
    sig["baseline_sha256"] = sha(fs / "sbin" / "httpd")

    # 1. Dynamic trigger confirmed -> confirmed_affected
    r1 = assess_single_target(
        sig, rootfs=fs, mode="hybrid", case_config={"dummy": True},
        reproduce_fn=lambda cfg, plan, wdir: {"confirmed": True},
    )
    assert r1["verdict"] == "confirmed_affected"

    # 2. Dynamic trigger negative + marker_wrapper hit -> confirmed_patched
    r2 = assess_single_target(
        sig, rootfs=fs, mode="hybrid", case_config={"dummy": True},
        reproduce_fn=lambda cfg, plan, wdir: {"confirmed": False},
        site_hit_probe_fn=lambda cfg, site, wdir, plan: {"outcome": "hit", "marker_found": True},
    )
    assert r2["verdict"] == "confirmed_patched"

    # 3. Dynamic trigger negative + marker_wrapper not_observed -> inconclusive_route_or_env
    r3 = assess_single_target(
        sig, rootfs=fs, mode="hybrid", case_config={"dummy": True},
        reproduce_fn=lambda cfg, plan, wdir: {"confirmed": False},
        site_hit_probe_fn=lambda cfg, site, wdir, plan: {"outcome": "not_observed", "marker_found": False},
    )
    assert r3["verdict"] == "inconclusive_route_or_env"

    # 4. CLI export-signature + impact with YAML manifest
    sig_file = tmp_path / "sig.json"
    rc_exp = cli_main([
        "export-signature",
        "--source", str(ROOT / "cases/dlink/dcs-5615/cve-2026-11497"),
        "--output", str(sig_file),
    ])
    assert rc_exp == 0
    assert sig_file.is_file()

    fs_text_v = tmp_path / "tv"
    (fs_text_v / "bin").mkdir(parents=True)
    (fs_text_v / "lib").mkdir(parents=True)
    (fs_text_v / "etc/conf.d/boa").mkdir(parents=True)
    (fs_text_v / "etc/conf.d/boa/boa.conf").write_text("User root\nGroup root\n", encoding="utf-8")

    fs_text_p = tmp_path / "tp"
    (fs_text_p / "bin").mkdir(parents=True)
    (fs_text_p / "lib").mkdir(parents=True)
    (fs_text_p / "etc/conf.d/boa").mkdir(parents=True)
    (fs_text_p / "etc/conf.d/boa/boa.conf").write_text("User nobody\nGroup nobody\n", encoding="utf-8")

    manifest = tmp_path / "targets.yaml"
    manifest.write_text(
        "targets:\n"
        "  - id: v1.0\n    rootfs: ./tv\n"
        "  - id: v1.1\n    rootfs: ./tp\n",
        encoding="utf-8",
    )
    assert len(load_impact_targets_manifest(manifest)) == 2
    out_dir = tmp_path / "impact-out"
    capsys.readouterr()
    rc_imp = cli_main([
        "impact",
        "--signature", str(sig_file),
        "--manifest", str(manifest),
        "--output", str(out_dir),
    ])
    assert rc_imp == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["schema"] == VERSION_IMPACT_REPORT_SCHEMA
    assert printed["summary"]["affected_ids"] == ["v1.0"]
    assert printed["summary"]["patched_ids"] == ["v1.1"]
    assert (out_dir / "impact-report.json").is_file()
