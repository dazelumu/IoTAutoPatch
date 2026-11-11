"""M4: MIPS32 backend, evidence ledger and query session tests."""
from __future__ import annotations

import json
import struct
import subprocess
from pathlib import Path

import pytest

from repair_tool.arch.mips32 import (ElfAnalysis, bytes_to_word,
                                     build_patch_trampoline, encode_j,
                                     encode_jalr, encode_jr, encode_jalr,
                                     encode_lui, encode_lw, encode_ori,
                                     validate_trampoline_code, word_to_bytes)
from repair_tool.arch.registry import architecture_backend
from repair_tool.config import RepairError
from repair_tool.firmware.evidence import EvidenceLedger
from repair_tool.firmware import query as query_module
from repair_tool.firmware.query import EvidenceSession

HTTPD = Path("/home/lumu/firmware-lab/dir825-b-2.03/work/rootfs-full/sbin/httpd")


# ------------------------------------------------------------ opcode encoding

def test_opcode_encoding_roundtrip():
    # Reference encodings verified against real DIR-825 httpd words.
    lw = encode_lw(25, 28, 0x862C)          # 0x8f99862c
    assert lw == 0x8F99862C
    assert bytes_to_word(word_to_bytes(lw)) == lw
    jalr = encode_jalr(25)                   # 0x0320f809
    assert jalr == 0x0320F809
    lui, ori = encode_lui(25, 0x1234), encode_ori(25, 25, 0xBEEF)
    assert lui == 0x3C191234 and ori == 0x3739BEEF


def test_patch_ir_trampolines_validate_delay_slots():
    direct = build_patch_trampoline({
        "sequence": "direct_jal", "target": 0x401234,
    }, "redirect_passthrough", 0x46C000)
    assert direct["original_call_recovery"] == "j original target; nop"
    assert direct["code_hex"] == word_to_bytes(
        encode_j(0x46C000, 0x401234)).hex() + "00000000"
    assert direct["proof"]["delay_slots"] == [{
        "offset": 4, "word": 0, "owner_offset": 0, "owner_kind": "j",
    }]

    indirect = build_patch_trampoline({
        "sequence": "canonical_16_byte", "got_value": 0x40ABC0,
    }, "redirect_passthrough", 0x46C004)
    assert indirect["original_call_recovery"] == \
        "lui $t9; ori $t9; jr $t9; nop"
    words = struct.unpack(">4I", bytes.fromhex(indirect["code_hex"]))
    assert words[-1] == 0
    assert all(item["word"] == 0
               for item in indirect["proof"]["delay_slots"])

    split = build_patch_trampoline({
        "sequence": "split_t9_jalr", "got_value": 0x40ABC0,
        "replayed_gap_hex": "2484000124a50002",
    }, "redirect_passthrough", 0x46C008)
    assert split["original_call_recovery"] == (
        "replay displaced gap; lui $t9; ori $t9; jr $t9; nop")
    assert bytes.fromhex("2484000124a50002") in bytes.fromhex(
        split["code_hex"])
    assert all(
        item["owner_kind"] != "jr" or item["word"] == 0
        for item in split["proof"]["delay_slots"])

    # A control transfer in a delay slot is an architectural contract error,
    # even when every byte is otherwise a valid instruction.
    bad = word_to_bytes(encode_jr(31)) + word_to_bytes(
        encode_j(0x1000, 0x1008))
    with pytest.raises(ValueError, match="delay slot"):
        validate_trampoline_code(bad, 0x1000)

    gate = build_patch_trampoline({
        "sequence": "direct_jal", "target": 0x401234,
    }, "wrapper_gate", 0x46C000, entry_offset=0x40)
    assert gate["operation"] == "wrapper_gate"
    assert gate["delay_slot_policy"] == "preserve_original_inline_delay_slot"
    proof = gate["proof"]
    assert {item["kind"] for item in proof["control_transfers"]} == {
        "jal", "branch", "j", "jr"}
    assert all(
        item["owner_kind"] != "branch" or item["word"] != 0
        for item in proof["delay_slots"])


def test_bounded_normalization_patch_ir_is_structurally_proved():
    site = {"sequence": "direct_jal", "target": 0x401234}
    intent = {
        "kind": "bounded_normalization",
        "argument": 0,
        "max_offset": 8,
        "termination": 0,
        "fallback": "call_original",
        "evidence": ["test"],
    }
    gate = build_patch_trampoline(
        site, "bounded_normalization_gate", 0x46C000,
        entry_offset=4, intent=intent)
    assert gate["operation"] == "bounded_normalization_gate"
    assert gate["intent"] == intent
    assert gate["effect"].startswith("scan the authorized request argument")
    proof = gate["proof"]
    assert proof["writes"] == [2, 3, 4, 5, 6, 7, 8, 9, 28, 29, 31]
    assert any(item["kind"] == "j" and item["target"] == 0x401234
               for item in proof["control_transfers"])
    assert all(item["word"] == 0
               for item in proof["delay_slots"])
    code = bytes.fromhex(gate["code_hex"])
    assert len(code) % 4 == 0

    for value in (
        {"kind": "invalid"},
        {**intent, "argument": 4},
        {**intent, "max_offset": 65},
        {**intent, "termination": 1},
        {**intent, "fallback": "skip_original"},
    ):
        with pytest.raises(ValueError):
            build_patch_trampoline(
                site, "bounded_normalization_gate", 0x46C000,
                entry_offset=4, intent=value)


def test_return_capacity_gate_calls_original_before_observer():
    site = {"sequence": "direct_jal", "target": 0x401234}
    gate = build_patch_trampoline(
        site, "return_capacity_gate", 0x46C000, entry_offset=4)
    assert gate["operation"] == "return_capacity_gate"
    assert gate["effect"].startswith("call the confirmed input lookup")
    proof = gate["proof"]
    calls = [item for item in proof["control_transfers"]
             if item["kind"] == "jal"]
    assert [item["target"] for item in calls] == [
        0x401234, 0x46C000]
    assert all(item["word"] == 0
               for item in proof["delay_slots"])


def test_return_normalization_gate_declares_jal_ra_and_t9_scratch():
    site = {"sequence": "direct_jal", "target": 0x401234}
    gate = build_patch_trampoline(
        site, "return_normalization_gate", 0x46C000, entry_offset=4,
        intent={
            "kind": "return_normalization",
            "max_offset": 8, "termination": 0,
            "fallback": "return_original", "evidence": ["test"],
        })
    proof = gate["proof"]
    assert gate["operation"] == "return_normalization_gate"
    assert 31 in proof["writes"]
    assert any(item["kind"] == "jal" and item["target"] == 0x401234
               for item in proof["control_transfers"])
    assert all(item["word"] == 0
               for item in proof["delay_slots"])


def test_split_return_normalization_gate_declares_t9_and_jalr_window():
    gate = build_patch_trampoline({
        "sequence": "split_t9_jalr", "got_value": 0x40ABC0,
        "replayed_gap_hex": "24c62bf0afa20010",
    }, "return_normalization_gate", 0x46C000, entry_offset=4,
        intent={
            "kind": "return_normalization", "max_offset": 8,
            "termination": 0, "fallback": "return_original",
            "evidence": ["test"],
        })

    proof = gate["proof"]
    assert 25 in proof["writes"]
    assert any(item["kind"] == "jalr" and item["register"] == 25
               for item in proof["control_transfers"])


def test_split_jalr_passthrough_allows_safe_v0_argument_tail():
    site = {
        "sequence": "split_t9_jalr", "got_value": 0x40ABC0,
        # Real GO-RT tail: addiu $a2, $zero, imm; sw $v0, 16($sp).
        # The stack store reads caller $v0 but does not write a register.
        "replayed_gap_hex": "24c62bf0afa20010",
    }
    gate = build_patch_trampoline(
        site, "redirect_passthrough", 0x46C000)
    assert gate["proof"]["writes"] == [6, 25]
    assert gate["original_call_recovery"] == (
        "replay displaced gap; lui $t9; ori $t9; jr $t9; nop")


def test_split_jalr_no_gap_passthrough_accepts_empty_replay():
    site = {
        "sequence": "split_t9_jalr", "got_value": 0x40ABC0,
        "replayed_gap_hex": "",
    }
    gate = build_patch_trampoline(
        site, "redirect_passthrough", 0x46C000)
    assert gate["proof"]["writes"] == [25]
    assert len(bytes.fromhex(gate["code_hex"])) == 16


def test_split_jalr_proof_declares_verbatim_temporary_tail_writes():
    site = {
        "sequence": "split_t9_jalr", "got_value": 0x40ABC0,
        # Real GO-RT tail: addiu $a2, imm; addiu $t6, $s6, imm.
        # Replaying $t6 is required call-site semantics, not an undeclared
        # controller-generated write.
        "replayed_gap_hex": "24c61c6826d63d40",
    }
    gate = build_patch_trampoline(
        site, "redirect_passthrough", 0x46C000)
    assert gate["proof"]["writes"] == [6, 22, 25]

    normal = build_patch_trampoline(
        site, "bounded_normalization_gate", 0x46C000, entry_offset=4,
        intent={
            "kind": "bounded_normalization", "argument": 3,
            "max_offset": 8, "termination": 0,
            "fallback": "call_original", "evidence": ["test"],
        })
    assert 22 in normal["proof"]["writes"]


def test_split_jalr_bounded_normalization_replays_gap_before_scan():
    site = {
        "sequence": "split_t9_jalr", "got_value": 0x40ABC0,
        "replayed_gap_hex": "2484000124a50002",
    }
    intent = {
        "kind": "bounded_normalization", "argument": 3, "max_offset": 8,
        "termination": 0, "fallback": "call_original",
        "evidence": ["test"],
    }
    gate = build_patch_trampoline(
        site, "bounded_normalization_gate", 0x46C000,
        entry_offset=8, intent=intent)
    assert gate["operation"] == "bounded_normalization_gate"
    assert gate["source_sequence"] == "split_t9_jalr"
    assert gate["original_target"] == 0x40ABC0
    assert gate["original_call_recovery"].startswith(
        "replay displaced gap; normalize the authorized argument")
    words = list(struct.unpack(
        f">{len(gate['code_hex']) // 8}I", bytes.fromhex(gate["code_hex"])))
    replay = [int(gate["replayed_gap_hex"][i:i + 8], 16)
              for i in range(0, len(gate["replayed_gap_hex"]), 8)]
    start = next(index for index in range(len(words) - 1)
                 if words[index:index + 2] == replay)
    first_load = words.index(0x90E80007)  # lbu $t3, 7($a3)
    assert start < first_load
    assert gate["proof"]["writes"] == [2, 3, 4, 5, 6, 7, 8, 9, 28, 29, 31]
    assert any(item["kind"] == "j" and item["target"] == 0x40ABC0
               for item in gate["proof"]["control_transfers"])


# ------------------------------------------------------------ synthetic ELF

SYNTHETIC_ASM = r"""
/* Classic o32 GOT call sequence written by hand with %call16, exactly
   matching the DIR-825 httpd pattern (`lw $t9,off($gp); nop; jalr $t9;
   delay`). concat_impl is defined in the same executable so the linker
   fills the GOT slot with its address. The exec segment is padded to a
   0x1000 file boundary, mimicking old-GNU-ld firmware layouts. */

    .set noreorder
    .set noat
    .set nomicromips
    .abicalls

    .text
    .globl entry
    .type entry, @function
entry:
    lui     $a0, %hi(marker)
    ori     $a0, $a0, %lo(marker)
    nop
    lw      $t9, %call16(concat_impl)($gp)
    nop
    jalr    $t9
    nop
    jr      $ra
     nop

    .globl concat_impl
    .type  concat_impl, @function
concat_impl:
    move    $v0, $a0
1:  lb      $t0, 0($a1)
    beqz    $t0, 2f
     nop
    sb      $t0, 0($a0)
    addiu   $a0, $a0, 1
    addiu   $a1, $a1, 1
    b       1b
     nop
2:  jr      $ra
     nop

tail_handler:
    addiu   $v0, $zero, 7
    jr      $ra
     nop

    /* padding inside the executable segment, as old GNU ld layouts leave */
    .byte 0
    .zero 0x100

    .section .rodata
marker:
    .asciz "NEUTRAL_QUERY_MARKER"

    .data
    .align 12
globvar:
    .word 0
marker_pointer:
    .word marker
handler_pointer:
    .word tail_handler
tail_pointer:
    .word tail_handler
"""

CALLEE = "concat_impl"
SPLIT_CALLEE = "split_impl"

SPLIT_SYNTHETIC_ASM = r"""
/* Mirrors the real firmware pattern where stack setup is inserted between
   %call16's lw and jalr, and an argument is set in the delay slot. */
    .set noreorder
    .set noat

    .text
    .globl entry
    .type entry, @function
entry:
    lw      $t9, %call16(split_impl)($gp)
    addiu   $sp, $sp, -32
    sw      $ra, 28($sp)
    sw      $s0, 24($sp)
    move    $s0, $a0
    jalr    $t9
     move   $a1, $s0
    lw      $ra, 28($sp)
    addiu   $sp, $sp, 32
    jr      $ra
     nop

    .globl split_impl
    .type split_impl, @function
split_impl:
    jr      $ra
     nop
"""

CALL_PROVENANCE_ASM = r"""
/* Environment lookup -> suffix extraction -> format sink, mirroring the
   neutral data-flow shape used by CGI/HNAP handlers without device addresses. */
    .set noreorder
    .set noat

    .text
    .globl entry
    .type entry, @function
entry:
    lui     $a0, %hi(soap_header)
    ori     $a0, $a0, %lo(soap_header)
    lw      $t9, %call16(getenv)($gp)
    nop
    jalr    $t9
    nop
    move    $s2, $v0
    move    $a0, $s2
    lw      $t9, %call16(strlen)($gp)
    nop
    jalr    $t9
    nop
    move    $a0, $s2
    lui     $a1, %hi(slash)
    ori     $a1, $a1, %lo(slash)
    lw      $t9, %call16(strrchr)($gp)
    nop
    jalr    $t9
    nop
    move    $s0, $v0
    addiu   $s0, $s0, 1
    move    $a3, $s0
    lui     $a0, %hi(output)
    ori     $a0, $a0, %lo(output)
    lui     $a1, %hi(format)
    ori     $a1, $a1, %lo(format)
    move    $a2, $zero
    lw      $t9, %call16(sprintf)($gp)
    nop
    jalr    $t9
    nop
    jr      $ra
    nop

    .globl getenv
    .type getenv, @function
getenv:
    jr      $ra
    nop
    .globl strrchr
    .type strrchr, @function
strrchr:
    jr      $ra
    nop
    .globl strlen
    .type strlen, @function
strlen:
    jr      $ra
    nop
    .globl sprintf
    .type sprintf, @function
sprintf:
    jr      $ra
    nop

    .section .rodata
soap_header:
    .asciz "HTTP_SOAPACTION"
slash:
    .asciz "/"
format:
    .asciz "%s"
output:
    .asciz ""
"""

DIRECT_JAL_ASM = r"""
/* A direct internal call and an executable padding tail for implant tests. */
    .set noreorder
    .set noat

    .text
    .globl entry
    .type entry, @function
entry:
    .word 0x0c008070
     addiu $a0, $a0, 1
    jr $ra
     nop
    .size entry, 0x10

    .globl direct_helper
    .type direct_helper, @function
direct_helper:
    jr $ra
     nop

    .size direct_helper, .-direct_helper

    .section .foo,"ax",@progbits
    .byte 0

    .space 0x1000
"""

CONDITIONAL_PROVENANCE_ASM = r"""
/* A branch target may supply a default value while the bypassed path keeps
   an environment lookup result.  Both alternatives must remain visible. */
    .set noreorder
    .set noat

    .text
    .globl entry
    .type entry, @function
entry:
    lui     $a0, %hi(header)
    ori     $a0, $a0, %lo(header)
    lw      $t9, %call16(getenv)($gp)
    nop
    jalr    $t9
    nop
    move    $s0, $v0
    beqz    $s0, 1f
    nop
    b       2f
    nop
1:  lui     $s0, %hi(default_name)
    ori     $s0, $s0, %lo(default_name)
2:  move    $a1, $s0
    lui     $a0, %hi(output)
    ori     $a0, $a0, %lo(output)
    lw      $t9, %call16(strcpy)($gp)
    nop
    jalr    $t9
    nop
    jr      $ra
    nop

    .globl getenv
    .type getenv, @function
getenv:
    jr      $ra
    nop
    .globl strcpy
    .type strcpy, @function
strcpy:
    jr      $ra
    nop

    .section .rodata
header:
    .asciz "HTTP_SOAPACTION"
default_name:
    .asciz "DEFAULT"
output:
    .asciz ""
"""

PIC_GP_SYNTHETIC_ASM = r"""
/* Reproduce the stripped PIC pattern: a local-$gp slot stores a base and an
   addiu materializes an exact data address.  No exact target word exists. */
    .set noreorder
    .set noat

    .text
    .globl pic_handler
    .type pic_handler, @function
pic_handler:
    .cpload $t9
    lw      $a0, %gp_rel(pic_slot)($gp)
    addiu   $a0, $a0, (pic_marker - pic_marker_base)
    jr      $ra
     nop

    .section .rodata
    .align 2
pic_marker_base:
    .space 4
pic_marker:
    .asciz "PIC_GP_REFERENCE_MARKER"

    .section .sdata
    .align 2
pic_slot:
    .word pic_marker_base
"""


@pytest.fixture(scope="module")
def synthetic_elf(tmp_path_factory) -> Path:
    """Assemble a tiny big-endian MIPS32 dynamic-style executable with the
    classic GOT call sequence (clang + lld, both in WSL)."""
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && clang --version | head -1"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("POSIX shell/clang not available for synthetic ELF")
    if probe.returncode != 0 or "lld" not in subprocess.run(
            ["sh", "-c", "command -v ld.lld || command -v ld.lld-18 || true"],
            capture_output=True, text=True).stdout + "ok":
        # clang exists check; lld availability is verified by the link itself
        pass
    if probe.returncode != 0:
        pytest.skip("clang not available for synthetic ELF")
    work = tmp_path_factory.mktemp("mips")
    source = work / "t.s"
    source.write_text(SYNTHETIC_ASM)
    binary = work / "t"
    try:
        result = subprocess.run(
            ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
             "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
             str(source), "-o", str(binary)],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang not available for synthetic ELF")
    assert result.returncode == 0, result.stderr[:500]
    return binary


def test_synthetic_elf_analysis_and_scan(synthetic_elf):
    with ElfAnalysis(synthetic_elf) as analysis:
        segments = analysis.executable_segments()
        assert segments, "expected executable segment"
        sites = analysis.call_sites((CALLEE,))
        assert sites, "expected the %call16 site to be found"
        site = sites[0]
        # The classic 16-byte sequence: lw $t9,off($gp); nop; jalr $t9; delay.
        original = analysis.bytes_at(site["vaddr"], 16)
        words = struct.unpack(">4I", original)
        assert (words[0] >> 26) == 0x23                    # lw opcode
        assert ((words[0] >> 21) & 0x1F) == 28             # base $gp
        assert ((words[0] >> 16) & 0x1F) == 25             # rt $t9
        assert words[1] == 0                                # nop gap
        assert (words[2] & 0x3F) == 0x09                    # jalr funct
        assert site["callee"] == CALLEE
        # GOT slot must be backed by file bytes and hold a real symbol value.
        slot_value = analysis.read_word(site["got_vaddr"])
        assert slot_value and slot_value == analysis.symbol(CALLEE)
        # Redirect encoding replaces the site with lui/ori/jalr + original delay.
        redirect = analysis.redirect_words(site["vaddr"], 0x480000)
        assert len(redirect) == 16
        new_words = struct.unpack(">4I", redirect)
        assert (new_words[0] >> 26) == 0x0F                 # lui opcode
        assert (new_words[0] & 0xFFFF) == 0x0048            # hi of 0x480000
        assert (new_words[1] >> 26) == 0x0D                 # ori opcode
        assert (new_words[2] & 0x3F) == 0x09                # jalr funct
        assert redirect[12:] == original[12:]               # delay preserved
        # Padding region exists for implantation.
        padding = analysis.padding_region(64)
        assert padding["capacity"] >= 64


def test_split_indirect_call_is_redirectable_with_tail_replay(tmp_path_factory):
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && clang --version | head -1"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("POSIX shell/clang not available for synthetic ELF")
    if probe.returncode != 0:
        pytest.skip("clang not available for synthetic ELF")
    work = tmp_path_factory.mktemp("mips-split")
    source = work / "split.s"
    source.write_text(SPLIT_SYNTHETIC_ASM)
    binary = work / "split"
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    assert result.returncode == 0, result.stderr[:500]

    with ElfAnalysis(binary) as analysis:
        calls = analysis.indirect_calls(SPLIT_CALLEE)
        assert calls and len(calls) == 1
        call = calls[0]
        assert call["sequence"] == "split_t9_jalr"
        assert call["redirectable"] is True
        assert call["gap_instruction_count"] == 4
        assert call["jalr_vaddr"] == call["vaddr"] + 5 * 4
        assert call["redirect_vaddr"] == call["jalr_vaddr"] - 8
        assert call["redirect_span"] == 12
        assert len(bytes.fromhex(call["replayed_gap_hex"])) == 8
        assert call["replayed_delay_hex"] == ""
        assert bytes.fromhex(call["preserved_delay_hex"]) == bytes.fromhex(
            "02002825")
        function_calls = analysis.function_calls(call["vaddr"])
        evidence = next(item for item in function_calls
                        if item["vaddr"] == call["vaddr"])
        assert evidence.get("patch_site_eligible", True) is True
        registered = analysis.indirect_call_at(call["vaddr"])
        assert registered["sequence"] == "split_t9_jalr"
        assert registered["got_value"] == analysis.read_word(
            registered["got_vaddr"])
        redirect = analysis.redirect_words(call["vaddr"], 0x480000)
        assert len(redirect) == 12
        words = struct.unpack(">3I", redirect)
        assert (words[0] >> 26) == 0x0F
        assert (words[1] >> 26) == 0x0D
        assert words[2] == 0x0320f809
        region = analysis.redirect_region(call["vaddr"])
        assert region["vaddr"] == call["jalr" + "_vaddr"] - 8
        assert region["span"] == 12


def test_zero_gap_split_call_redirect_preserves_delay_slot(tmp_path_factory):
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && clang --version | head -1"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("POSIX shell/clang not available for synthetic ELF")
    if probe.returncode != 0:
        pytest.skip("clang not available for synthetic ELF")
    source_text = SPLIT_SYNTHETIC_ASM.replace(
        "    addiu   $sp, $sp, -32\n"
        "    sw      $ra, 28($sp)\n"
        "    sw      $s0, 24($sp)\n"
        "    move    $s0, $a0\n",
        "",
    )
    work = tmp_path_factory.mktemp("mips-zero-gap")
    source = work / "zero-gap.s"
    source.write_text(source_text)
    binary = work / "zero-gap"
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    with ElfAnalysis(binary) as analysis:
        call = analysis.indirect_calls(SPLIT_CALLEE)[0]
        assert call["sequence"] == "split_t9_jalr"
        assert call["gap_instruction_count"] == 0
        assert call["redirectable"] is True
        assert call["redirect_vaddr"] == call["jalr_vaddr"]
        assert call["redirect_span"] == 4
        assert call["replayed_gap_hex"] == ""
        assert call["replayed_delay_hex"] == ""
        assert call["preserved_delay_hex"] == "02002825"

        registered = analysis.indirect_call_at(call["vaddr"])
        target = analysis.symbol(SPLIT_CALLEE)
        redirect = analysis.redirect_words(call["vaddr"], target)
        assert len(redirect) == 4
        word = struct.unpack(">I", redirect)[0]
        assert word >> 26 == 3
        assert word & 0x03FFFFFF == target >> 2
        assert analysis.bytes_at(
            registered["jalr_vaddr"] + 4, 4) == bytes.fromhex(
                registered["preserved_delay_hex"])
        region = analysis.redirect_region(call["vaddr"])
        assert region["vaddr"] == registered["jalr_vaddr"]
        assert region["span"] == 4
        backend = architecture_backend("mips32be")
        assert backend.encode_redirect(registered, target) == redirect


def test_split_call_with_branch_into_redirect_window_is_rejected(
        tmp_path_factory):
    """A branch aimed at the old jalr must not be redirected."""
    source_text = SPLIT_SYNTHETIC_ASM.replace(
        "    jalr    $t9\n     move   $a1, $s0\n",
        "    beqz    $a0, 1f\n"
        "     nop\n"
        "    nop\n"
        "    nop\n"
        "1:  jalr    $t9\n"
        "     move   $a1, $s0\n",
    )
    work = tmp_path_factory.mktemp("mips-split-branch")
    source = work / "split-branch.s"
    source.write_text(source_text)
    binary = work / "split-branch"
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    with ElfAnalysis(binary) as analysis:
        call = analysis.indirect_calls(SPLIT_CALLEE)[0]
        assert call["sequence"] == "split_t9_jalr"
        assert call["redirectable"] is False
        assert call["redirect_blocker"]["kind"] == \
            "branch_target_in_redirect_window"
        assert call["redirect_blocker"]["target"] == \
            call["jalr" + "_vaddr"]
        evidence = analysis.function_calls(call["vaddr"])[0]
        assert evidence["patch_site_eligible"] is False
        with pytest.raises(ValueError):
            analysis.indirect_call_at(call["vaddr"])


def test_gap_zero_split_call_allows_branch_to_preserved_delay_slot(
        tmp_path_factory):
    """Only the replaced jalr word is protected by a one-word redirect."""
    source_text = SPLIT_SYNTHETIC_ASM.replace(
        "    lw      $t9, %call16(split_impl)($gp)\n"
        "    addiu   $sp, $sp, -32\n"
        "    sw      $ra, 28($sp)\n"
        "    sw      $s0, 24($sp)\n"
        "    move    $s0, $a0\n"
        "    jalr    $t9\n"
        "     move   $a1, $s0\n",
        "    beqz    $a0, 1f\n"
        "     nop\n"
        "    lw      $t9, %call16(split_impl)($gp)\n"
        "    jalr    $t9\n"
        "1:  move    $a1, $a0\n",
    )
    work = tmp_path_factory.mktemp("mips-zero-gap-delay-branch")
    source = work / "zero-gap-delay-branch.s"
    source.write_text(source_text)
    binary = work / "zero-gap-delay-branch"
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    with ElfAnalysis(binary) as analysis:
        call = analysis.indirect_calls(SPLIT_CALLEE)[0]
        assert call["gap_instruction_count"] == 0
        assert call["redirectable"] is True
        assert "redirect_blocker" not in call
        branch_target = call["jalr_vaddr"] + 4
        assert branch_target in analysis._branch_targets()
        registered = analysis.indirect_call_at(call["vaddr"])
        assert registered["redirect_vaddr"] == call["jalr_vaddr"]
        assert registered["redirect_span"] == 4
        assert analysis.bytes_at(
            branch_target, 4) == bytes.fromhex(
            registered["preserved_delay_hex"])


def test_call_arguments_resolve_literal_and_delay_slot_origin(tmp_path_factory):
    binary = None  # Reuse the split fixture construction without module scope.
    source = tmp_path_factory.mktemp("mips-call-args") / "split.s"
    source.write_text(SPLIT_SYNTHETIC_ASM)
    binary = source.with_suffix("")
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")
    with ElfAnalysis(binary) as analysis:
        call = analysis.indirect_calls(SPLIT_CALLEE)[0]
        arguments = analysis.call_arguments(call["vaddr"])["arguments"]
        by_name = {item["name"]: item for item in arguments}
        assert by_name["$a1"]["kind"] == "caller_argument"
        assert by_name["$a1"]["argument"] == "$a0"


def test_inline_copy_sequence_recovers_loop_and_marks_evidence_only(
        synthetic_elf):
    with ElfAnalysis(synthetic_elf) as analysis:
        function_start = analysis.symbol("concat_impl")
        assert function_start
        result = analysis.inline_copy_sequence(function_start)

        assert result["function"]["start"] == function_start
        assert result["loop_backedges"]
        stores = result["stores"]
        assert any(item["mnemonic"] == "sb" for item in stores)
        sequence = next(item for item in result["candidate_sequences"]
                        if item["store_vaddr"] == next(
                            store["vaddr"] for store in stores
                            if store["mnemonic"] == "sb"))
        assert sequence["value_binding"]["kind"] == "memory_load"
        assert sequence["base_binding"]["kind"] == "caller_argument"
        assert sequence["patch_site_eligible"] is False
        assert result["direct_calls"] == []
        assert result["direct_helpers"] == []


def test_call_arguments_preserve_nested_environment_field_origin(
        tmp_path_factory):
    source = tmp_path_factory.mktemp("mips-call-provenance") / "chain.s"
    source.write_text(CALL_PROVENANCE_ASM)
    binary = source.with_suffix("")
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    with ElfAnalysis(binary) as analysis:
        site = analysis.call_sites(("sprintf",))[0]
        arguments = analysis.call_arguments(site["vaddr"])["arguments"]
        by_name = {item["name"]: item for item in arguments}
        binding = by_name["$a3"]
        assert binding["kind"] == "register_offset"
        strrchr_return = binding["base_binding"]
        assert strrchr_return["callee"] == "strrchr"
        getenv_return = strrchr_return["arguments"][0]
        assert getenv_return["callee"] == "getenv"
        assert getenv_return["arguments"][0]["ascii"] == "HTTP_SOAPACTION"


def test_request_source_dataflow_separates_direct_and_derived_storage(
        tmp_path_factory):
    try:
        subprocess.run(["clang", "--version"], capture_output=True,
                       text=True)
    except FileNotFoundError:
        pytest.skip("cross toolchain not available")
    source = tmp_path_factory.mktemp("mips-request-source") / "chain.s"
    source.write_text(CALL_PROVENANCE_ASM)
    binary = source.with_suffix("")
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    with ElfAnalysis(binary) as analysis:
        dataflow = analysis.request_source_dataflow("HTTP_SOAPACTION")

        assert [item["callee"] for item in dataflow["input_lookups"]] == [
            "getenv"]
        direct = {item["callee"] for item
                  in dataflow["direct_source_consumers"]}
        derived = {item["callee"] for item
                   in dataflow["derived_source_consumers"]}
        assert {"strlen", "strrchr"} <= direct
        assert derived == {"sprintf"}
        assert dataflow["candidate_source_normalizers"][0]["callee"] == "strlen"
        assert dataflow["candidate_source_normalizers"][0]["basis"] == (
            "earliest_direct_request_source_argument")
        assert dataflow["decision"] == "direct_source_available"
        assert ("derived_source_arguments_do_not_prove_ownership_of_the_"
                "original_input_buffer") in dataflow["warnings"]


def test_call_arguments_preserve_branch_target_alternative(
        tmp_path_factory):
    source = tmp_path_factory.mktemp("mips-conditional-origin") / "chain.s"
    source.write_text(CONDITIONAL_PROVENANCE_ASM)
    binary = source.with_suffix("")
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    with ElfAnalysis(binary) as analysis:
        site = analysis.call_sites(("strcpy",))[0]
        binding = analysis.call_arguments(site["vaddr"])["arguments"][1]
        assert binding["base_binding"]["kind"] == "conditional"
        alternatives = binding["base_binding"]["alternatives"]
        getenv_return = alternatives[0]
        assert getenv_return["callee"] == "getenv"
        assert getenv_return["arguments"][0]["ascii"] == "HTTP_SOAPACTION"


def test_registry_dispatches_existing_mips32be_boundary(synthetic_elf):
    backend = architecture_backend("mips32be")
    with backend.analyze_elf(synthetic_elf) as analysis:
        site = analysis.call_sites((CALLEE,))[0]
        registered = backend.register_patch_site(analysis, site["vaddr"])

        assert registered["vaddr"] == site["vaddr"]
        assert backend.encode_redirect(registered, 0x480000) == (
            analysis.redirect_words(site["vaddr"], 0x480000))
        assert backend.find_implant_region(analysis, 8)["capacity"] >= 8


def test_direct_jal_is_redirectable_and_replaces_four_bytes(tmp_path_factory):
    source = tmp_path_factory.mktemp("mips-direct-jal") / "direct.s"
    source.write_text(DIRECT_JAL_ASM)
    binary = source.with_suffix("")
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    # Shrink the executable PT_LOAD to the real .text bytes.  The remaining
    # .foo tail becomes the same unclaimed executable file tail that firmware
    # loaders expose as implant padding.
    from elftools.elf.elffile import ELFFile
    data = bytearray(binary.read_bytes())
    with open(binary, "rb") as stream:
        elf = ELFFile(stream)
        phoff = int(elf.header["e_phoff"])
        phentsize = int(elf.header["e_phentsize"])
        text = elf.get_section_by_name(".text")
        exec_size = int(text.header["sh_size"])
        foo_index = elf.get_section_index(".foo")
        foo_entry = int(elf.header["e_shoff"]) \
            + foo_index * int(elf.header["e_shentsize"])
        entry = None
        for index, segment in enumerate(elf.iter_segments()):
            if segment.header["p_type"] == "PT_LOAD" \
                    and segment.header["p_flags"] & 0x1:
                entry = phoff + index * phentsize
                break
        assert entry is not None
    struct.pack_into(">II", data, entry + 16, exec_size, exec_size)
    struct.pack_into(">II", data, foo_entry + 16, 0, 0)
    binary.write_bytes(data)

    with ElfAnalysis(binary) as analysis:
        calls = analysis.function_calls(analysis.symbol("entry"))
        call = next(item for item in calls if item["kind"] == "direct_jal")
        assert call["sequence"] == "direct_jal"
        assert call["redirectable"] is True
        assert call["redirect_vaddr"] == call["vaddr"]
        assert call["redirect_span"] == 4
        assert len(bytes.fromhex(call["bytes_hex"])) == 8
        assert call["target"] == analysis.symbol("direct_helper")
        assert call["delay_slot_hex"] == call["bytes_hex"][8:]

        registered = analysis.indirect_call_at(call["vaddr"])
        assert registered == call
        assert bytes.fromhex(registered["preserved_delay_hex"]) == \
            analysis.bytes_at(call["vaddr"] + 4, 4)

        padding = analysis.padding_region(8)
        target = padding["vaddr"]
        redirect = analysis.redirect_words(call["vaddr"], target)
        assert len(redirect) == 4
        word = struct.unpack(">I", redirect)[0]
        assert word >> 26 == 3
        assert word & 0x03FFFFFF == target >> 2
        region = analysis.redirect_region(call["vaddr"])
        assert region["vaddr"] == call["vaddr"]
        assert region["span"] == 4

        backend = architecture_backend("mips32be")
        assert backend.encode_redirect(registered, target) == redirect
        with pytest.raises(ValueError, match="256MiB"):
            backend.encode_redirect(registered, 0x10000000)


def test_data_reference_and_function_evidence_queries(synthetic_elf):
    with ElfAnalysis(synthetic_elf) as analysis:
        strings = analysis.ascii_matches("NEUTRAL_QUERY_MARKER")
        assert strings
        marker_address = strings[0]
        references = analysis.data_references(marker_address)
        assert references
        literal = next(item for item in references
                       if item["kind"] == "literal_pair")
        assert literal["low_instruction"] == "ori"
        assert analysis.bytes_at(literal["vaddr"], 8) == bytes.fromhex(
            literal["bytes_hex"])

        function = analysis.containing_function(literal["vaddr"])
        assert function is not None
        assert function["method"] == "symbol"
        assert function["start"] <= literal["vaddr"] < function["end"]
        calls = analysis.function_calls(literal["vaddr"])
        assert any(call["kind"] == "indirect_jalr"
                   and call["callee"] == CALLEE for call in calls)


def test_data_reference_resolves_local_gp_base_plus_offset(tmp_path_factory):
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && clang --version | head -1"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("POSIX shell/clang not available for synthetic ELF")
    if probe.returncode != 0:
        pytest.skip("clang not available for synthetic ELF")
    work = tmp_path_factory.mktemp("mips-gp-reference")
    source = work / "pic.s"
    source.write_text(PIC_GP_SYNTHETIC_ASM)
    binary = work / "pic"
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie",
         "-Wl,-e,pic_handler", str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    with ElfAnalysis(binary) as analysis:
        marker = analysis.ascii_matches("PIC_GP_REFERENCE_MARKER")[0]
        references = analysis.data_references(marker)
        reference = next(item for item in references
                         if item["kind"] == "gp_base_offset")
        slot = analysis.read_word(reference["gp_vaddr"])
        assert slot == reference["base_value"] == marker - 4
        assert reference["addend"] == 4
        assert ((reference["base_value"] + reference["addend"])
                & 0xFFFFFFFF) == marker
        function = analysis.containing_function(reference["vaddr"])
        assert function is not None
        assert function["start"] == analysis.symbol("pic_handler")
        assert function["start"] <= reference["vaddr"] < function["end"]


def test_data_pointer_can_recover_stripped_function_start(synthetic_elf):
    with ElfAnalysis(synthetic_elf) as analysis:
        tail_address = analysis.symbol("tail_handler")
        assert tail_address
        # tail_handler intentionally has no STT_FUNC type.  A data word
        # pointing at its first instruction must still recover the start.
        tail = analysis.containing_function(tail_address)
        assert tail == {"start": tail_address,
                        "end": tail_address + 12,
                        "name": None,
                        "method": "start_candidate_heuristic"}


def test_data_table_context_decodes_pointer_table(synthetic_elf):
    with ElfAnalysis(synthetic_elf) as analysis:
        marker_address = analysis.ascii_matches("NEUTRAL_QUERY_MARKER")[0]
        references = analysis.data_references(marker_address)
        word_reference = next(item for item in references
                              if item["kind"] == "word")
        context = analysis.data_table_context(word_reference["vaddr"])

        assert context["address"] == word_reference["vaddr"]
        classifications = {item["classification"] for item in context["words"]}
        assert {"ascii_pointer", "executable_pointer"} <= classifications
        ascii_word = next(item for item in context["words"]
                          if item["classification"] == "ascii_pointer")
        executable_word = next(
            item for item in context["words"]
            if item["classification"] == "executable_pointer"
            and isinstance(item.get("function"), dict))
        assert ascii_word["value"] == marker_address
        assert executable_word["function"]["start"] <= executable_word["value"] \
            < executable_word["function"]["end"]


# ------------------------------------------------------------ evidence + query

def test_ledger_and_query_session(synthetic_elf, tmp_path):
    with ElfAnalysis(synthetic_elf) as analysis:
        sites = analysis.call_sites((CALLEE,))
        assert sites, "fixture must contain the GOT call site"
        ledger = EvidenceLedger(tmp_path / "evidence", synthetic_elf)
        assert not ledger.entries, "autonomous query path starts without candidates"
        session = EvidenceSession(ledger, analysis, trace_path=tmp_path / "trace.jsonl")

        # Neutral metadata, paged symbols, and model-provided ASCII searches
        # reveal facts without the controller generating a call-site shortlist.
        info = session.handle({"op": "elf_info"})
        assert info["machine"] == "MIPS" and info["load_segments"]
        assert info["entry_hex"] == f"0x{info['entry']:08x}"
        assert all("vaddr_hex" in segment for segment in info["load_segments"])
        symbols = session.handle({"op": "symbols", "contains": "concat", "limit": 1})
        assert symbols["total"] >= 1 and len(symbols["symbols"]) == 1
        assert symbols["symbols"][0]["value_hex"] == (
            f"0x{symbols['symbols'][0]['value']:08x}")
        calls = session.handle({"op": "indirect_calls", "contains": "concat"})
        assert calls["total"] >= 1
        assert calls["calls"][0]["vaddr"] == sites[0]["vaddr"]
        assert calls["calls"][0]["vaddr_hex"] == (
            f"0x{sites[0]['vaddr']:08x}")
        strings = session.handle({"op": "ascii_search",
                                  "text": "NEUTRAL_QUERY_MARKER"})
        assert strings["matches"]
        assert all("address_hex" in match for match in strings["matches"])
        references = session.handle({
            "op": "data_references", "address": strings["matches"][0]["address"],
        })
        assert references["total"] >= 1
        assert all(item["kind"] in {
            "literal_pair", "word", "gp_base_offset", "gp_base_addend"}
                   for item in references["references"])
        word_reference = next(
            (item for item in references["references"]
             if item["kind"] == "word"), None)
        assert word_reference is not None
        table = session.handle({
            "op": "data_table_context",
            "address": word_reference["vaddr"],
        })
        assert table["address"] == word_reference["vaddr"]
        assert any(item["classification"] == "ascii_pointer"
                   and item["value"] == strings["matches"][0]["address"]
                   for item in table["words"])
        assert any(item["classification"] == "executable_pointer"
                   and "function" in item for item in table["words"])
        assert any(item["op"] == "data_table_context"
                   for item in EvidenceSession.describe_static())
        assert any(item["op"] == "inline_copy_sequence"
                   for item in EvidenceSession.describe_static())
        containing = session.handle({
            "op": "containing_function",
            "address": references["references"][0]["vaddr"],
        })
        assert containing["found"] is True
        function_calls = session.handle({
            "op": "function_calls", "address": containing["function"]["start"],
        })
        assert function_calls["calls"]
        paged = session.handle({
            "op": "function_calls",
            "address": containing["function"]["start"], "offset": 0, "limit": 1,
        })
        assert paged["total"] == len(function_calls["calls"])
        assert paged["returned"] == 1
        if paged["total"] > 1:
            assert paged["next_offset"] == 1 and paged["truncated"] is True

        # disassemble around the site
        answer = session.handle({"op": "disassemble", "site": sites[0]["vaddr"], "around": 8})
        assert answer["window"]["instructions"]
        assert answer["address_hex"] == f"0x{sites[0]['vaddr']:08x}"
        assert answer["window"]["start_hex"] == (
            f"0x{answer['window']['start']:08x}")
        assert all("vaddr_hex" in instruction
                   for instruction in answer["window"]["instructions"])
        cached = session.handle({"op": "disassemble",
                                 "site": sites[0]["vaddr"], "around": 8})
        assert cached["cached"] is True
        assert cached["window"] == answer["window"]

        # Direct reads are possible before any site is registered.
        raw = session.handle({"op": "elf_bytes", "address": sites[0]["vaddr"],
                              "offset": 0, "size": 16})
        assert raw["hex"] == sites[0]["bytes_hex"]
        assert raw["address_hex"] == f"0x{sites[0]['vaddr']:08x}"
        arguments = session.handle({"op": "call_arguments",
                                     "site": sites[0]["vaddr"]})
        assert arguments["callee"] == CALLEE
        assert arguments["arguments"][0]["kind"] == "address"
        assert arguments["arguments"][0]["ascii"] == "NEUTRAL_QUERY_MARKER"
        copy_sequence = session.handle({
            "op": "inline_copy_sequence",
            "address": analysis.symbol(CALLEE),
            "max_instructions": 32,
        })
        assert copy_sequence["candidate_sequences"]
        assert all(item["patch_site_eligible"] is False
                   for item in copy_sequence["stores"])
        assert all(item["patch_site_eligible"] is False
                   for item in copy_sequence["direct_calls"])

        # Only now, after the model supplies an address, does the controller
        # validate and register citeable patch-site evidence.
        registered = session.handle({"op": "register_patch_site",
                                     "address": sites[0]["vaddr"]})
        entry = ledger.get(registered["evidence"])
        assert entry["kind"] == "model_code_site"
        assert entry["site"] == sites[0]["vaddr"]
        assert entry["bytes_hex"] == sites[0]["bytes_hex"]
        assert entry["function_recovery"]["start"] <= entry["site"] < \
            entry["function_recovery"]["end"]
        assert set(registered) == {"op", "evidence", "site", "site_hex",
                                   "bytes_hex"}
        assert registered["site_hex"] == f"0x{sites[0]['vaddr']:08x}"
        assert "function" not in registered and "call" not in registered
        compacted = EvidenceSession.compact_answers([{
            "query": {"op": "register_patch_site", "address": sites[0]["vaddr"]},
            "answer": {**registered, "function": {"name": "hidden"},
                       "call": {"callee": "hidden", "got_vaddr": 1}},
        }])
        assert compacted[0]["answer"] == registered
        assert not ledger.by_kind("static_candidate")

        # Evidence-anchored reads remain available after registration.
        cited = session.handle({"op": "elf_bytes",
                                "evidence": registered["evidence"],
                                "offset": 0, "size": 16})
        assert cited["hex"] == sites[0]["bytes_hex"]
        # unknown evidence rejected
        with pytest.raises(RepairError):
            session.handle({"op": "elf_bytes", "evidence": "e999", "offset": 0, "size": 16})
        # oversized disassembly window rejected
        with pytest.raises(RepairError):
            session.handle({"op": "disassemble", "site": sites[0]["vaddr"], "around": 999})
        # budget accounting advanced
        assert session.used > 0
        assert session.describe()["budget_bytes"] >= session.used
        exposed = str(session.describe_static()).lower()
        assert "call_sites" not in exposed and "static_candidate" not in exposed


def test_register_patch_site_rejects_wrong_shape(synthetic_elf, tmp_path):
    with ElfAnalysis(synthetic_elf) as analysis:
        site = analysis.call_sites((CALLEE,))[0]["vaddr"]
        ledger = EvidenceLedger(tmp_path / "evidence", synthetic_elf)
        session = EvidenceSession(ledger, analysis)
        with pytest.raises(RepairError, match="Patch site rejected"):
            session.handle({"op": "register_patch_site", "address": site + 4})
        assert not ledger.by_kind("model_code_site")


def test_query_addresses_accept_decimal_and_strict_hexadecimal(
        synthetic_elf, tmp_path):
    with ElfAnalysis(synthetic_elf) as analysis:
        ledger = EvidenceLedger(tmp_path / "evidence", synthetic_elf)
        session = EvidenceSession(ledger, analysis)
        site = analysis.call_sites((CALLEE,))[0]["vaddr"]

        decimal = session.handle({"op": "disassemble", "site": site,
                                  "around": 2})
        hexadecimal = session.handle({"op": "disassemble",
                                       "site": hex(site), "around": 2})

        assert decimal["address"] == hexadecimal["address"] == site
        assert decimal["address_hex"] == hexadecimal["address_hex"] == (
            f"0x{site:08x}")
        with pytest.raises(RepairError, match="positive 4-byte-aligned"):
            session.handle({"op": "disassemble", "site": "0x" + "g" * 8,
                            "around": 2})


def test_query_history_strictly_compacts_all_historical_disassembly():
    instructions = [{"vaddr": 0x400000 + index * 4, "hex": "11223344",
                     "mnemonic": "nop", "operands": ""}
                    for index in range(128)]
    entries = []
    for index in range(4):
        entries.append({
            "query": {"op": "disassemble", "site": 0x400000,
                      "around": 128, "ignored": "not prompted"},
            "answer": {"op": "disassemble", "address": 0x400000 + index,
                       "window": {"start": 0x400000,
                                  "instructions": instructions}},
        })

    compacted = EvidenceSession.compact_answers(entries, max_bytes=24 * 1024)

    assert len(compacted) >= 2
    assert compacted[-1]["answer"]["truncated"] is True
    assert len(compacted[-1]["answer"]["window"]["instructions"]) \
        < len(instructions)
    assert compacted[0]["answer"]["truncated"] is True
    assert len(compacted[0]["answer"]["window"]["instructions"]) < len(instructions)
    assert all("ignored" not in entry["query"] for entry in compacted)
    encoded = json.dumps(compacted, ensure_ascii=False, separators=(",", ":"))
    assert len(encoded.encode("utf-8")) <= 24 * 1024


def test_query_history_byte_limit_holds_for_one_large_latest_answer():
    instructions = [{"vaddr": 0x400000 + index * 4,
                     "hex": "11223344", "mnemonic": "addiu",
                     "operands": "register operands " * 8}
                    for index in range(257)]
    compacted = EvidenceSession.compact_answers([{
        "query": {"op": "disassemble", "address": 0x400000,
                  "around": 128},
        "answer": {"op": "disassemble", "address": 0x400000,
                   "window": {"start": 0x3ffe00,
                              "instructions": instructions}},
    }])
    encoded = json.dumps(compacted, ensure_ascii=False,
                         separators=(",", ":")).encode("utf-8")
    assert len(encoded) <= 16 * 1024
    assert compacted[0]["answer"]["truncated"] is True


def test_direct_callers_uses_only_model_provided_target():
    analysis = object.__new__(ElfAnalysis)
    target = 0x00401234
    site = 0x00400100
    jal = (0x03 << 26) | ((target >> 2) & 0x03FFFFFF)
    words = {site: jal, site + 4: 0}
    analysis.executable_segments = lambda: [{"vaddr": site, "filesz": 8}]
    analysis.read_word = lambda address: words.get(address)
    analysis.bytes_at = lambda address, size: b"\x0c\x10\x04\x8d" + b"\0" * 4

    assert analysis.direct_callers(target) == [{
        "vaddr": site, "target": target,
        "bytes_hex": "0c10048d00000000"}]
    assert analysis.direct_callers(target + 4) == []


def test_query_history_compacts_non_disassembly_answers():
    symbols = [{"name": f"symbol_with_a_much_longer_name_{index}",
                "value": 0x400000 + index * 4, "size": 0x100, "type": "STT_FUNC"}
               for index in range(100)]
    old = {"query": {"op": "symbols", "contains": "symbol_", "limit": 100},
           "answer": {"op": "symbols", "contains": "symbol_", "offset": 0,
                      "total": 100, "symbols": symbols}}

    compacted = EvidenceSession.compact_answers([
        old, {"query": {"op": "elf_info"}, "answer": {"op": "elf_info"}}])

    assert compacted[0]["answer"]["truncated"] is True
    assert len(compacted[0]["answer"]["symbols"]) < len(symbols)
    assert compacted[1]["answer"] == {"op": "elf_info"}


def test_objdump_disables_inherited_debuginfod(synthetic_elf, tmp_path,
                                                monkeypatch):
    real_run = subprocess.run
    observed = {}

    def recording_run(*args, **kwargs):
        if args and args[0] and args[0][0] == "llvm-objdump":
            observed["urls"] = kwargs.get("env", {}).get("DEBUGINFOD_URLS")
        return real_run(*args, **kwargs)

    monkeypatch.setenv("DEBUGINFOD_URLS", "https://should-not-be-contacted.invalid")
    monkeypatch.setattr(query_module.subprocess, "run", recording_run)
    with ElfAnalysis(synthetic_elf) as analysis:
        site = analysis.call_sites((CALLEE,))[0]["vaddr"]
        ledger = EvidenceLedger(tmp_path / "evidence", synthetic_elf)
        EvidenceSession(ledger, analysis).handle(
            {"op": "disassemble", "address": site, "around": 2})
    assert observed["urls"] == ""


def test_budget_enforced(synthetic_elf, tmp_path):
    with ElfAnalysis(synthetic_elf) as analysis:
        ledger = EvidenceLedger(tmp_path / "evidence", synthetic_elf)
        session = EvidenceSession(ledger, analysis, budget=1)
        with pytest.raises(RepairError):
            session.handle({"op": "elf_info"})


# ------------------------------------------------------------ real httpd

@pytest.mark.slow
@pytest.mark.skipif(not HTTPD.is_file(), reason="real httpd not present")
def test_real_httpd_static_candidates():
    """Static scan must find the known DIR-825 httpd danger call sites."""
    with ElfAnalysis(HTTPD) as analysis:
        sites = analysis.call_sites(("strcat", "strcpy", "sprintf", "vsprintf"))
        assert sites, "no danger call sites found in real httpd"
        assert len(sites) >= 100, "httpd is strcat/strcpy-heavy; expect many"
        # The known CVE-2025-6291 defect site (patch-report.json):
        # 0x40A624: lw $25,-0x79d4($gp) -> strcat(sp+0xCB0, uri).
        known = [s for s in sites if s["vaddr"] == 0x40A624]
        assert known and known[0]["callee"] == "strcat"
        # GOT slot 0x10003b4c holds the .MIPS.stubs strcat stub.
        assert known[0]["got_vaddr"] == 0x10003B4C
        # Redirect encoding against the real site: lui/ori/jalr + preserved delay.
        redirect = analysis.redirect_words(0x40A624, 0x46C200)
        new_words = struct.unpack(">4I", redirect)
        assert (new_words[0] >> 26) == 0x0F and (new_words[0] & 0xFFFF) == 0x0046
        assert (new_words[1] >> 26) == 0x0D and (new_words[1] & 0xFFFF) == 0xC200
        assert (new_words[2] & 0x3F) == 0x09
        original = analysis.bytes_at(0x40A624, 16)
        assert redirect[12:] == original[12:]
        # The real httpd layout has executable padding for implants.
        padding = analysis.padding_region(256)
        assert padding["capacity"] >= 256
