"""M4: MIPS32 backend, evidence ledger and query session tests."""
from __future__ import annotations

import json
import struct
import subprocess
from pathlib import Path

import pytest
from types import SimpleNamespace

from repair_tool.arch.mips32 import (ElfAnalysis, bytes_to_word,
                                     build_patch_trampoline, encode_addiu,
                                     encode_j, encode_sw,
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

URL_FIELD_PROVENANCE_ASM = r"""
/* URL query lookup -> fatal copy, mirroring `?field=` request parsing. */
    .set noreorder
    .set noat

    .text
    .globl entry
    .type entry, @function
entry:
    addiu   $sp, $sp, -128
    sw      $ra, 120($sp)
    sw      $s0, 80($sp)
    move    $a0, $sp
    lui     $a1, %hi(uid_field)
    ori     $a1, $a1, %lo(uid_field)
    lw      $t9, %call16(strstr)($gp)
    nop
    jalr    $t9
    nop
    move    $a1, $v0
    addiu   $a0, $sp, 64
    lw      $t9, %call16(strcpy)($gp)
    nop
    jalr    $t9
    nop
    lw      $ra, 120($sp)
    lw      $s0, 80($sp)
    addiu   $sp, $sp, 128
    jr      $ra
    nop

    .globl strstr
    .type strstr, @function
strstr:
    jr      $ra
    nop
    .globl strcpy
    .type strcpy, @function
strcpy:
    jr      $ra
    nop

    .section .rodata
uid_field:
    .asciz "?uid="
"""

WRAPPER_COPY_PROVENANCE_ASM = r"""
/* A firmware-local buffer API must still expose destination capacity. */
    .set noreorder
    .set noat

    .text
    .globl entry
    .type entry, @function
entry:
    addiu   $sp, $sp, -128
    lui     $a0, %hi(uid_field)
    ori     $a0, $a0, %lo(uid_field)
    lw      $t9, %call16(strstr)($gp)
    nop
    jalr    $t9
    nop
    move    $a1, $v0
    addiu   $a0, $sp, 64
    lw      $t9, %call16(buffer_copy_string)($gp)
    nop
    jalr    $t9
    nop
    addiu   $sp, $sp, 128
    jr      $ra
    nop

    .globl strstr
    .type strstr, @function
strstr:
    jr      $ra
    nop
    .globl buffer_copy_string
    .type buffer_copy_string, @function
buffer_copy_string:
    jr      $ra
    nop

    .section .rodata
uid_field:
    .asciz "?uid="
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


HNAP_FIELD_PROVENANCE_ASM = r"""
/* XML field lookup -> fatal copy.  The lookup callee is deliberately not a
   known name: recognition must come from the field literal it consumes. */
    .set noreorder
    .set noat

    .text
    .globl entry
    .type entry, @function
entry:
    addiu   $sp, $sp, -128
    sw      $ra, 120($sp)
    sw      $s0, 80($sp)
    move    $a0, $s0
    lui     $a1, %hi(action_field)
    ori     $a1, $a1, %lo(action_field)
    lw      $t9, %call16(ixmlGetElementValueByTag)($gp)
    nop
    jalr    $t9
    nop
    move    $a1, $v0
    addiu   $a0, $sp, 64
    lw      $t9, %call16(strcpy)($gp)
    nop
    jalr    $t9
    nop
    lw      $ra, 120($sp)
    lw      $s0, 80($sp)
    addiu   $sp, $sp, 128
    jr      $ra
    nop

    .globl ixmlGetElementValueByTag
    .type ixmlGetElementValueByTag, @function
ixmlGetElementValueByTag:
    jr      $ra
    nop
    .globl strcpy
    .type strcpy, @function
strcpy:
    jr      $ra
    nop

    .section .rodata
action_field:
    .asciz "Action"
"""

LOOKUP_AND_DIRECT_SAME_FUNCTION_ASM = r"""
/* getenv lookup and a direct strlen consumer share one function, and a later
    unrelated call keeps the lookup's *stale* $a3 via a clobbered_by_call
    chain.  Regression for GO-RT-AC750: the stale register history must not
    turn fopen into an input lookup, and the real getenv must still be a
    candidate source normalizer. */
    .set noreorder
    .set noat

    .text
    .globl entry
    .type entry, @function
entry:
    addiu   $sp, $sp, -128
    sw      $ra, 120($sp)
    lui     $a0, %hi(field)
    ori     $a0, $a0, %lo(field)
    lw      $t9, %call16(getenv)($gp)
    nop
    jalr    $t9
    nop
    move    $a3, $v0          /* keep lookup result in $a3 */
    move    $a0, $v0
    lw      $t9, %call16(strlen)($gp)
    nop
    jalr    $t9
    nop
    lui     $a0, %hi(path)
    ori     $a0, $a0, %lo(path)
    move    $a1, $zero
    lw      $t9, %call16(fopen)($gp)
    nop
    jalr    $t9
    nop
    lw      $ra, 120($sp)
    addiu   $sp, $sp, 128
    jr      $ra
    nop

    .globl getenv
    .type getenv, @function
getenv:
    jr      $ra
    nop
    .globl strlen
    .type strlen, @function
strlen:
    jr      $ra
    nop
    .globl fopen
    .type fopen, @function
fopen:
    jr      $ra
    nop

    .section .rodata
field:
    .asciz "HTTP_SOAPACTION"
path:
    .asciz "/tmp/x"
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
    # The preserved delay slot runs before the replayed move writes $s0.
    # Read $a0 directly to avoid a RAW hazard during 12-byte tail replay.
    source.write_text(SPLIT_SYNTHETIC_ASM.replace(
        "move   $a1, $s0", "move   $a1, $a0", 1))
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
            "00802825")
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


def test_indirect_call_scan_reuses_symbol_and_relocation_maps():
    """A large firmware ELF must not rescan every symbol for each candidate."""
    analysis = object.__new__(ElfAnalysis)
    analysis._dynsym_by_value_cache = {0: "memcpy"}
    analysis._relocation_got_map_cache = {0x10: "memcpy"}
    loads = [{
        "vaddr": 0x1000, "filesz": 16, "memsz": 16,
        "offset": 0, "flags": 1,
    }]
    words = {
        0x1000: (0x23 << 26) | (28 << 21) | (25 << 16) | 0x10,
        0x1004: 0x0320F809,
        0x1008: (0x09 << 26) | (9 << 21) | (10 << 16),
    }
    analysis.load_segments = lambda: loads
    analysis.byte_order = "<"
    analysis._gp_value = lambda: 0
    analysis.read_word = lambda vaddr: words.get(vaddr, 0)
    analysis.bytes_at = lambda vaddr, size: b"\0" * size
    analysis._split_redirect_blocker = lambda jalr_vaddr: None
    analysis._one_word_redirect_blocker = lambda jalr_vaddr: None

    calls = analysis._scan_indirect_calls()

    assert [item["vaddr"] for item in calls] == [0x1000]
    assert analysis._dynsym_by_value_cache == {0: "memcpy"}
    assert analysis._relocation_got_map_cache == {0x10: "memcpy"}


def test_load_segments_are_parsed_once_per_elf_analysis():
    """Frequent byte reads must not repeatedly reparse program headers."""
    analysis = object.__new__(ElfAnalysis)
    loads = [{
        "vaddr": 0x1000, "filesz": 16, "memsz": 16,
        "offset": 0, "flags": 1,
    }]

    class CountingElf:
        def iter_segments(self):
            assert analysis._load_segments_cache is None
            return iter([SimpleNamespace(
                header={"p_type": "PT_LOAD", "p_vaddr": 0x1000,
                        "p_filesz": 16, "p_memsz": 16, "p_offset": 0,
                        "p_flags": 1})])

    analysis.elf = CountingElf()
    analysis._elf_segments_cache = None
    analysis._load_segments_cache = None

    assert analysis.load_segments() == loads
    assert analysis.load_segments() == loads


def test_stack_destination_capacity_stops_at_next_saved_slot():
    analysis = object.__new__(ElfAnalysis)
    words = {
        0x1000: encode_addiu(29, 29, -128),
        0x1004: encode_sw(31, 29, 120),
        0x1008: encode_sw(16, 29, 80),
    }
    analysis.read_word = lambda vaddr: words.get(vaddr)
    answer = {
        "callee": "strcpy",
        "function": {"start": 0x1000, "end": 0x1100},
        "arguments": [{
            "kind": "register_offset", "base_register": 29, "offset": 64,
        }],
    }

    capacity = analysis._stack_destination_capacity(answer)

    assert capacity["bytes"] == 16
    assert capacity["next_stack_store_offset"] == 80

    words.pop(0x1004)
    words.pop(0x1008)
    capacity = analysis._stack_destination_capacity(answer)
    assert capacity["bytes"] == 64
    assert "next_stack_store_offset" not in capacity


def _encode_subu(rd: int, rs: int, rt: int) -> int:
    return (rs << 21) | (rt << 16) | (rd << 11) | 0x23


def test_stack_destination_capacity_sums_variable_frame_part():
    """A ``subu $sp,$sp,$k`` after the fixed prologue belongs to the frame.

    HNAP handlers reserve a fixed ``addiu`` part plus a ``lui``/``ori``
    constant part; saved registers stored before the ``subu`` must be
    shifted into the final frame or every offset above the fixed part
    looks out of frame.
    """
    analysis = object.__new__(ElfAnalysis)
    words = {
        0x1000: encode_addiu(29, 29, -0x100),
        0x1004: encode_sw(31, 29, 0xFC),
        0x1008: encode_lui(3, 1),
        0x100C: encode_ori(3, 3, 0x8330),
        0x1010: _encode_subu(29, 29, 3),
    }
    analysis.read_word = lambda vaddr: words.get(vaddr)
    answer = {
        "callee": "strcpy",
        "function": {"start": 0x1000, "end": 0x1100},
        "arguments": [{
            "kind": "register_offset", "base_register": 29,
            "offset": 0x8330 + 0x40,
        }],
    }

    capacity = analysis._stack_destination_capacity(answer)

    assert capacity["frame_size"] == 0x100 + 0x18330
    assert capacity["next_stack_store_offset"] == 0xFC + 0x18330
    assert capacity["bytes"] == (0xFC + 0x18330) - (0x8330 + 0x40)


def test_stack_destination_capacity_follows_single_caller_argument():
    """A destination owned by the single caller is bounded in its frame.

    The dispatcher passes ``main``'s stack slot as ``$a1``; the handler's
    own frame knows nothing about it.  The capacity must be resolved in the
    caller's frame and the hop must be reported.
    """
    analysis = object.__new__(ElfAnalysis)
    handler = {"start": 0x2000, "end": 0x2100}
    caller = {"start": 0x3000, "end": 0x3100}
    words = {
        0x3000: encode_addiu(29, 29, -0x100),
        0x3004: encode_sw(31, 29, 0xFC),
    }
    analysis.read_word = lambda vaddr: words.get(vaddr)
    analysis.direct_callers = lambda start: (
        [{"vaddr": 0x3050, "target": handler["start"]}]
        if start == handler["start"] else [])
    analysis.call_arguments = lambda site: {
        "function": caller,
        "arguments": [
            {"kind": "address", "value": 0x4000},
            {"kind": "register_offset", "base_register": 29, "offset": 0x80},
            {"kind": "register_offset", "base_register": 29, "offset": 0xA0},
        ],
    }
    answer = {
        "callee": "strcpy",
        "function": handler,
        "arguments": [{
            "kind": "caller_argument", "argument": "$a1",
        }],
    }

    capacity = analysis._stack_destination_capacity(answer)

    assert capacity["decision"] == "destination_stack_frame_established"
    assert capacity["bytes"] == 0xFC - 0x80
    assert capacity["destination_stack_offset"] == 0x80
    assert capacity["via_caller"] == [{
        "call_vaddr": 0x3050, "call_vaddr_hex": "0x00003050",
        "function_start": 0x3000, "function_start_hex": "0x00003000",
        "argument": "$a1",
    }]

    # Two callers make the slot ambiguous; no capacity may be claimed.
    analysis.direct_callers = lambda start: (
        [{"vaddr": 0x3050}, {"vaddr": 0x3060}]
        if start == handler["start"] else [])
    assert analysis._stack_destination_capacity(answer) is None


def test_split_redirect_blocker_uses_target_set_membership():
    """Blocker semantics must not depend on target container order."""
    analysis = object.__new__(ElfAnalysis)
    analysis._branch_targets_cache = {0x2000, 0x1004, 0x3000}

    blocker = analysis._split_redirect_blocker(0x1000)

    assert blocker == {
        "kind": "branch_target_in_redirect_window",
        "target": 0x1004,
        "target_hex": "0x00001004",
    }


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


def test_one_gap_split_call_with_argument_setup_is_redirectable(
        tmp_path_factory):
    """Real DCS firmware puts one argument move between lw/jalr."""
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && clang --version | head -1"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("POSIX shell/clang not available for synthetic ELF")
    if probe.returncode != 0:
        pytest.skip("clang not available for synthetic ELF")
    source_text = SPLIT_SYNTHETIC_ASM.replace(
        "    lw      $t9, %call16(split_impl)($gp)\n"
        "    addiu   $sp, $sp, -32\n"
        "    sw      $ra, 28($sp)\n"
        "    sw      $s0, 24($sp)\n"
        "    move    $s0, $a0\n"
        "    jalr    $t9\n",
        "    lw      $t9, %call16(split_impl)($gp)\n"
        "    move    $s0, $a0\n"
        "    jalr    $t9\n",
    )
    work = tmp_path_factory.mktemp("mips-one-gap")
    source = work / "one-gap.s"
    source.write_text(source_text)
    binary = work / "one-gap"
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
        assert call["gap_instruction_count"] == 1
        assert call["redirectable"] is True
        assert call["redirect_vaddr"] == call["jalr_vaddr"]
        assert call["redirect_span"] == 4
        assert call["replayed_gap_hex"] == ""
        assert call["preserved_delay_hex"] == "02002825"
        registered = analysis.indirect_call_at(call["vaddr"])
        target = analysis.symbol(SPLIT_CALLEE)
        redirect = analysis.redirect_words(call["vaddr"], target)
        assert len(redirect) == 4
        word = struct.unpack(">I", redirect)[0]
        assert word >> 26 == 3
        assert word & 0x03FFFFFF == target >> 2


def test_lw_gp_move_t9_jalr_shape_is_a_redirectable_call(tmp_path_factory):
    """DIR-1960 (MIPSel GCC PIC) loads the PLT slot into $v0 and only
    moves it into $t9 right before jalr.  The scan used to stop at the
    ``move $t9,$v0`` and hid every libc call in the crash function."""
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && clang --version | head -1"],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("POSIX shell/clang not available for synthetic ELF")
    if probe.returncode != 0:
        pytest.skip("clang not available for synthetic ELF")
    source_text = SPLIT_SYNTHETIC_ASM.replace(
        "    lw      $t9, %call16(split_impl)($gp)\n"
        "    addiu   $sp, $sp, -32\n"
        "    sw      $ra, 28($sp)\n"
        "    sw      $s0, 24($sp)\n"
        "    move    $s0, $a0\n"
        "    jalr    $t9\n",
        "    lw      $t9, %call16(split_impl)($gp)\n"
        "    nop\n"
        "    jalr    $t9\n",
    )
    work = tmp_path_factory.mktemp("mips-move-t9")
    source = work / "move-t9.s"
    source.write_text(source_text)
    binary = work / "move-t9"
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    data = bytearray(binary.read_bytes())
    with ElfAnalysis(binary) as probe_analysis:
        lw_vaddr = probe_analysis.symbol("entry")
        lw_offset = probe_analysis.vaddr_to_offset(lw_vaddr)
    # lw $t9 -> lw $v0 (rt=25 -> rt=2); nop -> move $t9,$v0 (addu $25,$2,$0)
    lw_word = struct.unpack_from(">I", data, lw_offset)[0]
    assert lw_word >> 26 == 0x23 and (lw_word >> 16) & 0x1F == 25
    assert struct.unpack_from(">I", data, lw_offset + 4)[0] == 0
    struct.pack_into(">I", data, lw_offset, (lw_word & ~(0x1F << 16)) | (2 << 16))
    struct.pack_into(">I", data, lw_offset + 4, 0x0040C821)
    binary.write_bytes(data)

    with ElfAnalysis(binary) as analysis:
        call = analysis.indirect_calls(SPLIT_CALLEE)[0]
        assert call["sequence"] == "split_t9_jalr"
        assert call["call_shape"] == "lw_gp_move_t9_jalr"
        assert call["loaded_register"] == 2
        assert call["redirectable"] is True
        assert call["redirect_vaddr"] == call["jalr_vaddr"]
        assert call["redirect_span"] == 4
        assert call["replayed_gap_hex"] == ""
        registered = analysis.indirect_call_at(call["vaddr"])
        assert registered["callee"] == SPLIT_CALLEE
        target = analysis.symbol(SPLIT_CALLEE)
        redirect = analysis.redirect_words(call["vaddr"], target)
        assert len(redirect) == 4
        word = struct.unpack(">I", redirect)[0]
        assert word >> 26 == 3
        assert word & 0x03FFFFFF == target >> 2


def test_split_call_with_branch_into_redirect_window_is_rejected(
        tmp_path_factory):
    """An external branch bypassing `lw $t9` into `jalr` must stay rejected;
    an internal branch after `lw $t9` blocks 12-byte replay and falls back
    to the 4-byte 1-word `jalr` redirect."""
    external_source = SPLIT_SYNTHETIC_ASM.replace(
        "    lw      $t9, %call16(split_impl)($gp)\n",
        "    beqz    $a0, 1f\n"
        "     nop\n"
        "    lw      $t9, %call16(split_impl)($gp)\n",
    ).replace(
        "    jalr    $t9\n     move   $a1, $s0\n",
        "1:  jalr    $t9\n     move   $a1, $s0\n",
    )
    work = tmp_path_factory.mktemp("mips-split-branch")
    source = work / "split-branch.s"
    source.write_text(external_source)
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

    internal_source = SPLIT_SYNTHETIC_ASM.replace(
        "    jalr    $t9\n     move   $a1, $s0\n",
        "    beqz    $a0, 1f\n"
        "     nop\n"
        "    nop\n"
        "    nop\n"
        "1:  jalr    $t9\n"
        "     move   $a1, $s0\n",
    )
    internal_src = work / "split-internal-branch.s"
    internal_src.write_text(internal_source)
    internal_bin = work / "split-internal-branch"
    result2 = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(internal_src), "-o", str(internal_bin)],
        capture_output=True, text=True)
    if result2.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result2.stderr[:200]}")
    with ElfAnalysis(internal_bin) as analysis:
        call = analysis.indirect_calls(SPLIT_CALLEE)[0]
        assert call["sequence"] == "split_t9_jalr"
        assert call["redirectable"] is True
        assert call["redirect_vaddr"] == call["jalr_vaddr"]
        assert call["redirect_span"] == 4
        assert call["replayed_gap_hex"] == ""
        site = analysis.indirect_call_at(call["vaddr"])
        assert site["redirect_span"] == 4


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


CALL_OUTPUT_BUFFER_ASM = r"""
/* sprintf(buf, fmt, request_arg) then system(buf): mirrors CGI command
   builders where the tainted fragment reaches the sink only through the
   callee's output, and $a3 is stale after the intermediate call. */
    .set noreorder
    .set noat

    .text
    .globl entry
    .type entry, @function
entry:
    lw      $a3, 0x48($fp)
    lui     $a0, %hi(output)
    ori     $a0, $a0, %lo(output)
    lui     $a1, %hi(format)
    ori     $a1, $a1, %lo(format)
    lw      $t9, %call16(sprintf)($gp)
    nop
    jalr    $t9
    nop
    lui     $a0, %hi(output)
    ori     $a0, $a0, %lo(output)
    lw      $t9, %call16(system)($gp)
    nop
    jalr    $t9
    nop
    jr      $ra
    nop

    .globl sprintf
    .type sprintf, @function
sprintf:
    jr      $ra
    nop
    .globl system
    .type system, @function
system:
    jr      $ra
    nop

    .section .rodata
format:
    .asciz "sh %s_%d.sh"
output:
    .asciz ""
"""


CALL_OUTPUT_STACK_BUFFER_ASM = r"""
/* Stack command buffer: addiu $s0,$sp,N; move $a0,$s0; sprintf; an unrelated
   call in between; move $a0,$s0; popen.  Mirrors CGI command builders whose
   buffer is a local, not a global. */
    .set noreorder
    .set noat

    .text
    .globl entry
    .type entry, @function
entry:
    addiu   $sp, $sp, -64
    addiu   $s0, $sp, 16
    move    $a0, $s0
    lui     $a1, %hi(format)
    ori     $a1, $a1, %lo(format)
    move    $a2, $a3
    lw      $t9, %call16(sprintf)($gp)
    nop
    jalr    $t9
    nop
    move    $a0, $s0
    lw      $t9, %call16(strlen)($gp)
    nop
    jalr    $t9
    nop
    move    $a0, $s0
    lui     $a1, %hi(mode)
    ori     $a1, $a1, %lo(mode)
    lw      $t9, %call16(popen)($gp)
    nop
    jalr    $t9
    nop
    jr      $ra
    addiu   $sp, $sp, 64

    .globl sprintf
    .type sprintf, @function
sprintf:
    jr      $ra
    nop
    .globl strlen
    .type strlen, @function
strlen:
    jr      $ra
    nop
    .globl popen
    .type popen, @function
popen:
    jr      $ra
    nop

    .section .rodata
format:
    .asciz "tool -v %s"
mode:
    .asciz "r"
"""


def _compile_synthetic(source_text: str, tmp_path):
    source = tmp_path / "fixture.s"
    source.write_text(source_text)
    binary = source.with_suffix("")
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")
    return binary


def test_call_arguments_mark_stale_registers_and_output_buffer(tmp_path):
    binary = _compile_synthetic(CALL_OUTPUT_BUFFER_ASM, tmp_path)
    with ElfAnalysis(binary) as analysis:
        site = next(item["vaddr"] for item in analysis.indirect_calls("system"))
        by_name = {item["name"]: item
                   for item in analysis.call_arguments(site)["arguments"]}
    assert by_name["$a0"]["kind"] == "call_output_buffer"
    assert by_name["$a0"]["produced_by"]["callee"] == "sprintf"
    producer_args = by_name["$a0"]["produced_by"]["arguments"]
    assert producer_args[1]["ascii"] == "sh %s_%d.sh"
    assert producer_args[3]["kind"] == "memory_load"
    assert by_name["$a3"]["kind"] == "clobbered_by_call"
    assert by_name["$a3"]["clobbering_callee"] == "sprintf"
    assert by_name["$a3"]["previous"]["kind"] == "memory_load"
    assert by_name["$a1"]["kind"] == "clobbered_by_call"


def test_call_arguments_mark_reloaded_stack_output_buffer(tmp_path):
    binary = _compile_synthetic(CALL_OUTPUT_STACK_BUFFER_ASM, tmp_path)
    with ElfAnalysis(binary) as analysis:
        site = next(item["vaddr"] for item in analysis.indirect_calls("popen"))
        by_name = {item["name"]: item
                   for item in analysis.call_arguments(site)["arguments"]}
    assert by_name["$a0"]["kind"] == "call_output_buffer"
    assert by_name["$a0"]["base_register"] == 29
    assert by_name["$a0"]["offset"] == 16
    # The unrelated strlen call in between must not be mistaken for the
    # producer.
    assert by_name["$a0"]["produced_by"]["callee"] == "sprintf"
    producer = by_name["$a0"]["produced_by"]["arguments"]
    assert producer[1]["ascii"] == "tool -v %s"
    assert producer[2]["kind"] == "caller_argument"
    # The moved caller_argument that fed sprintf's $a2 was written in the
    # call's own path and is stale once sprintf returns; the popen slice must
    # not present it as a live argument.
    assert by_name["$a2"]["kind"] == "clobbered_by_call"
    assert by_name["$a2"]["previous"]["kind"] == "caller_argument"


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


def test_request_source_dataflow_recovers_url_lookup_and_stack_capacity(
        tmp_path_factory):
    try:
        subprocess.run(["clang", "--version"], capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("cross toolchain not available")
    source = tmp_path_factory.mktemp("mips-url-source") / "chain.s"
    source.write_text(URL_FIELD_PROVENANCE_ASM)
    binary = source.with_suffix("")
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    with ElfAnalysis(binary) as analysis:
        dataflow = analysis.request_source_dataflow("uid")
        assert dataflow["literal"] == "?uid="
        assert [item["callee"] for item in dataflow["input_lookups"]] == [
            "strstr"]
        assert dataflow["decision"] == "direct_source_available"

        copy_site = analysis.call_sites(("strcpy",))[0]["vaddr"]
        call_arguments = analysis.call_arguments(copy_site)
        assert call_arguments["capacity"]["bytes"] == 16
        assert call_arguments["capacity"]["next_stack_store_offset"] == 80
        flow = analysis.argument_flow(copy_site, "uid")
        assert flow["request_source_decision"] == "direct_source_available"
        assert flow["capacity"]["decision"] == (
            "destination_stack_frame_established")
        assert flow["capacity"]["bytes"] == 16
        assert flow["wrapper_guard_evidence"][
            "destination_capacity"]["bytes"] == 16


def test_request_source_lookup_is_recognized_by_field_literal(
        tmp_path_factory):
    """An XML field lookup keeps its name outside every helper allowlist.

    The lookup is recognized because it receives the confirmed field literal;
    its return value copied by the fatal sink is the direct source, so the
    sink exposes wrapper guard evidence instead of ``not_proven``.
    """
    try:
        subprocess.run(["clang", "--version"], capture_output=True,
                       text=True)
    except FileNotFoundError:
        pytest.skip("cross toolchain not available")
    source = tmp_path_factory.mktemp("mips-hnap-source") / "chain.s"
    source.write_text(HNAP_FIELD_PROVENANCE_ASM)
    binary = source.with_suffix("")
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    with ElfAnalysis(binary) as analysis:
        dataflow = analysis.request_source_dataflow("Action")
        assert dataflow["literal"] == "Action"
        assert [item["callee"] for item in dataflow["input_lookups"]] == [
            "ixmlGetElementValueByTag"]
        assert "confirmed_input_lookup_not_recovered" not in (
            dataflow["warnings"])
        assert dataflow["decision"] == "direct_source_available"

        direct = dataflow["direct_source_consumers"]
        assert [(item["callee"], item["argument_index"])
                for item in direct] == [("strcpy", 1)]
        assert dataflow["candidate_source_normalizers"][0]["callee"] == (
            "strcpy")

        copy_site = analysis.call_sites(("strcpy",))[0]["vaddr"]
        flow = analysis.argument_flow(copy_site, "Action")
        assert flow["request_source_decision"] == "direct_source_available"
        by_name = {item["name"]: item for item in flow["arguments"]}
        assert by_name["$a1"]["request_source_class"] == "direct"
        assert by_name["$a1"]["request_source_argument"]["callee"] == (
            "ixmlGetElementValueByTag")
        assert by_name["$a0"]["kind"] == "register_offset"
        assert by_name["$a0"]["base_register"] == 29
        assert by_name["$a0"]["offset"] == 64
        assert flow["capacity"]["decision"] == (
            "destination_stack_frame_established")
        assert flow["capacity"]["bytes"] == 16
        guard = flow["wrapper_guard_evidence"]
        assert guard["source_argument_index"] == 1
        assert guard["destination_capacity"]["bytes"] == 16


def test_request_source_lookup_survives_stale_register_history(tmp_path):
    """GO-RT-AC750 regression: a later unrelated call whose $a3 still carries
    the getenv result via a clobbered_by_call chain must not be classified as
    an input lookup, and the real getenv must still reach the normalizer list
    even though the same function also has a direct consumer."""
    binary = _compile_synthetic(LOOKUP_AND_DIRECT_SAME_FUNCTION_ASM, tmp_path)
    with ElfAnalysis(binary) as analysis:
        dataflow = analysis.request_source_dataflow("HTTP_SOAPACTION")
        assert [item["callee"] for item in dataflow["input_lookups"]] == [
            "getenv"]
        normalizers = dataflow["candidate_source_normalizers"]
        assert normalizers[0]["callee"] == "strlen"
        assert normalizers[0]["origin_class"] == "direct"
        lookups = [item for item in normalizers
                   if item["origin_class"] == "input_lookup"]
        assert [item["callee"] for item in lookups] == ["getenv"]
        assert lookups[0]["basis"] == "confirmed_redirectable_request_lookup"


def test_firmware_buffer_copy_string_has_destination_capacity(
        tmp_path_factory):
    try:
        subprocess.run(["clang", "--version"], capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("cross toolchain not available")
    source = tmp_path_factory.mktemp("mips-wrapper-copy") / "chain.s"
    source.write_text(WRAPPER_COPY_PROVENANCE_ASM)
    binary = source.with_suffix("")
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    with ElfAnalysis(binary) as analysis:
        dataflow = analysis.request_source_dataflow("uid")
        assert dataflow["literal"] == "?uid="
        assert [item["callee"] for item in dataflow["input_lookups"]] == [
            "strstr"]
        assert dataflow["decision"] == "direct_source_available"

        copy_site = analysis.call_sites(("buffer_copy_string",))[0]["vaddr"]
        flow = analysis.argument_flow(copy_site, "uid")
        assert flow["request_source_decision"] == "direct_source_available"
        assert flow["capacity"]["decision"] == (
            "destination_stack_frame_established")
        assert flow["capacity"]["bytes"] == 64
        assert flow["wrapper_guard_evidence"][
            "destination_capacity"]["bytes"] == 64


def test_data_references_resolve_unaligned_request_field_literal(
        tmp_path_factory):
    source = tmp_path_factory.mktemp("mips-unaligned-literal") / "chain.s"
    source.write_text(r"""
        .set noreorder
        .set noat
        .section .rodata
        .byte 0x41
    field:
        .ascii "?uid=\0"
        .section .text
        .globl entry
        .type entry, @function
    entry:
        lui $a0, %hi(field)
        ori $a0, $a0, %lo(field)
        jr $ra
        nop
    """)
    binary = source.with_suffix("")
    result = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {result.stderr[:200]}")

    with ElfAnalysis(binary) as analysis:
        address = analysis.symbol("field")
        assert address % 4 != 0
        references = analysis.data_references(address)
        literal = next(item for item in references
                       if item["kind"] == "literal_pair")
        assert literal["vaddr"] == analysis.symbol("entry")
        dataflow = analysis.request_source_dataflow("uid")
        assert dataflow["literal"] == "?uid="
        assert not any(item.get("reason")
                       == "literal_address_is_not_word_aligned"
                       for item in dataflow["unresolved"])
        assert dataflow["functions"][0]["references"][0]["kind"] == (
            "literal_pair")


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


def test_rodata_ascii_word_does_not_split_cold_block_function():
    """ASCII string tails like 'TED\\0' must not inject fake function starts
    or truncate forward-branched cold blocks past an early return epilogue."""
    from repair_tool.arch.mips32 import encode_beq, encode_bne, REG_SP

    analysis = object.__new__(ElfAnalysis)
    analysis.byte_order = "<"
    analysis.word_struct = struct.Struct("<I")
    analysis.elf = SimpleNamespace(
        header={"e_entry": 0x0044438C},
        iter_sections=lambda: [
            SimpleNamespace(name=".text", header={
                "sh_type": "SHT_PROGBITS", "sh_flags": 0x6,
                "sh_addr": 0x0044438C, "sh_offset": 0, "sh_size": 0x200,
            }),
            SimpleNamespace(name=".rodata", header={
                "sh_type": "SHT_PROGBITS", "sh_flags": 0x2,
                "sh_addr": 0x00490000, "sh_offset": 0x200, "sh_size": 0x20,
            }),
        ],
    )
    analysis.sections = {s.name: s for s in analysis.elf.iter_sections()}
    analysis.symbol_records = []
    analysis._function_starts_cache = None
    analysis._load_segments_cache = None
    # Function 0x0044438c..0x0044457c with an early return at 0x00444508
    # and a forward branch 0x00444524 -> 0x00444554 (same bytes as "TED\0").
    words = {
        0x0044438C: encode_addiu(REG_SP, REG_SP, -0x48),
        0x00444390: encode_sw(16, REG_SP, 0x28),
        0x0044440C: encode_beq(2, 0, (0x00444510 - 0x00444410) // 4),
        0x00444508: encode_jr(31),
        0x0044450C: 0,
        0x00444524: encode_bne(2, 0, (0x00444554 - 0x00444528) // 4),
        0x00444528: 0,
        0x00444574: encode_j(0x00444574, 0x00444420),
        0x0044457C: encode_lui(28, 0xB),
    }
    text_bytes = bytearray(0x200)
    for addr, w in words.items():
        struct.pack_into("<I", text_bytes, addr - 0x0044438C, w)
    # 0x00444554 little-endian == b"TED\0" after b"ENCRYP"
    rodata = b"ENCRYP" + b"TED\0" + b"\x00" * 22
    analysis.data = bytes(text_bytes) + rodata
    analysis.load_segments = lambda: [
        {"vaddr": 0x0044438C, "filesz": 0x200, "memsz": 0x200, "offset": 0, "flags": 5},
        {"vaddr": 0x00490000, "filesz": 0x20, "memsz": 0x20, "offset": 0x200, "flags": 4},
    ]
    analysis.executable_segments = lambda: [analysis.load_segments()[0]]
    analysis.read_word = lambda vaddr: (
        struct.unpack_from("<I", analysis.data, vaddr - 0x0044438C)[0]
        if 0x0044438C <= vaddr < 0x0044458C else None
    )
    analysis.bytes_at = lambda vaddr, size: analysis.data[vaddr - 0x0044438C:vaddr - 0x0044438C + size]
    analysis._dynsym_by_value = lambda: {}

    starts = analysis._function_start_candidates()
    assert 0x00444554 not in starts
    fn = analysis.containing_function(0x0044438C)
    assert fn is not None
    assert fn["end"] >= 0x00444558
    fn_cold = analysis.containing_function(0x00444558)
    assert fn_cold is not None and fn_cold["start"] == 0x0044438C


def test_stack_destination_capacity_accepts_call_output_buffer_and_downstream_callee():
    """Both call_output_buffer destinations and local callee stack buffers are reported."""
    analysis = object.__new__(ElfAnalysis)
    words = {
        0x1000: encode_addiu(29, 29, -0x48),
        0x1004: encode_sw(16, 29, 0x28),
    }
    analysis.read_word = lambda vaddr: words.get(vaddr)
    capacity = analysis._stack_destination_capacity({
        "callee": "strcpy",
        "function": {"start": 0x1000, "end": 0x1100},
        "arguments": [{
            "kind": "call_output_buffer", "base_register": 29, "offset": 0x18,
            "produced_by": {"callee": "memset", "call_vaddr": 0x1010, "arguments": []},
        }],
    })
    assert capacity is not None
    assert capacity["bytes"] == 0x28 - 0x18

    # Simulate caller calling a local helper with an internal 608-byte buffer.
    helper_words = {
        0x2000: encode_addiu(29, 29, -0x280),
        0x2004: encode_sw(16, 29, 0x278),
        0x2008: encode_addiu(2, 29, 0x18),
        0x200C: 0xA0440000,  # sb $a0, 0($v0)
    }
    analysis.read_word = lambda vaddr: helper_words.get(vaddr)
    analysis._dynsym_by_value = lambda: {}
    analysis.executable_segments = lambda: [
        {"vaddr": 0x1000, "filesz": 0x2000, "memsz": 0x2000, "offset": 0, "flags": 5}
    ]
    analysis.containing_function = lambda addr: (
        {"start": 0x2000, "end": 0x2100} if 0x2000 <= addr < 0x2100
        else {"start": 0x1000, "end": 0x1200}
    )
    analysis.function_calls = lambda start: (
        [{"vaddr": 0x1050, "target": 0x2000, "sequence": "direct_jal"}]
        if start == 0x1000 else []
    )
    analysis.call_arguments = lambda site, _include_callee_buffers=True: {
        "arguments": [{"kind": "register_offset", "base_register": 29, "offset": 0x40}]
    }
    buf_info = analysis._local_callee_internal_stack_buffer(0x2000)
    assert buf_info is not None
    assert buf_info["saved_register_boundary_bytes"] == 0x278 - 0x18
    downstream = analysis._downstream_local_stack_buffer(
        {"start": 0x1000, "end": 0x1200}, 0x1020,
        {"kind": "register_offset", "base_register": 29, "offset": 0x40},
        1024,
    )
    assert downstream is not None
    assert downstream["call_site"] == 0x1050
    assert downstream["effective_capacity_bytes"] == 0x260


def test_split_t9_jalr_falls_back_to_one_word_when_internal_branch_blocks_12_byte():
    """Gap >= 2 split calls with internal branches to jalr fall back to 4-byte jal redirect."""
    from repair_tool.arch.mips32 import encode_bne, REG_GP, REG_T9

    analysis = object.__new__(ElfAnalysis)
    analysis.byte_order = "<"
    analysis.word_struct = struct.Struct("<I")
    analysis.elf = SimpleNamespace(header={"e_type": "ET_EXEC"})
    analysis._dynsym_by_value_cache = None
    analysis._relocation_got_map_cache = None
    analysis._all_indirect_calls_cache = None
    analysis._branch_targets_cache = None
    analysis._branch_sources_by_target_cache = None
    got_vaddr = 0x10008010
    analysis._gp_value = lambda: 0x10008000
    analysis._relocation_got_map = lambda: {got_vaddr: "get_cgi"}
    analysis._dynsym_by_value = lambda: {0x00401000: "get_cgi"}
    # lw $t9, 0x10($gp); bne $2, $0, jalr_vaddr; nop; addiu; addiu; jalr $t9; addiu $4,$0,0
    lw_vaddr = 0x004105C4
    jalr_vaddr = 0x004105DC
    words = {
        lw_vaddr: encode_lw(REG_T9, REG_GP, 0x10),
        0x004105C8: encode_bne(2, 0, (jalr_vaddr - 0x004105CC) // 4),
        0x004105CC: 0,
        0x004105D0: encode_addiu(5, 5, 1),
        0x004105D4: encode_addiu(6, 6, 2),
        0x004105D8: encode_addiu(7, 7, 3),
        jalr_vaddr: encode_jalr(REG_T9),
        jalr_vaddr + 4: encode_addiu(4, 4, 4),
        got_vaddr: 0x00401000,
    }
    analysis.load_segments = lambda: [
        {"vaddr": 0x004105C0, "filesz": 0x30, "memsz": 0x30, "offset": 0, "flags": 5}
    ]
    analysis.executable_segments = analysis.load_segments
    analysis.read_word = lambda v: words.get(v, 0)
    analysis.bytes_at = lambda v, span: b"".join(
        word_to_bytes(words.get(v + i, 0), "<") for i in range(0, span, 4)
    )

    calls = analysis._scan_indirect_calls()
    assert len(calls) == 1
    assert calls[0]["redirectable"] is True
    assert calls[0]["redirect_vaddr"] == jalr_vaddr
    assert calls[0]["redirect_span"] == 4
    assert calls[0]["replayed_gap_hex"] == ""
    site = analysis.indirect_call_at(lw_vaddr)
    assert site["redirectable"] is True
    assert site["redirect_span"] == 4
    # A branch from outside (before lw_vaddr) targeting jalr_vaddr must still block.
    assert analysis._one_word_redirect_blocker(jalr_vaddr, lw_vaddr) is None
    assert analysis._one_word_redirect_blocker(jalr_vaddr, jalr_vaddr) is not None


def test_exported_dynsym_local_callee_keeps_internal_stack_buffer():
    """Exported .text helpers present in .dynsym (non-stub) expose internal stack buffers."""
    from types import SimpleNamespace
    from repair_tool.arch.mips32 import ElfAnalysis, REG_SP, REG_RA, REG_GP, REG_T9, word_to_bytes
    from repair_tool.arch.mips32_encoding import encode_addiu, encode_sw, encode_lui, encode_jr

    REG_A0 = 4

    def encode_sb(rt, rs, offset):
        return (0x28 << 26) | (rs << 21) | (rt << 16) | (offset & 0xFFFF)

    analysis = object.__new__(ElfAnalysis)
    analysis.byte_order = "<"
    analysis.word_struct = struct.Struct("<I")
    stub_sec = SimpleNamespace(name=".MIPS.stubs", **{"__getitem__": lambda s, k: {"sh_addr": 0x426A80, "sh_size": 0x100}[k]})
    class FakeSec:
        def __init__(self, name, addr, size):
            self.name = name
            self._d = {"sh_addr": addr, "sh_size": size}
        def __getitem__(self, k):
            return self._d[k]
    analysis.elf = SimpleNamespace(
        header={"e_type": "ET_EXEC"},
        iter_sections=lambda: [FakeSec(".text", 0x412000, 0x1000), FakeSec(".MIPS.stubs", 0x426A80, 0x100)],
    )
    analysis._dynsym_by_value_cache = None
    analysis._callee_stack_buffer_cache = None
    callee_start = 0x00412594
    words = {
        callee_start: encode_addiu(REG_SP, REG_SP, -616),
        callee_start + 4: encode_sw(REG_RA, REG_SP, 612),
        callee_start + 8: encode_sb(REG_A0, REG_SP, 12),
        callee_start + 12: encode_jr(REG_RA),
        callee_start + 16: encode_addiu(REG_SP, REG_SP, 616),
    }
    analysis.executable_segments = lambda: [
        {"vaddr": 0x00412500, "filesz": 0x2000, "memsz": 0x2000, "offset": 0, "flags": 5}
    ]
    analysis.load_segments = analysis.executable_segments
    analysis._dynsym_by_value = lambda: {callee_start: "replace_special_char", 0x426A80: "strcpy"}
    analysis.containing_function = lambda addr: (
        {"start": callee_start, "end": callee_start + 20, "name": "replace_special_char"}
        if callee_start <= addr < callee_start + 20 else None
    )
    analysis.function_calls = lambda start: []
    analysis.read_word = lambda v: words.get(v, 0)
    analysis.bytes_at = lambda v, span: b"".join(word_to_bytes(words.get(v + i, 0), "<") for i in range(0, span, 4))

    assert analysis._is_imported_stub_address(callee_start) is False
    assert analysis._is_imported_stub_address(0x426A80) is True
    buf = analysis._local_callee_internal_stack_buffer(callee_start)
    assert isinstance(buf, dict)
    assert buf["effective_capacity_bytes"] == 600
    assert analysis._local_callee_internal_stack_buffer(0x426A80) is None


def test_non_fallthrough_branch_and_early_return_preserve_stack_capacity():
    """Mid-function jr $ra epilogues and non-fallthrough barriers preserve incoming branch $a0 stack capacity."""
    from types import SimpleNamespace
    from repair_tool.arch.mips32 import ElfAnalysis, REG_SP, REG_RA, REG_T9, word_to_bytes
    from repair_tool.arch.mips32_encoding import (
        INSTRUCTION_JR_RA, encode_addiu, encode_beq, encode_bne, encode_jr, encode_lw, NOP,
    )

    REG_GP = 28
    REG_A0 = 4
    analysis = object.__new__(ElfAnalysis)
    analysis.byte_order = ">"
    analysis.word_struct = struct.Struct(">I")
    analysis.elf = SimpleNamespace(header={"e_type": "ET_EXEC"}, iter_sections=lambda: [])
    analysis._dynsym_by_value_cache = None
    analysis._reloc_got_cache = None

    fn_start = 0x00409100
    site = 0x00409200
    words = {
        fn_start: encode_addiu(REG_SP, REG_SP, -3368),
        # mid-function early return with delay-slot $sp pop
        0x00409140: INSTRUCTION_JR_RA,
        0x00409144: encode_addiu(REG_SP, REG_SP, 3368),
        # conditional branch jumping over another block directly to site, setting $a0 in delay slot
        0x00409180: encode_bne(2, 0, (site - (0x00409180 + 4)) >> 2),
        0x00409184: encode_addiu(REG_A0, REG_SP, 0x0CB0),
        # unrelated prior call right before barrier
        0x004091C0: encode_lw(REG_T9, REG_GP, -0x78E8 & 0xFFFF),
        0x004091C4: encode_lw(REG_T9, REG_GP, -0x78E8 & 0xFFFF),
        0x004091C8: 0x0320F809,  # jalr $t9 (clobbers $a0 along fallthrough path)
        0x004091CC: NOP,
        0x004091F8: encode_beq(0, 0, -4),  # unconditional b (non-fallthrough barrier at site - 8)
        0x004091FC: NOP,
        site: encode_lw(REG_T9, REG_GP, -0x79D4 & 0xFFFF),
        site + 4: NOP,
        site + 8: 0x0320F809,  # jalr $t9
        site + 12: NOP,
    }
    analysis.read_word = lambda v: words.get(v, NOP if fn_start <= v < site + 20 else None)
    analysis.bytes_at = lambda v, span: b"".join(word_to_bytes(words.get(v + i, NOP), ">") for i in range(0, span, 4))
    analysis.containing_function = lambda addr: (
        {"start": fn_start, "end": site + 20, "name": None} if fn_start <= addr < site + 20 else None
    )
    analysis.indirect_calls = lambda _f="": [{
        "vaddr": site, "jalr_vaddr": site + 8, "callee": "strcat", "sequence": "canonical_16_byte",
        "redirectable": True, "got_value": 0x420000,
    }]
    analysis._relocation_got_map = lambda: {}
    analysis._dynsym_by_value = lambda: {0x420000: "strcat"}
    analysis._gp_value = lambda: 0x10008000
    analysis._ascii_at = lambda _v: None
    analysis.direct_callers = lambda _a: []
    analysis._downstream_local_stack_buffer = lambda *_a, **_k: None
    analysis._local_callee_internal_stack_buffer = lambda *_a, **_k: None

    res = analysis.call_arguments(site)
    assert res["arguments"][0]["kind"] == "register_offset"
    assert res["arguments"][0]["offset"] == 0x0CB0
    assert res["capacity"]["bytes"] == 3368 - 0x0CB0
