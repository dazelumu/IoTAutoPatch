"""M5: repair proposal validation + cross-compile + implant tests."""
from __future__ import annotations

import struct
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from repair_tool.arch.mips32 import ElfAnalysis
from repair_tool.config import RepairError
from repair_tool.firmware.evidence import (EvidenceLedger,
                                           register_model_code_site)
from repair_tool.firmware.implant import (build_candidate,
                                          compile_repair_object,
                                          validate_repair_object)
from repair_tool.firmware.implant import APPEND_SEGMENT_ALIGNMENT as APPEND_ALIGNMENT
from repair_tool.firmware.propose import (candidate_payload, proposal_prompt,
                                          validate_proposal)
from repair_tool.firmware import implant as implant_module


def test_wrapper_split_gap_replay_preserves_little_endian_words():
    """A raw little-endian gap byte string is not a big-endian word value."""
    source = implant_module._wrapper_source(
        "int repair_entry(void) { return 0; }",
        "70a0a52478a0c624",
        byte_order="<",
    )
    assert '.word 0x24a5a070' in source
    assert '.word 0x24c6a078' in source

    big = implant_module._wrapper_source(
        "int repair_entry(void) { return 0; }",
        "70a0a524",
        byte_order=">",
    )
    assert '.word 0x70a0a524' in big


CALLEE = "concat_impl"
DIRECT_JAL_ASM = r"""
    .set noreorder
    .set noat
    .set nomicromips
    .abicalls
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

DIRECT_JAL_EXEC_ASM = r"""
    .set noreorder
    .set noat
    .set nomicromips
    .set nomacro
    .text
    .globl __start
__start:
    addiu $v0, $zero, 7
    jal entry
     nop
    move $a0, $v1
    andi $a0, $a0, 0xff
    li $v0, 4001
    syscall
     nop
    li $v0, 4001
    syscall
     nop
1:
    b 1b
     nop

    .globl entry
    .type entry, @function
entry:
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    jal direct_helper
     addiu $v0, $v0, 3
    move $v1, $v0
    lw $ra, 4($sp)
    addiu $sp, $sp, 8
    jr $ra
     nop
    .size entry, .-entry

    .globl direct_helper
    .type direct_helper, @function
direct_helper:
    addiu $v0, $v0, 11
    jr $ra
     nop
    .size direct_helper, .-direct_helper

    .section .foo,"ax",@progbits
    .byte 0
    .space 0x1000
"""

SPLIT_JALR_NORMALIZATION_ASM = r"""
    .set noreorder
    .set noat
    .set nomicromips
    .set nomacro
    .text
    /* Preserve one wholly-zero PT_NULL entry for appended implant fallback.
       The normal .foo executable padding is deliberately made unusable by
       placing the section-header table inside its page-sized file range. */
    .globl __start
__start:
    lui $gp, %hi(_gp)
    addiu $gp, $gp, %lo(_gp)
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    lui $t9, %hi(entry)
    addiu $t9, $t9, %lo(entry)
    jalr $t9
     nop
    move $a0, $v1
    andi $a0, $a0, 0xff
    li $v0, 4001
    syscall
     nop
1:
    b 1b
     nop

    .globl entry
    .type entry, @function
entry:
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    lui $a3, %hi(request)
    addiu $a3, $a3, %lo(request)
    lw $t9, %call16(normalize_me)($gp)
    addiu $a3, $a3, 4
    addiu $a2, $zero, 1
    jalr $t9
     move $a1, $zero
    lw $ra, 4($sp)
    addiu $sp, $sp, 8
    jr $ra
     nop
    .size entry, .-entry

    .globl normalize_me
    .type normalize_me, @function
normalize_me:
    lbu $t0, 0($a3)
    beq $t0, $zero, terminated
     nop
    lbu $t0, 7($a3)
    beq $t0, $zero, normalized
     nop
    li $v0, 22
    move $v1, $v0
    move $v0, $t1
    jr $ra
     nop
terminated:
    li $v1, 20
    move $v0, $t1
    jr $ra
     nop
normalized:
    li $v0, 21
    move $v1, $v0
    jr $ra
     nop
    .size normalize_me, .-normalize_me

    .data
request:
    .fill 128, 1, 65

    .section .foo,"ax",@progbits
    .byte 0
    .space 0x1000
"""


def _tool_ok() -> bool:
    try:
        probe = subprocess.run(
            ["sh", "-c", "command -v clang && command -v qemu-mips"],
            capture_output=True, text=True)
    except FileNotFoundError:
        return False
    return probe.returncode == 0


# ------------------------------------------------------------ fixtures

RUNNER_ASM = r"""
/* Synthetic target whose entry() calls concat_impl() through the classic o32
   GOT sequence -- the same calling pattern the DIR-825 httpd uses for
   strcat/strcpy. The runner loads $gp (a static image has no ld.so to do
   it), builds a small frame with the saved $ra at sp+44, passes dst=sp+0
   (56 bytes below the saved $ra) and src=a 200-byte filler, calls entry()
   and exits with the byte count.

   The planted defect: concat_impl copies without any bound, so the filler
   overruns the 56-byte gap, smashes the saved $ra with 0x41 bytes and the
   returning entry() jumps to 0x41414141 -> SIGSEGV -- the same failure
   class as the CVE-2025-6291 httpd overflow, visible as a fatal exit. */

    .set noreorder
    .set noat

    .text
    .globl __start
__start:
    /* initialize $gp: static image, no ld.so */
    lui     $gp, %hi(_gp)
    addiu   $gp, $gp, %lo(_gp)
    /* frame: 64 bytes; saved $ra -> finish; dst buffer at sp+0 (44 bytes
       below the saved slot). __start JUMPS through the saved $ra at the
       end, so smashing it redirects control flow to 0x41414141. */
    addiu   $sp, $sp, -64
    lui     $t0, %hi(finish)
    addiu   $t0, $t0, %lo(finish)
    sw      $t0, 44($sp)
    sw      $zero, 0($sp)
    move    $a0, $sp                 /* dst = sp+0 */
    lui     $a1, %hi(filler)
    addiu   $a1, $a1, %lo(filler)
    lw      $t9, %call16(entry)($gp)
    nop
    jalr    $t9
    nop
    /* tail-jump through the frame slot: intact -> finish; smashed -> 0x41.. */
    lw      $t0, 44($sp)
    addiu   $sp, $sp, 64
    jr      $t0
     nop

    .type  finish, @function
finish:
    /* exit(total & 0xff) -- Linux o32 exit syscall is 4001 */
    move    $a0, $v0
    andi    $a0, $a0, 0xff
    li      $v0, 4001
    syscall
    nop
    /* unreachable fallback */
1:  b       1b
     nop

    .globl entry
    .type  entry, @function
entry:
    /* real function shape: save $ra, call, restore, return (the DIR-825
       httpd call sites live inside functions like do_file, not tail calls) */
    addiu   $sp, $sp, -16
    sw      $ra, 12($sp)
    sw      $a0, 0($sp)
    sw      $a1, 4($sp)
    lw      $t9, %call16(concat_impl)($gp)
    nop
    jalr    $t9
    nop
    /* second defect call site: same (dst, src) restored so its unbounded
       copy keeps targeting the small frame buffer (crash stays
       attributable) while giving multi-edit proposals a second site. */
    lw      $a0, 0($sp)
    lw      $a1, 4($sp)
    lw      $t9, %call16(concat_impl2)($gp)
    nop
    jalr    $t9
    nop
    lw      $ra, 12($sp)
    addiu   $sp, $sp, 16
    jr      $ra
     nop

    .globl concat_impl
    .type  concat_impl, @function
concat_impl:
    /* UNBOUNDED copy: 200 bytes into a 44-byte buffer smashes the saved
       $ra. (dst, src in $a0/$a1) -- this is the planted defect. */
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

    .globl concat_impl2
    .type  concat_impl2, @function
concat_impl2:
    /* Second unbounded copy (dst2, src2 in $a0/$a1): a second defect for
       multi-edit proposals. Returns 0; overwrites nothing when $a0 is 0. */
    beqz    $a0, 3f
     nop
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
3:  move    $v0, $zero
    jr      $ra
     nop

    .space 0x400

    .section .rodata,"a"
    .balign 0x1000
filler:
    .ascii "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    .ascii "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    .ascii "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    .ascii "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    .ascii "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    .ascii "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    .ascii "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    .byte 0

    /* data segment: page-aligned in the file image as well */
    .data
    .balign 0x1000
globvar:
    .word 0
"""

REPAIR_C = """
/* Bounded copy: never writes past the caller's 44-byte buffer, always
   NUL-terminates. The contract mirrors the original concat semantics for
   short inputs and truncates longer ones instead of smashing the frame. */
int repair_entry(char *dst, const char *src) {
    char *d = dst;
    int written = 0;
    if (!dst || !src) return 0;
    while (*src && written < 43) {
        *d++ = *src++;
        written++;
    }
    *d = 0;
    return written;
}
"""


def build_runner(workdir: Path) -> Path:
    workdir.mkdir(parents=True, exist_ok=True)
    source = workdir / "runner.s"
    source.write_text(RUNNER_ASM)
    binary = workdir / "runner"
    try:
        result = subprocess.run(
            ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
             "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-static",
             "-Wl,-e,__start", str(source), "-o", str(binary)],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang not available for synthetic implant runner")
    if result.returncode != 0:
        pytest.skip(f"cross toolchain unavailable: {result.stderr[:200]}")
    return binary


def build_le_runner(workdir: Path) -> Path:
    workdir.mkdir(parents=True, exist_ok=True)
    source = workdir / "runner.s"
    source.write_text(RUNNER_ASM)
    binary = workdir / "runner"
    try:
        result = subprocess.run(
            ["clang", "--target=mipsel-linux-gnu", "-march=mips32",
             "-mabi=32", "-EL", "-fuse-ld=lld", "-nostdlib", "-no-pie",
             "-static", "-Wl,-e,__start", str(source), "-o", str(binary)],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang not available for synthetic LE runner")
    if result.returncode != 0:
        pytest.skip(f"LE cross toolchain unavailable: {result.stderr[:200]}")
    return binary


def build_no_padding_runner(workdir: Path) -> Path:
    """Omit executable padding and the linker's optional reusable PT_NOTE."""
    workdir.mkdir(parents=True, exist_ok=True)
    source = workdir / "no-padding-runner.s"
    source.write_text(RUNNER_ASM.replace("    .space 0x400\n", "")
                     .replace(".balign 0x1000", ".balign 16"))
    binary = workdir / "no-padding-runner"
    try:
        result = subprocess.run(
            ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
             "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-static",
             "-Wl,--build-id=none,-e,__start", str(source), "-o", str(binary)],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang not available for no-padding runner")
    if result.returncode != 0:
        pytest.skip(f"cross toolchain unavailable: {result.stderr[:200]}")
    return binary


@pytest.fixture(scope="module")
def runner(tmp_path_factory) -> Path:
    return build_runner(tmp_path_factory.mktemp("implant"))


@pytest.mark.parametrize("flag_modifier", [
    lambda flags: (flags & ~0xF000) | 0x2000,  # O64
    lambda flags: flags | 0x02000000,          # microMIPS
])
def test_non_o32_mips_elf_is_rejected(runner: Path, tmp_path: Path,
                                      flag_modifier) -> None:
    data = bytearray(runner.read_bytes())
    flags = struct.unpack_from(">I", data, 36)[0]
    struct.pack_into(">I", data, 36, flag_modifier(flags))
    target = tmp_path / "non-o32"
    target.write_bytes(data)

    with pytest.raises(ValueError, match="only MIPS32 o32 is supported"):
        ElfAnalysis(target)


@pytest.fixture(scope="module")
def ledger(runner, tmp_path_factory) -> tuple[EvidenceLedger, list[dict]]:
    with ElfAnalysis(runner) as analysis:
        sites = analysis.call_sites(("concat_impl", "concat_impl2"))
        assert len(sites) == 2, \
            f"runner must contain two GOT call sites, found {len(sites)}"
        book = EvidenceLedger(tmp_path_factory.mktemp("ledger"), runner)
        for site in sites:
            register_model_code_site(book, analysis, site["vaddr"])
        return book, sites


def test_appended_load_never_shares_a_page_with_existing_mapping(
        runner: Path, tmp_path: Path) -> None:
    """An appended RX segment must start on a fresh 64 KiB page.

    A small dynamic CGI has ``.text`` and ``.data`` in adjacent pages with no
    padding; placing the implant right after ``mapped_end`` lands inside the
    RW data page and the loader turns that page RX, so the program faults on
    its first data access.  The planner must round up to the next page.
    """
    from repair_tool.firmware.implant import _plan_appended_placement
    with ElfAnalysis(runner) as analysis:
        real_loads = analysis.load_segments()
    # Simulate .text [0x400000,0x404104) and .data [0x414104,0x414250): the
    # naive placement would pick 0x414990, which shares page 0x414000.
    fake_loads = [
        {"offset": 0, "vaddr": 0x400000, "memsz": 0x4104, "filesz": 0x4104},
        {"offset": 0x4104, "vaddr": 0x414104, "memsz": 0x14c,
         "filesz": 0x12c},
    ]
    class Fake:
        byte_order = ">"
        data = b"\0" * 0x4990
        class elf:
            header = {"e_type": "ET_EXEC", "e_phentsize": 32, "e_phnum": 8,
                      "e_phoff": 0}
            @staticmethod
            def iter_segments():
                return []
        load_segments = staticmethod(lambda: fake_loads)
    index, offset, size, vaddr = _plan_appended_placement(
        Fake(), [{"placement_strategy": "appended_pt_load", "size": 400}])
    assert index == 0 or index is None or index >= 0
    assert vaddr % APPEND_ALIGNMENT == offset % APPEND_ALIGNMENT
    assert vaddr >= 0x420000 + (offset % APPEND_ALIGNMENT), hex(vaddr)
    assert vaddr >= 0x414250
    assert real_loads  # sanity: the real runner was parsed


def test_wrapper_trampoline_returns_zero_when_blocking():
    """A blocked call must leave $v0/$v1 at zero, not the pre-call values.

    Callers that consume the callee's return (popen -> fgets) dereference
    whatever is in $v0; restoring a stale register faults on the benign path.
    """
    from repair_tool.firmware.implant import _wrapper_source
    source = _wrapper_source(
        "int repair_entry(const char *s){return s == 0;}",
        original_target=0x401000, byte_order=">")
    indirect = _wrapper_source(
        "int repair_entry(const char *s){return s == 0;}",
        byte_order=">")
    for text in (source, indirect):
        block = text[text.rindex('"1:'):]
        assert "move $v0, $zero" in block
        assert "move $v1, $zero" in block
        assert "lw $v0, 8($sp)" not in block


def qemu_run(binary: Path, *args: str, timeout: float = 20.0):
    argv = ["qemu-mips", str(binary), *args]
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def test_mips32le_candidate_redirect_and_runtime(tmp_path: Path) -> None:
    if not _tool_ok() or not shutil.which("qemu-mipsel"):
        pytest.skip("clang/qemu MIPS cross tools not available")
    from repair_tool.arch.registry import architecture_backend

    target = build_le_runner(tmp_path)
    backend = architecture_backend("mips32le")
    with backend.analyze_elf(target) as analysis:
        sites = analysis.call_sites(("concat_impl", "concat_impl2"))
        assert sites
        registered_sites = [analysis.indirect_call_at(site["vaddr"])
                            for site in sites]
    edits = [make_edit(site, site_index=index)
             for index, site in enumerate(registered_sites)]
    built = build_candidate(target, edits, tmp_path / "le-build")
    baseline_run = subprocess.run(
        ["qemu-mipsel", str(target)], capture_output=True, text=True,
        timeout=20)
    repaired_run = subprocess.run(
        ["qemu-mipsel", str(built["candidate"])], capture_output=True,
        text=True, timeout=20)
    assert baseline_run.returncode == -11, baseline_run.stderr[:200]
    assert 0 <= repaired_run.returncode <= 255, repaired_run.stderr[:200]


# ------------------------------------------------------------ proposal validation

def make_edit(site: dict, site_index: int = 0, source: str = REPAIR_C,
              **overrides) -> dict:
    edit = {"site": site["vaddr"], "expected_hex": site["bytes_hex"],
            "evidence": [f"e{site_index + 1}"], "contract": {
                "abi": "a0=dst a1=src, v0=bytes written",
                "bounds": "stops at 8 bytes or NUL",
                "preserve": "copies src to dst, NUL-terminated",
                "invalid": "returns 0 when dst or src is NULL"},
            "source": source}
    edit.update(overrides)
    return edit


def test_proposal_roundtrip(ledger):
    book, sites = ledger
    proposal = {"edits": [make_edit(sites[0])],
                "rationale": "bound the copy"}
    clean = validate_proposal(proposal, book)
    assert clean["edits"][0]["site"] == sites[0]["vaddr"]
    assert clean["edits"][0]["mode"] == "leaf"


def test_wrapper_proposal_roundtrip_and_invalid_mode(ledger):
    book, sites = ledger
    source = "int repair_entry(const char *s){return !s;}"
    edit = make_edit(sites[0], source=source, mode="wrapper")
    clean = validate_proposal({"edits": [edit]}, book)
    assert clean["edits"][0]["mode"] == "wrapper"

    edit = make_edit(sites[0], source=source, mode="trampoline")
    with pytest.raises(RepairError, match="edit.mode"):
        validate_proposal({"edits": [edit]}, book)


def test_structured_effect_schemas_are_kind_specific(ledger):
    book, sites = ledger
    base_contract = {
        "abi": "MIPS o32 controller gate",
        "bounds": "controller-authorized bounded operation",
        "preserve": "authorized values retain the original target",
        "invalid": "unauthorized values are bounded or skipped",
    }
    effects = [
        {"kind": "capacity_guard", "argument": 0, "max_offset": 32,
         "fallback": "skip_original", "evidence": ["e1"]},
        {"kind": "return_normalization", "max_offset": 32, "termination": 0,
         "fallback": "return_original", "evidence": ["e1"]},
        {"kind": "bounded_copy", "source": 0, "destination": 1,
         "max_bytes": 32, "termination": "NUL", "evidence": ["e1"]},
        {"kind": "allocation_expansion", "argument": 1, "old_size": 32,
         "new_size": 64, "evidence": ["e1"]},
    ]
    for effect in effects:
        edit = make_edit(
            sites[0], source="int repair_entry(void){return 0;}")
        edit.pop("source")
        edit.update(mode="wrapper", contract=base_contract, effect=effect)
        clean = validate_proposal(
            {"edits": [edit]}, book, authorized_effects={effect["kind"]})
        assert clean["edits"][0]["effect"] == effect

    malformed = dict(effects[0], extra=True)
    edit = make_edit(
        sites[0], source="int repair_entry(void){return 0;}")
    edit.pop("source")
    edit.update(mode="wrapper", contract=base_contract, effect=malformed)
    with pytest.raises(RepairError, match="capacity_guard"):
        validate_proposal(
            {"edits": [edit]}, book,
            authorized_effects={"capacity_guard"})

    edit.update(effect=dict(effects[0]))
    with pytest.raises(RepairError, match="requires controller authorization"):
        validate_proposal({"edits": [edit]}, book)

    edit.update(effect=dict(effects[1], fallback="call_original"))
    with pytest.raises(RepairError, match="requires controller authorization"):
        validate_proposal({"edits": [edit]}, book)


def test_candidate_payload_exposes_direct_jal_contract(ledger):
    book, sites = ledger
    evidence_id = book.by_kind("model_code_site")[0]["id"]
    direct_jal = dict(book.get(evidence_id))
    direct_jal.update({
        "sequence": "direct_jal", "kind": "direct_jal",
        "redirect_span": 4, "target": 0x413A64,
        "target_hex": "0x00413a64", "delay_slot_hex": "afa50018",
    })

    payload = candidate_payload(direct_jal)

    assert payload["sequence"] == "direct_jal"
    assert payload["target"] == 0x413A64
    assert payload["redirect_span"] == 4
    assert payload["delay_slot_hex"] == "afa50018"


def test_candidate_payload_keeps_argument_flow_facts(ledger):
    """Capacity and source class are the facts the repair decision needs.

    They live in argument_flow answers; dropping them from the proposal left
    the model reasoning that a 32596-byte destination was "ample" for an
    84600-byte trigger it was never told about.
    """
    book, sites = ledger
    evidence_id = book.by_kind("model_code_site")[0]["id"]
    site = dict(book.get(evidence_id))
    site["call_arguments"] = {
        "evidence": "e9", "op": "argument_flow",
        "site": sites[0]["vaddr"], "site_hex": f"0x{sites[0]['vaddr']:08x}",
        "callee": "strcpy",
        "arguments": [{"register": 5, "name": "$a1",
                       "kind": "callee_return", "callee": "ixmlGetElementValueByTag",
                       "request_source_class": "direct"}],
        "request_source_decision": "direct_source_available",
        "request_source_warnings": [],
        "capacity": {"decision": "destination_stack_frame_established",
                     "bytes": 32596},
        "wrapper_guard_evidence": {
            "source_argument_index": 0,
            "destination_capacity": {"bytes": 32596}},
    }

    payload = candidate_payload(site)

    evidence = payload["call_arguments_evidence"]
    assert evidence["op"] == "argument_flow"
    assert evidence["capacity"]["bytes"] == 32596
    assert evidence["request_source_decision"] == "direct_source_available"
    assert evidence["wrapper_guard_evidence"]["destination_capacity"][
        "bytes"] == 32596


def test_proposal_prompt_states_measured_trigger_size(ledger):
    book, _sites = ledger
    prompt = proposal_prompt(
        {"target_sha256": "a" * 64,
         "model_code_sites": [candidate_payload(book.get("e1"))],
         "anomalous_request_fields": [{
             "field": "Action", "location": "xml_body",
             "trigger_length_bytes": 84600,
             "baseline_length_bytes": None}]},
        {"outcome": "fatal_exit"},
        rounds_left=1)

    assert "xml_body field 'Action' measured 84600 bytes" in prompt
    assert "absent on the normal control request" in prompt
    assert "compare each with the statically recovered destination capacity" \
        in prompt


def test_proposal_prompt_explains_controller_authorized_effect(ledger):
    book, sites = ledger
    prompt = proposal_prompt(
        {"target_sha256": "a" * 64,
         "model_code_sites": [candidate_payload(book.get("e1"))]},
        {"outcome": "fatal_exit"},
        rounds_left=1,
        feedback={"controller_authorized_effect": {
            "kind": "capacity_guard", "plan_id": "b" * 64,
            "site_hex": f"0x{sites[0]['vaddr']:08x}",
            "argument": 0, "max_offset": 32,
            "fallback": "skip_original",
        }},
    )

    assert "authorizes exactly one capacity_guard" in prompt
    assert "Copy the supplied plan_id" in prompt
    assert "Omit C source" in prompt
    assert "Do not choose another site" in prompt


def test_proposal_prompt_carries_source_constraints_to_repair_round(ledger):
    book, _sites = ledger
    prompt = proposal_prompt(
        {"target_sha256": "a" * 64,
         "model_code_sites": [candidate_payload(book.get("e1"))]},
        {"outcome": "fatal_exit"},
        rounds_left=1,
        feedback={
            "repair_shared_constraints": {
                "schema": "repair-shared-constraints-v1",
                "hypotheses": [{
                    "hypothesis": "block downstream copy at 0x004121c4",
                    "status": "contradicted_by_runtime",
                    "runtime_state": "hit_but_unfixed",
                    "evidence": "e-runtime",
                    "meaning": "the site executed, but the fault remained",
                }],
            },
            "source_first_escalation": {
                "schema": "source-first-escalation-v1",
                "required_exact_site": {
                    "site_hex": "0x00411f8c",
                    "expected_hex": "dd" * 4,
                },
            },
            "repair_analogies": {
                "schema": "repair-analogy-index-v1",
                "analogies": [{
                    "lesson": "Long headers may need an input boundary.",
                    "preferred_layer": "input_lookup_return",
                    "avoid": ["downstream_copy_noop"],
                }],
            },
        },
    )

    assert "contradicted_by_runtime" in prompt
    assert "0x00411f8c" in prompt
    assert "preserve its return value" in prompt
    assert "not treat the lookup as a downstream copy" in prompt
    assert "prior-case patterns" in prompt
    assert "input_lookup_return" in prompt


def test_proposal_prompt_accepts_controller_supplied_constraint_payload(ledger):
    book, _sites = ledger
    prompt = proposal_prompt(
        {"target_sha256": "a" * 64,
         "model_code_sites": [candidate_payload(book.get("e1"))]},
        {"outcome": "fatal_exit"},
        rounds_left=1,
        feedback={"repair_shared_constraints": {
            "schema": "repair-shared-constraints-v1",
            "hypotheses": [{"hypothesis": "source lookup",
                             "status": "highest_priority_untested"}],
        }},
    )

    assert "highest_priority_untested" in prompt


def test_top_level_contract_fields_get_structural_feedback(ledger):
    book, sites = ledger
    edit = make_edit(sites[0], source="int repair_entry(int x){return x;}")
    edit["abi"], edit["bounds"] = edit.pop("contract"), None
    edit.pop("bounds")
    proposal = {"edits": [edit]}
    with pytest.raises(RepairError,
                       match="must be placed inside edit.contract"):
        validate_proposal(proposal, book)

    edit.pop("abi")
    edit["contract"] = {"abi": "o32", "bounds": "bounded"}
    with pytest.raises(RepairError,
                       match="missing=\\['invalid', 'preserve'\\]"):
        validate_proposal({"edits": [edit]}, book)


def test_wrapper_source_replays_only_displaced_split_gap_words(tmp_path):
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    source = "int repair_entry(int a0, int a1) { return a1 != 10; }"
    wrapper = implant_module._wrapper_source(
        source, "24840001" "24a50002", "24a60003")
    object_path = compile_repair_object(wrapper, tmp_path, deadline=None)
    verdict = validate_repair_object(object_path, mode="wrapper")
    assert verdict["mode"] == "wrapper"
    code = bytes.fromhex(verdict["code_hex"])
    for word in ("24840001", "24a50002"):
        assert bytes.fromhex(word) in code
    # A delay slot remains inline after the redirect and therefore must not be
    # duplicated at wrapper entry.
    assert ".word 0x24a60003" not in wrapper


def test_proposal_requires_runtime_hit_when_enabled(ledger):
    book, sites = ledger
    book.add("patch_site_probe", {
        "site": sites[1]["vaddr"], "outcome": "not_observed"})
    edit = make_edit(sites[1], site_index=1)
    with pytest.raises(RepairError, match="no confirmed runtime hit"):
        validate_proposal({"edits": [edit]}, book,
                          require_runtime_hit=True)

    book.add("patch_site_probe", {
        "site": sites[1]["vaddr"], "outcome": "hit"})
    clean = validate_proposal({"edits": [edit]}, book,
                              require_runtime_hit=True)
    assert clean["edits"][0]["site"] == sites[1]["vaddr"]

    book.add("patch_site_probe", {
        "site": sites[1]["vaddr"], "outcome": "inconclusive",
        "failure_kind": "probe_infrastructure_failed",
        "claim_kind": "controller_probe_failure",
        "affects_site_fact": False,
    })
    with pytest.raises(RepairError,
                       match="controller failure.*unproven") as caught:
        validate_proposal({"edits": [edit]}, book,
                          require_runtime_hit=True)
    details = caught.value.details["runtime_probe"]
    assert details["claim_kind"] == "controller_probe_failure"
    assert details["affects_site_fact"] is False


def test_semantic_rejection_top_level_contract(ledger):
    book, _ = ledger
    proposal = {
        "edits": [],
        "rejection_reason": "This lookup site cannot preserve the valid request behavior.",
        "retry_scope": "relocalize",
    }
    clean = validate_proposal(proposal, book)
    assert clean["edits"] == []
    assert clean["retry_scope"] == "relocalize"

    proposal["edits"] = [make_edit(ledger[1][0])]
    with pytest.raises(RepairError,
                       match="Semantic rejection keys require an empty edits"):
        validate_proposal(proposal, book)


def test_model_code_site_authorizes_only_model_selected_site(runner, tmp_path):
    with ElfAnalysis(runner) as analysis:
        sites = analysis.call_sites(("concat_impl", "concat_impl2"))
    book = EvidenceLedger(tmp_path / "model-ledger", runner)
    legacy_id = book.add("runtime_exit", {
        "annotation": "observed fault; not a code edit authorization",
        "site": sites[0]["vaddr"], "bytes_hex": sites[0]["bytes_hex"]})
    model_id = book.add("model_code_site", {
        "annotation": "selected by the model after inspecting disassembly",
        "site": sites[0]["vaddr"], "bytes_hex": sites[0]["bytes_hex"]})

    edit = make_edit(sites[0], evidence=[model_id])
    clean = validate_proposal({"edits": [edit]}, book)
    assert clean["edits"][0]["evidence"] == [model_id]

    edit = make_edit(sites[0], evidence=[legacy_id])
    with pytest.raises(RepairError, match="model_code_site"):
        validate_proposal({"edits": [edit]}, book)


def test_proposal_prompt_exposes_only_model_selected_site():
    selected_site = 0x401000
    legacy_site = 0x402000
    prompt = proposal_prompt({
        "target_sha256": "a" * 64,
        "model_code_sites": [{
            "evidence": "e7", "site": selected_site,
            "bytes_hex": "11" * 16,
            "runtime_probe": {
                "evidence": "e8", "site": selected_site,
                "site_hex": "0x00401000", "outcome": "hit",
                "guest_path": "/SENSITIVE_MARKER",
            },
            "callee": "SENSITIVE_SELECTED_CALLEE",
            "function": {"name": "SENSITIVE_SELECTED_FUNCTION"},
        }],
        # Even if a caller still carries the old broad candidate list, it must
        # not reach the repair prompt.
        "static_candidates": [{
            "evidence": "e1", "site": legacy_site,
            "bytes_hex": "22" * 16,
            "callee": "SENSITIVE_LEGACY_CALLEE",
            "function": {"name": "SENSITIVE_LEGACY_FUNCTION"},
        }],
    }, {
        "request": {"method": "POST", "path": "/probe"},
        "signal": "SIGSEGV", "exit_record": {"pid": 321},
    }, rounds_left=2)

    assert f'"site":{selected_site}' in prompt
    assert '"evidence":"e7"' in prompt
    assert "11" * 16 in prompt
    assert '"runtime_probe":{"evidence":"e8"' in prompt
    assert '"outcome":"hit"' in prompt
    assert "/SENSITIVE_MARKER" not in prompt
    assert "with outcome=hit only proves" in prompt
    assert str(legacy_site) not in prompt
    for secret in ("SENSITIVE_SELECTED_CALLEE", "SENSITIVE_SELECTED_FUNCTION",
                   "SENSITIVE_LEGACY_CALLEE", "SENSITIVE_LEGACY_FUNCTION"):
        assert secret not in prompt
    assert '"callee"' not in prompt
    assert '"function"' not in prompt
    assert "int repair_entry(" not in prompt
    assert "char *dst" not in prompt
    assert "$a0" not in prompt
    assert "bounded copy" not in prompt.lower()
    assert "exactly one function named `repair_entry`" in prompt
    assert "external effect" in prompt
    assert "attacker-controlled fragment" in prompt
    assert "Do not reject merely" in prompt
    assert "metacharacter occurs anywhere" in prompt
    assert "controller_required_edits" in prompt
    assert "Do not use string literals" in prompt


def test_proposal_prompt_accepts_marker_fault_without_single_request_path():
    prompt = proposal_prompt({
        "target_sha256": "a" * 64,
        "model_code_sites": [{
            "evidence": "e7", "site": 0x401000,
            "bytes_hex": "11" * 16,
        }],
    }, {
        "request": {"capture_fields": ["nonce"]},
        "marker": {"guest_path": "/Q", "created": True, "empty": True},
        "outcome": "command_injection_marker",
        "protocol": "http-ascii-auth-form-multi-step-port80",
    }, rounds_left=1)

    assert "outcome command_injection_marker" in prompt
    assert "http-ascii-auth-form-multi-step-port80" in prompt
    assert "confirmed marker is '/Q'" in prompt
    assert "stable target identity and no fatal exit" in prompt
    assert "Traceback" not in prompt


@pytest.mark.parametrize("mutate,reason", [
    (lambda e: e.update(site=e["site"] + 4), "misaligned or invented site"),
    (lambda e: e.update(expected_hex="00" * 16), "fabricated bytes"),
    (lambda e: e.update(evidence=["e999"]), "unknown evidence"),
    (lambda e: e.update(evidence=[]), "empty evidence"),
    (lambda e: e.update(source="int x;"), "not a function"),
    (lambda e: e["contract"].update(bounds=""), "empty contract field"),
    (lambda e: e.pop("contract"), "missing contract"),
])
def test_proposal_rejections(ledger, mutate, reason):
    book, sites = ledger
    edit = make_edit(sites[0])
    mutate(edit)
    with pytest.raises(RepairError):
        validate_proposal({"edits": [edit]}, book)


def test_proposal_runtime_evidence_cannot_authorize(ledger):
    book, sites = ledger
    book.add("runtime_exit", {"annotation": "runtime", "signal": "SIGSEGV"})
    edit = make_edit(sites[0])
    edit["evidence"] = ["e2"]          # only the runtime exit
    with pytest.raises(RepairError):
        validate_proposal({"edits": [edit]}, book)


# ------------------------------------------------------------ object validation

def test_compiler_interface_uses_registered_mips32be_target(monkeypatch, tmp_path):
    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(implant_module.subprocess, "run", fake_run)
    object_path = compile_repair_object(REPAIR_C, tmp_path)

    argv = captured["argv"]
    assert object_path == tmp_path / "repair.o"
    assert argv[:6] == [
        "clang", "--target=mips-linux-gnu", "-march=mips32",
        "-mabi=32", "-EB", "-G0",
    ]
    assert argv[6:] == ["-O0", "-fomit-frame-pointer", "-fno-pic",
                        "-fno-builtin", "-ffreestanding", "-c",
                        str(tmp_path / "repair.c"), "-o",
                        str(tmp_path / "repair.o")]


def test_compiler_interface_uses_registered_mips32le_target(monkeypatch, tmp_path):
    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(implant_module.subprocess, "run", fake_run)
    compile_repair_object(REPAIR_C, tmp_path, architecture="mips32le")
    assert captured["argv"][:6] == [
        "clang", "--target=mipsel-linux-gnu", "-march=mips32",
        "-mabi=32", "-EL", "-G0",
    ]


def test_proposal_prompt_uses_registered_mips32le_compiler():
    prompt = proposal_prompt(
        {"model_code_sites": [], "target_sha256": "a" * 64},
        {"signal": "SIGSEGV"},
        rounds_left=1, architecture="mips32le")

    assert "MIPS32 little-endian ELF" in prompt
    assert "--target=mipsel-linux-gnu" in prompt
    assert "-EL" in prompt
    assert "--target=mips-linux-gnu" not in prompt


def test_compile_and_validate_repair_object(tmp_path):
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    object_path = compile_repair_object(REPAIR_C, tmp_path)
    result = validate_repair_object(object_path)
    assert result["function"] == "repair_entry"
    assert result["size"] % 4 == 0
    assert result["size"] > 0


def test_object_with_external_call_rejected(tmp_path):
    if not _tool_ok():
        pytest.skip("clang not available")
    source = """
extern int external_helper(int len);
int repair_entry(char *dst, const char *src) {
    (void)dst;
    int n = 0;
    while (src[n]) n++;
    return external_helper(n);
}
"""
    object_path = compile_repair_object(source, tmp_path)
    with pytest.raises(RepairError):
        validate_repair_object(object_path)


def test_object_with_allocated_rodata_dependency_rejected(tmp_path):
    if not _tool_ok():
        pytest.skip("clang not available")
    source = """
static const char prefix[] = "x";
int repair_entry(char *dst, const char *src) {
    (void)src;
    return prefix[0] + (dst != 0);
}
"""
    object_path = compile_repair_object(source, tmp_path)
    with pytest.raises(RepairError, match="unsupported allocated section"):
        validate_repair_object(object_path)


def test_object_with_two_functions_rejected(tmp_path):
    if not _tool_ok():
        pytest.skip("clang not available")
    source = """
static int helper(int x) { return x + 1; }
int repair_entry(char *dst, const char *src) {
    (void)dst; (void)src; return helper(1);
}
"""
    object_path = compile_repair_object(source, tmp_path)
    with pytest.raises(RepairError):
        validate_repair_object(object_path)


# ------------------------------------------------------------ end-to-end implant + qemu

def test_implant_redirect_changes_behavior(runner, ledger, tmp_path):
    """Acceptance: qemu-mips executes the patched binary and the implants
    bound BOTH copies (original runs off the frame and faults)."""
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    book, sites = ledger
    clean = validate_proposal({"edits": [make_edit(sites[0], site_index=0),
                                         make_edit(sites[1], site_index=1)]}, book)
    built = build_candidate(runner, clean["edits"], tmp_path / "build")
    candidate = built["candidate"]
    record = built["record"]
    assert len(record["implants"]) == 2
    assert all(i["size"] > 0 for i in record["implants"])
    # Baseline: unpatched runner smashes the saved $ra -> jumps to 0x41414141
    # -> SIGSEGV (Python returncode < 0 means killed by signal).
    baseline = qemu_run(runner)
    assert baseline.returncode < 0, \
        f"defective runner unexpectedly survived (rc={baseline.returncode})"
    # Candidate: both redirects activate -> copies bounded, frame intact
    # -> exit(43) (the first bounded copy's return value).
    patched = qemu_run(candidate)
    assert patched.returncode == 43, \
        f"patched runner rc={patched.returncode} (want 43), stderr: {patched.stderr[:200]}"


def test_wrapper_implant_preserves_original_call(runner, ledger, tmp_path):
    """Wrapper mode permits a call at a behavior-critical sink.

    The decision function rejects NULL input (nonzero), which prevents the
    original concat call. For the runner's non-NULL input it returns zero,
    the controller trampoline reloads the original callee from the untouched
    GOT entry, and the original side effect still happens.
    """
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    book, sites = ledger
    source = "int repair_entry(const char *src){return src == 0;}"
    proposal = {"edits": [make_edit(sites[0], site_index=0,
                                    source=source, mode="wrapper")]}
    clean = validate_proposal(proposal, book)
    built = build_candidate(runner, clean["edits"], tmp_path / "wrapper")
    record = built["record"]
    edit_record = record["edits"][0]
    implant = record["implants"][0]
    assert edit_record["mode"] == "wrapper"
    assert edit_record["entry_vaddr"] == implant["entry_vaddr"]
    assert implant["entry_vaddr"] > implant["vaddr"]
    assert implant["original_callee_got_offset"] is not None
    assert implant["original_callee_load_hex"]
    assert implant["final_hex"]
    assert implant["hex"] == implant["final_hex"]
    assert implant["pre_original_callee_patch_hex"] != implant["final_hex"]
    assert record["wrapper_original_callees"][0]["site"] == edit_record["site"]
    # The runner argument is non-NULL, so the original unbounded copy must
    # still run and preserve the historical fault signature.
    patched = qemu_run(built["candidate"])
    assert patched.returncode < 0, patched.stderr[:200]


def test_diagnostic_wrapper_builds_when_clang_materializes_zero_with_ori(
        runner, ledger, tmp_path):
    """Controller probes must survive Clang's ORI(zero) immediate form."""
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    from repair_tool.firmware.loop import FirmwareWorkflow

    book, sites = ledger
    site = sites[0]
    proposal = FirmwareWorkflow._patch_site_hit_proposal({
        "site": site["vaddr"],
        "expected_hex": site["bytes_hex"],
        "evidence": [book.by_kind("model_code_site")[0]["id"]],
        "_baseline_path": runner,
    })
    built = build_candidate(runner, proposal["edits"],
                            tmp_path / "diagnostic-wrapper")
    implant = built["record"]["implants"][0]
    original_lw_offset = int(site["bytes_hex"][:8], 16) & 0xFFFF
    assert implant["original_callee_got_offset"] == original_lw_offset
    assert implant["original_callee_load_hex"]


def test_wrapper_preserves_original_arguments_across_helper_call(
        runner, ledger, tmp_path):
    """The helper call must not corrupt the original callee's o32 arguments.

    This source deliberately clears $a0/$a1 after computing its zero result.
    Without controller-side save/restore both original copy sites receive
    NULL and skip their side effect.  With the trampoline contract the two
    original calls still run, preserving the historical crash signature.
    """
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    book, sites = ledger
    source = """
int repair_entry(char *dst, const char *src) {
    int result = (dst == 0);
    __asm__ volatile("move $4, $0\\n\\tmove $5, $0");
    return result;
}
"""
    edits = [make_edit(site, site_index=index, source=source,
                       mode="wrapper")
             for index, site in enumerate(sites)]
    clean = validate_proposal({"edits": edits}, book)
    built = build_candidate(runner, clean["edits"], tmp_path / "wrapper-args")
    patched = qemu_run(built["candidate"])
    assert patched.returncode < 0, patched.stderr[:200]


def test_multi_edit_implants_are_independent(runner, ledger, tmp_path):
    """The audit's core reproduction: two DIFFERENT repair functions must
    produce two distinct implants; each call site redirects to its own
    code, and the second code is never discarded."""
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    book, sites = ledger
    # Two different sources: a bounded copy and a "copy nothing" variant
    # whose observable effect differs (writes no bytes, returns 7).
    bounded = REPAIR_C
    lazy = """
int repair_entry(char *dst, const char *src) {
    (void)src;
    if (!dst) return 7;
    ((char*)dst)[0] = 0;
    return 7;
}
"""
    clean = validate_proposal({"edits": [make_edit(sites[0], site_index=0, source=bounded),
                                         make_edit(sites[1], site_index=1, source=lazy)]}, book)
    built = build_candidate(runner, clean["edits"], tmp_path / "build")
    record = built["record"]
    implants = record["implants"]
    assert len(implants) == 2
    # Distinct code -> distinct implants (hex differs, sizes may differ).
    assert implants[0]["hex"] != implants[1]["hex"]
    # Every call site redirects to ITS OWN implant (not the first one).
    for edit, implant in zip(record["edits"], implants):
        assert edit["implant_vaddr"] == implant["vaddr"]
        redirect = bytes.fromhex(edit["redirect_hex"])
        words = struct.unpack(">4I", redirect)
        assert (words[0] >> 26) == 0x0F                   # lui $t9, hi
        assert (words[0] & 0xFFFF) == (implant["vaddr"] >> 16)
        assert (words[1] >> 26) == 0x0D                   # ori $t9, lo
        assert (words[1] & 0xFFFF) == (implant["vaddr"] & 0xFFFF)
        assert (words[2] & 0x3F) == 0x09                  # jalr $t9
    # Non-overlapping implant regions.
    regions = sorted(implants, key=lambda i: i["vaddr"])
    assert regions[0]["vaddr"] + regions[0]["size"] <= regions[1]["vaddr"]
    # Executable under qemu: lazy second implant still terminates the buffer
    # and returns 7; exit value = second call's return (& 0xff) = 7.
    patched = qemu_run(built["candidate"])
    assert patched.returncode == 7, \
        f"multi-implant candidate rc={patched.returncode}, stderr: {patched.stderr[:200]}"


def test_implant_stale_edit_rejected(runner, ledger, tmp_path):
    if not _tool_ok():
        pytest.skip("clang not available")
    _, sites = ledger
    stale = make_edit(sites[0])
    stale["expected_hex"] = ("ff" * 16)
    with pytest.raises(RepairError):
        build_candidate(runner, [stale], tmp_path / "build",
                        code_hex_by_site={stale["site"]: "0000000c"})


def test_code_hex_injection_produces_real_candidate(runner, ledger, tmp_path):
    """The test-only machine-code path must exercise placement and redirect."""
    _, sites = ledger
    edit = make_edit(sites[0])
    # jr $ra; nop -- sufficient for build/record validation without clang.
    code = "03e0000800000000"
    built = build_candidate(
        runner, [edit], tmp_path / "hex-build",
        code_hex_by_site={edit["site"]: code})
    record = built["record"]
    assert record["candidate_sha256"] != record["target_sha256"]
    assert record["implants"] == [{
        "site": edit["site"],
        "vaddr": record["implants"][0]["vaddr"],
        "entry_vaddr": record["implants"][0]["vaddr"],
        "size": 8,
        "hex": code,
        "rebased_jumps": 0,
        "mode": "leaf",
    }]
    assert record["edits"][0]["implant_vaddr"] == record["implants"][0]["vaddr"]
    assert record["artifacts"][0]["code_sha256"]


def test_injected_control_transfer_requires_safe_delay_slot(runner, ledger,
                                                            tmp_path):
    """Injected diagnostic code must pass the same trampoline proof."""
    _, sites = ledger
    edit = make_edit(sites[0])
    bad = "03e00008" + "08000000"  # jr $ra; j-self in delay slot
    with pytest.raises(ValueError, match="delay slot"):
        build_candidate(runner, [edit], tmp_path / "bad-hex-build",
                        code_hex_by_site={edit["site"]: bad})


def test_injected_redirect_wrapper_skips_original_callee_rewrite(
        runner, ledger, tmp_path):
    """Redirect-only diagnostic code replaces the whole wrapper implant."""
    _, sites = ledger
    site = sites[0]
    edit = make_edit(site, mode="wrapper")
    # lui $t9; ori $t9; jr $t9; nop -- architecture-shaped pass-through.
    code = "3c1900413739f7b00320000800000000"
    built = build_candidate(
        runner, [edit], tmp_path / "redirect-wrapper",
        code_hex_by_site={edit["site"]: code})
    implant = built["record"]["implants"][0]
    assert implant["hex"] == code
    assert "original_callee_load_hex" not in implant


def test_direct_jal_leaf_candidate_replaces_only_jal_word(tmp_path):
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    source = tmp_path / "direct.s"
    source.write_text(DIRECT_JAL_ASM)
    binary = tmp_path / "direct"
    try:
        build = subprocess.run(
            ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
             "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
             str(source), "-o", str(binary)],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang not available")
    if build.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {build.stderr[:200]}")

    from elftools.elf.elffile import ELFFile
    data = bytearray(binary.read_bytes())
    with open(binary, "rb") as stream:
        elf = ELFFile(stream)
        phoff = int(elf.header["e_phoff"])
        phentsize = int(elf.header["e_phentsize"])
        exec_size = int(elf.get_section_by_name(".text").header["sh_size"])
        foo_index = elf.get_section_index(".foo")
        foo_entry = int(elf.header["e_shoff"]) \
            + foo_index * int(elf.header["e_shentsize"])
        entry = None
        stack_entry = None
        for index, segment in enumerate(elf.iter_segments()):
            if segment.header["p_type"] == "PT_LOAD" \
                    and segment.header["p_flags"] & 0x1:
                entry = phoff + index * phentsize
            if segment.header["p_type"] == "PT_GNU_STACK":
                stack_entry = phoff + index * phentsize
        assert entry is not None and stack_entry is not None
    struct.pack_into(">II", data, entry + 16, exec_size, exec_size)
    struct.pack_into(">II", data, foo_entry + 16, 0, 0)
    target = tmp_path / "direct-padded"
    target.write_bytes(data)

    with ElfAnalysis(target) as analysis:
        registered = analysis.indirect_call_at(
            analysis.direct_callers(analysis.symbol("direct_helper"))[0]["vaddr"])
    edit = {
        "site": registered["vaddr"],
        "expected_hex": registered["bytes_hex"],
        "evidence": ["test"],
        "mode": "leaf",
        "contract": {
            "abi": "test leaf",
            "bounds": "test",
            "preserve": "test",
            "invalid": "test",
        },
        "source": "int repair_entry(void) { return 0; }",
    }
    code = "03e0000800000000"
    built = build_candidate(target, [edit], tmp_path / "direct-build",
                            code_hex_by_site={edit["site"]: code})
    record = built["record"]
    edit_record = record["edits"][0]
    implant = record["implants"][0]
    assert edit_record["redirect_vaddr"] == registered["vaddr"]
    assert edit_record["redirect_span"] == 4
    assert len(bytes.fromhex(edit_record["redirect_hex"])) == 4
    with ElfAnalysis(built["candidate"]) as candidate:
        assert candidate.bytes_at(registered["vaddr"], 4) == bytes.fromhex(
            edit_record["redirect_hex"])
        assert candidate.bytes_at(registered["vaddr"] + 4, 4) == \
            bytes.fromhex(registered["delay_slot_hex"])
        redirect_word = struct.unpack(
            ">I", candidate.bytes_at(registered["vaddr"], 4))[0]
        assert redirect_word & 0x03FFFFFF == implant["vaddr"] >> 2


def build_direct_jal_target(tmp_path):
    source = tmp_path / "direct-wrapper.s"
    source.write_text(DIRECT_JAL_ASM)
    binary = tmp_path / "direct-wrapper"
    try:
        build = subprocess.run(
            ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
             "-EB", "-fuse-ld=lld", "-nostdlib", "-no-pie", "-Wl,-e,entry",
             str(source), "-o", str(binary)],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang not available")
    if build.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {build.stderr[:200]}")

    from elftools.elf.elffile import ELFFile
    data = bytearray(binary.read_bytes())
    with open(binary, "rb") as stream:
        elf = ELFFile(stream)
        phoff = int(elf.header["e_phoff"])
        phentsize = int(elf.header["e_phentsize"])
        exec_size = int(elf.get_section_by_name(".text").header["sh_size"])
        foo_index = elf.get_section_index(".foo")
        foo_entry = int(elf.header["e_shoff"]) \
            + foo_index * int(elf.header["e_shentsize"])
        entry = None
        stack_entry = None
        for index, segment in enumerate(elf.iter_segments()):
            if segment.header["p_type"] == "PT_LOAD" \
                    and segment.header["p_flags"] & 0x1:
                entry = phoff + index * phentsize
                continue
            if segment.header["p_type"] == "PT_GNU_STACK":
                stack_entry = phoff + index * phentsize
        assert stack_entry is not None
        assert entry is not None
    struct.pack_into(">II", data, entry + 16, exec_size, exec_size)
    struct.pack_into(">II", data, foo_entry + 16, 0, 0)
    target = tmp_path / "direct-wrapper-padded"
    target.write_bytes(data)

    with ElfAnalysis(target) as analysis:
        registered = analysis.indirect_call_at(
            analysis.direct_callers(analysis.symbol("direct_helper"))[0]["vaddr"])
    return target, registered


def build_executable_direct_jal_target(tmp_path, *, source_asm=None):
    source = tmp_path / "direct-exec.s"
    source.write_text(source_asm or DIRECT_JAL_EXEC_ASM)
    binary = tmp_path / "direct-exec"
    try:
        build = subprocess.run(
            ["clang", "--target=mips-linux-gnu", "-march=mips32",
             "-mabi=32", "-mno-abicalls", "-EB", "-fuse-ld=lld",
             "-nostdlib", "-static", "-Wl,-e,__start",
             str(source), "-o", str(binary)],
            capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("clang not available")
    if build.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {build.stderr[:200]}")

    from elftools.elf.elffile import ELFFile
    data = bytearray(binary.read_bytes())
    with open(binary, "rb") as stream:
        elf = ELFFile(stream)
        phoff = int(elf.header["e_phoff"])
        phentsize = int(elf.header["e_phentsize"])
        exec_size = int(elf.get_section_by_name(".text").header["sh_size"])
        foo_index = elf.get_section_index(".foo")
        foo_entry = int(elf.header["e_shoff"]) \
            + foo_index * int(elf.header["e_shentsize"])
        phdr_index = next(index for index, segment in enumerate(
            elf.iter_segments())
            if segment.header["p_type"] == "PT_LOAD"
            and segment.header["p_flags"] & 0x1)
        entry = phoff + phdr_index * phentsize
    struct.pack_into(">II", data, entry + 16, exec_size, exec_size)
    struct.pack_into(">II", data, foo_entry + 16, 0, 0)
    target = tmp_path / "direct-exec-padded"
    target.write_bytes(data)
    target.chmod(binary.stat().st_mode)
    with ElfAnalysis(target) as analysis:
        direct_helper = analysis.symbol("direct_helper")
        helper = (direct_helper if direct_helper is not None
                  else analysis.symbol("lookup"))
        registered = analysis.indirect_call_at(
            analysis.direct_callers(helper)[0]["vaddr"])
    return target, registered


def build_executable_split_jalr_target(tmp_path, *, source_asm=None):
    source = tmp_path / "split-exec.s"
    source.write_text(source_asm or SPLIT_JALR_NORMALIZATION_ASM)
    binary = tmp_path / "split-exec"
    build = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32",
         "-mabi=32", "-EB", "-fuse-ld=lld",
         "-nostdlib", "-static", "-Wl,-e,__start",
         str(source), "-o", str(binary)],
        capture_output=True, text=True)
    if build.returncode != 0:
        pytest.skip(f"cross toolchain link failed: {build.stderr[:200]}")

    from elftools.elf.elffile import ELFFile
    data = bytearray(binary.read_bytes())
    with open(binary, "rb") as stream:
        elf = ELFFile(stream)
        phoff = int(elf.header["e_phoff"])
        phentsize = int(elf.header["e_phentsize"])
        exec_size = int(elf.get_section_by_name(".text").header["sh_size"])
        foo_index = elf.get_section_index(".foo")
        foo_entry = int(elf.header["e_shoff"]) \
            + foo_index * int(elf.header["e_shentsize"])
        entry = None
        stack_entry = None
        for index, segment in enumerate(elf.iter_segments()):
            if segment.header["p_type"] == "PT_LOAD" \
                    and segment.header["p_flags"] & 0x1:
                entry = phoff + index * phentsize
                continue
            if segment.header["p_type"] == "PT_GNU_STACK":
                stack_entry = phoff + index * phentsize
        assert entry is not None
        assert stack_entry is not None
    struct.pack_into(">II", data, entry + 16, exec_size, exec_size)
    struct.pack_into(">II", data, foo_entry + 16, 0, 0)
    # Segment layout above is intentionally left unchanged.  `patch_phdr`
    # identifies LOAD entries by vaddr, so a duplicate would make the first
    # entry ambiguous.
    target = tmp_path / "split-exec-padded"
    target.write_bytes(data)
    target.chmod(binary.stat().st_mode)
    with ElfAnalysis(target) as analysis:
        calls = analysis.function_calls(analysis.symbol("entry"))
        wanted = "lookup" if "lookup" in source.read_text() else "normalize_me"
        registered = next(item for item in calls
                          if item["callee"] == wanted)
    return target, registered


def test_direct_jal_wrapper_candidate_restores_original_target(tmp_path):
    target, registered = build_direct_jal_target(tmp_path)
    edit = {
        "site": registered["vaddr"],
        "expected_hex": registered["bytes_hex"],
        "evidence": ["test"],
        "mode": "wrapper",
        "contract": {
            "abi": "test wrapper",
            "bounds": "test",
            "preserve": "test",
            "invalid": "test",
        },
        "source": "int repair_entry(void) { return 0; }",
    }
    built = build_candidate(target, [edit], tmp_path / "wrapper-build")
    record = built["record"]
    assert record["wrapper_original_callees"][0]["original_direct_target"] == \
        registered["target"]
    assert record["wrapper_original_callees"][0]["original_call_kind"] == \
        "direct_jal"
    with ElfAnalysis(built["candidate"]) as candidate:
        candidate.direct_call_at(registered["vaddr"])  # redirect remains valid


def test_direct_jal_patch_ir_and_qemu_differential(tmp_path):
    from repair_tool.arch.mips32 import build_patch_trampoline

    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    target, registered = build_executable_direct_jal_target(tmp_path)
    baseline = qemu_run(target)
    assert baseline.returncode == 21, baseline.stderr[:200]

    # Redirect-only must exactly preserve the original direct call.
    base_edit = {
        "site": registered["vaddr"], "expected_hex": registered["bytes_hex"],
        "evidence": ["test"], "mode": "leaf", "contract": {},
        "source": "int repair_entry(void){return 0;}",
    }
    placeholder = build_candidate(target, [base_edit],
                                  tmp_path / "placeholder")
    implant_vaddr = int(placeholder["record"]["implants"][0]["vaddr"])
    trampoline = build_patch_trampoline(
        registered, "redirect_passthrough", implant_vaddr)
    redirect = bytes.fromhex(trampoline["code_hex"])
    assert redirect == struct.pack(">2I", 0x08000000 | (
        registered["target"] >> 2), 0)
    redirect_built = build_candidate(
        target, [base_edit], tmp_path / "redirect",
        code_hex_by_site={registered["vaddr"]: redirect.hex()})
    redirect_run = qemu_run(redirect_built["candidate"])
    assert redirect_run.returncode == 21, redirect_run.stderr[:200]

    # Return 0 restores the original helper by tail-jumping to it.
    pass_edit = {**base_edit, "mode": "wrapper"}
    pass_built = build_candidate(target, [pass_edit], tmp_path / "pass")
    pass_run = qemu_run(pass_built["candidate"])
    assert pass_run.returncode == 21, pass_run.stderr[:200]

    # Rejection skips the helper and clears the return registers, including
    # the stale value (10) produced by the inline delay slot.
    skip_edit = {**pass_edit,
                 "source": "int repair_entry(void){return 1;}"}
    skip_built = build_candidate(target, [skip_edit], tmp_path / "skip")
    skip_run = qemu_run(skip_built["candidate"])
    assert skip_run.returncode == 0, skip_run.stderr[:200]


def test_direct_jal_bounded_normalization_patch_ir(tmp_path):
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    target, registered = build_executable_direct_jal_target(tmp_path)
    effect = {
        "kind": "bounded_normalization", "argument": 0, "max_offset": 8,
        "termination": 0, "fallback": "call_original",
        "evidence": ["test"],
    }
    edit = {
        "site": registered["vaddr"], "expected_hex": registered["bytes_hex"],
        "evidence": ["test"], "mode": "wrapper",
        "contract": {"abi": "test", "bounds": "test", "preserve": "test",
                     "invalid": "test"},
        "effect": effect,
    }
    built = build_candidate(target, [edit], tmp_path / "normalized")
    record = built["record"]
    implant = record["implants"][0]
    assert implant["mode"] == "wrapper"
    assert implant["effect"] == effect
    assert implant["patch_ir"]["operation"] == (
        "bounded_normalization_gate")
    assert implant["patch_ir"]["intent"] == effect
    assert implant["patch_ir"]["original_target"] == registered["target"]
    artifact = record["artifacts"][0]
    assert artifact["source"] is None and artifact["object"] is None
    assert artifact["source_sha256"] is None
    with ElfAnalysis(built["candidate"]) as candidate:
        candidate.direct_call_at(registered["vaddr"])


BOUNDED_NORMALIZATION_EXEC_ASM = r"""
    .set noreorder
    .set noat
    .set nomicromips
    .set nomacro
    .text
    .globl __start
__start:
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    jal entry
     nop
    move $a0, $v1
    andi $a0, $a0, 0xff
    li $v0, 4001
    syscall
     nop
    lw $ra, 4($sp)
    addiu $sp, $sp, 8
    jr $ra
     nop
1:
    b 1b
     nop

    .globl entry
    .type entry, @function
entry:
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    lui $a0, %hi(request)
    addiu $a0, $a0, %lo(request)
    jal direct_helper
     sll $a0, $a0, 0
    lw $ra, 4($sp)
    addiu $sp, $sp, 8
    jr $ra
     nop
    .size entry, .-entry

    .globl direct_helper
    .type direct_helper, @function
direct_helper:
    lbu $t0, 0($a0)
    beq $t0, $zero, terminated
     nop
    lbu $t0, 7($a0)
    beq $t0, $zero, normalized
     nop
    li $v0, 22
    move $v1, $v0
    jr $ra
     nop
terminated:
    li $v0, 20
    move $v1, $v0
    jr $ra
     nop
normalized:
    li $v0, 21
    move $v1, $v0
    jr $ra
     nop
    .size direct_helper, .-direct_helper

    .data
request:
    .fill 128, 1, 65

    .section .foo,"ax",@progbits
    .byte 0
    .space 0x1000
"""


def test_direct_jal_bounded_normalization_qemu_behavior(tmp_path):
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")

    target, registered = build_executable_direct_jal_target(
        tmp_path, source_asm=BOUNDED_NORMALIZATION_EXEC_ASM)
    assert qemu_run(target).returncode == 22

    effect = {
        "kind": "bounded_normalization", "argument": 0, "max_offset": 8,
        "termination": 0, "fallback": "call_original",
        "evidence": ["test"],
    }
    edit = {
        "site": registered["vaddr"], "expected_hex": registered["bytes_hex"],
        "evidence": ["test"], "mode": "wrapper",
        "contract": {"abi": "test", "bounds": "test", "preserve": "test",
                     "invalid": "test"}, "effect": effect,
    }
    built = build_candidate(target, [edit], tmp_path / "normalized")
    assert qemu_run(built["candidate"]).returncode == 21

    data = bytearray(target.read_bytes())
    needle = b"A" * 128
    index = data.find(needle)
    assert index >= 0
    data[index] = 0
    terminated = tmp_path / "terminated-target"
    terminated.write_bytes(data)
    # Reuse the verified direct-JAL record from the same executable after an
    # in-place data edit; the call-site bytes are unchanged.
    terminated.write_bytes(data)
    terminated_edit = {**edit,
                       "site": registered["vaddr"],
                       "expected_hex": registered["bytes_hex"]}
    terminated_built = build_candidate(
        terminated, [terminated_edit], tmp_path / "terminated-normalized")
    assert qemu_run(terminated_built["candidate"]).returncode == 20


RETURN_NORMALIZATION_EXEC_ASM = r"""
    .set noreorder
    .set noat
    .set nomicromips
    .set nomacro
    .abicalls
    .text
    .globl __start
__start:
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    jal entry
     nop
    move $a0, $v1
    andi $a0, $a0, 0xff
    li $v0, 4001
    syscall
     nop
    lw $ra, 4($sp)
    addiu $sp, $sp, 8
    jr $ra
     nop
1:
    b 1b
     nop

    .globl entry
    .type entry, @function
entry:
    addiu $sp, $sp, -8
    sw $ra, 4($sp)
    lui $a0, %hi(field)
    addiu $a0, $a0, %lo(field)
    lw $t9, %call16(lookup)($gp)
    addiu $a1, $a1, %lo(request)
    nop
    jalr $t9
     move $a2, $zero
    lw $ra, 4($sp)
    addiu $sp, $sp, 8
    jr $ra
     nop
    .size entry, .-entry

    .globl lookup
    .type lookup, @function
lookup:
    move $t1, $a1
    move $v0, $t1
    lbu $t0, 0($v0)
    beq $t0, $zero, terminated
     nop
    lbu $t0, 7($v0)
    beq $t0, $zero, terminated
     nop
    li $v0, 22
    move $v1, $v0
    move $v0, $t1
    jr $ra
     nop
terminated:
    move $v0, $t1
    li $v1, 20
    move $v0, $t1
    jr $ra
     nop
    .size lookup, .-lookup

    .text
field:
    .asciz "HTTP_SOAPACTION"
request:
    .fill 128, 1, 65
request_end:
    .asciz ""

    .section .foo,"ax",@progbits
    .byte 0
    .space 0x1000
"""


RETURN_CAPACITY_DIRECT_EXEC_ASM = (
    RETURN_NORMALIZATION_EXEC_ASM
    .replace("    .abicalls\n", "")
    .replace(
        """    lw $t9, %call16(lookup)($gp)
    addiu $a1, $a1, %lo(request)
    nop
    jalr $t9
     move $a2, $zero
""",
        """    jal lookup
     lui $a1, %hi(request)
    addiu $a1, $a1, %lo(request)
""",
    )
)


def test_direct_jal_return_normalization_qemu_behavior(tmp_path):
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")

    target, registered = build_executable_direct_jal_target(
        tmp_path, source_asm=RETURN_CAPACITY_DIRECT_EXEC_ASM)
    assert qemu_run(target).returncode == 20

    effect = {
        "kind": "return_normalization", "max_offset": 8, "termination": 0,
        "fallback": "return_original", "evidence": ["test"],
    }
    edit = {
        "site": registered["vaddr"], "expected_hex": registered["bytes_hex"],
        "evidence": ["test"], "mode": "wrapper",
        "contract": {"abi": "test", "bounds": "test", "preserve": "test",
                     "invalid": "test"}, "effect": effect,
    }
    built = build_candidate(target, [edit], tmp_path / "return-normalized")
    implant = built["record"]["implants"][0]
    assert implant["patch_ir"]["operation"] == "return_normalization_gate"
    assert implant["patch_ir"]["intent"] == effect
    assert qemu_run(built["candidate"]).returncode == 20

    data = bytearray(target.read_bytes())
    needle = b"A" * 128
    index = data.find(needle)
    assert index >= 0
    data[index] = 0
    terminated = tmp_path / "terminated-return-target"
    terminated.write_bytes(data)
    terminated_built = build_candidate(
        terminated, [edit], tmp_path / "terminated-return-normalized")
    assert qemu_run(terminated_built["candidate"]).returncode == 20


def test_direct_jal_return_capacity_gate_observes_after_original_call(
        tmp_path):
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    from repair_tool.firmware.loop import FirmwareWorkflow

    target, registered = build_executable_direct_jal_target(
        tmp_path, source_asm=RETURN_CAPACITY_DIRECT_EXEC_ASM)
    assert qemu_run(target).returncode == 20
    proposal = FirmwareWorkflow._return_capacity_proposal(
        {"site": registered["vaddr"],
         "expected_hex": registered["bytes_hex"],
         "evidence": ["test"]}, 8)
    built = build_candidate(
        target, proposal["edits"], tmp_path / "return-capacity")
    implant = built["record"]["implants"][0]
    assert implant["patch_ir"]["operation"] == "return_capacity_gate"
    # The static binary here has no /proc, so the observer's read-only
    # syscall path cannot complete.  Architectural behavior is intentionally
    # not asserted with QEMU until a runtime fixture supplies /proc.
    assert implant["patch_ir"]["original_target"] == registered["target"]
    assert implant["entry_vaddr"] > implant["vaddr"]


def test_return_capacity_observer_fits_implant_contract(tmp_path):
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    from repair_tool.firmware.implant import (
        CONTROLLER_OBSERVER_COMPILE_FLAGS, compile_repair_object,
        validate_repair_object,
    )
    from repair_tool.firmware.loop import FirmwareWorkflow

    proposal = FirmwareWorkflow._runtime_capacity_proposal(
        {"site": 0x411F8C,
         "expected_hex": "8f9983b40320f80900409021",
         "evidence": ["test"]}, -1, 64)
    object_path = compile_repair_object(
        proposal["edits"][0]["source"], tmp_path / "observer",
        flags=CONTROLLER_OBSERVER_COMPILE_FLAGS)
    observer = validate_repair_object(object_path, mode="leaf")

    assert observer["size"] <= implant_module.MAX_CODE_BYTES
    # -O1 keeps the controller observer below the implant limit, but it
    # may emit one extra own-.text J for control-flow layout.  The validator
    # and implant builder both support rebasing every such jump.
    assert 1 <= len(observer["jumps"]) <= 2


def test_direct_capacity_observer_writes_real_syscall_markers(tmp_path):
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    from repair_tool.firmware.implant import (
        CONTROLLER_OBSERVER_COMPILE_FLAGS, compile_repair_object,
    )
    from repair_tool.firmware.loop import FirmwareWorkflow

    site = 0x12345678
    proposal = FirmwareWorkflow._runtime_capacity_proposal(
        {"site": site, "expected_hex": "00" * 12,
         "evidence": ["test"]}, -1, 64)
    workdir = tmp_path / "observer-runtime"
    observer_path = compile_repair_object(
        proposal["edits"][0]["source"], workdir,
        flags=CONTROLLER_OBSERVER_COMPILE_FLAGS)
    wrapper = workdir / "wrapper.s"
    wrapper.write_text(r"""
        .set noreorder
        .set noat
        .set nomicromips
        .set nomacro
        .text
        .globl __start
    __start:
        lui $sp, %hi(stack_top)
        addiu $sp, $sp, %lo(stack_top)
        lui $a0, %hi(normal_payload)
        addiu $a0, $a0, %lo(normal_payload)
        jal repair_entry
         nop
        lui $a0, %hi(trigger_payload)
        addiu $a0, $a0, %lo(trigger_payload)
        jal repair_entry
         nop
        move $a0, $zero
        li $v0, 4001
        syscall
         nop
    1:
        b 1b
         nop
    normal_payload:
        .asciz "http://purenetworks.com/HNAP1/GetDeviceSettings"
    trigger_payload:
        .ascii "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        .section .bss,"aw",@nobits
        .align 4
    stack:
        .space 16384
    stack_top:
    """, encoding="ascii")
    binary = workdir / "observer-runner"
    build = subprocess.run(
        ["clang", "--target=mips-linux-gnu", "-march=mips32", "-mabi=32",
         "-mno-abicalls", "-EB", "-fuse-ld=lld", "-nostdlib", "-static",
         "-no-pie",
         "-Wl,-e,__start", str(wrapper), str(observer_path),
         "-o", str(binary)],
        capture_output=True, text=True)
    assert build.returncode == 0, build.stderr

    marker_paths = [
        Path(f"/tmp/PSE{site:08x}"),
        Path(f"/tmp/PSF{site:08x}"),
        Path(f"/tmp/PSC{site:08x}"),
    ]
    for path in marker_paths:
        path.unlink(missing_ok=True)
    try:
        result = qemu_run(binary, timeout=10)
        assert result.returncode == 0, result.stderr
        stage_marker = f"PATCH_SITE_HIT:{site:08x}\n".encode("ascii")
        assert marker_paths[0].read_bytes().startswith(stage_marker)
        assert marker_paths[1].read_bytes().startswith(stage_marker)
        capacity = marker_paths[2].read_bytes()
        marker = stage_marker
        start = capacity.find(marker)
        assert start >= 0
        prefix_start = start + len(marker) + 8
        assert capacity[prefix_start:prefix_start + 48] == (
            b"http://purenetworks.com/HNAP1/GetDeviceSettings" + b"\x00")
        parsed = FirmwareWorkflow._parse_runtime_capacity_records(
            capacity, site, 64)
        assert len(parsed) == 2
        assert [item["read_length"] for item in parsed] == [64, 64]
        assert parsed[0]["nul_offsets"] == [47]
        assert parsed[1]["nul_offsets"] == []
        assert bytes.fromhex(parsed[0]["argument_prefix_hex"]).startswith(
            b"http://purenetworks.com/HNAP1/GetDeviceSettings\x00"
        )
        assert bytes.fromhex(parsed[1]["argument_prefix_hex"]) == b"A" * 64
    finally:
        for path in marker_paths:
            path.unlink(missing_ok=True)


@pytest.mark.parametrize("argument_index", [-1, 0])
def test_capacity_observers_bind_mips_o32_syscall_registers(argument_index):
    from repair_tool.firmware.loop import FirmwareWorkflow

    proposal = FirmwareWorkflow._runtime_capacity_proposal(
        {"site": 0x411F8C,
         "expected_hex": "8f9983b40320f80900409021",
         "evidence": ["test"]}, argument_index, 64)
    source = proposal["edits"][0]["source"]
    register_lines = [
        line.strip() for line in source.splitlines()
        if line.lstrip().startswith("register long")
    ]
    assert register_lines
    assert all("asm(" in line for line in register_lines)
    # Linux MIPS o32 syscall ABI: number in $v0, arguments in $a0-$a3.
    assert 'asm("$2")' in source
    assert 'asm("$4")' in source
    assert 'asm("$5")' in source
    assert 'asm("$6")' in source
    assert 'asm("$7")' in source
    assert "/proc/self/mem" not in source
    assert "maps_path[0] = '/';" in source
    if argument_index == -1:
        assert "entry_path[0] = '/';" in source
        # Controller-owned paths must be explicit C strings.  A literal
        # backslash-zero pair in generated C is not a NUL terminator and makes
        # openat() target an invalid filename.
        site = 0x411F8C
        entry_length = len(f"/tmp/PSE{site:08x}") + 1
        complete_length = len(f"/tmp/PSF{site:08x}") + 1
        output_length = len(f"/tmp/PSC{site:08x}") + 1
        assert f"entry_path[{entry_length - 1}] = 0;" in source
        assert f"complete_path[{complete_length - 1}] = 0;" in source
        assert f"output_path[{output_length - 1}] = 0;" in source
        assert "output_path[16] = '\\\\';" not in source
        assert "output_path[17] = '0';" not in source
    assert "#define REPAIR_SYS_WRITE 4004" in source
    assert "result = REPAIR_SYSCALL3(REPAIR_SYS_WRITE, output_fd," in source
    assert "(long) pointer, 64);" in source
    if argument_index == -1:
        assert proposal["edits"][0]["effect"][
            "observation_method"] == "direct_bounded_write"


def test_split_jalr_return_capacity_gate_preserves_callee_saved_registers(
        tmp_path):
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")
    from repair_tool.firmware.loop import FirmwareWorkflow

    target, registered = build_executable_split_jalr_target(
        tmp_path, source_asm=RETURN_NORMALIZATION_EXEC_ASM)
    proposal = FirmwareWorkflow._return_capacity_proposal(
        {"site": registered["vaddr"],
         "expected_hex": registered["bytes_hex"],
         "evidence": ["test"]}, 8)
    built = build_candidate(
        target, proposal["edits"], tmp_path / "return-capacity-split")
    implant = built["record"]["implants"][0]
    assert implant["patch_ir"]["operation"] == "return_capacity_gate"
    assert set(range(16, 24)) <= set(implant["patch_ir"]["proof"]["writes"])
    code = bytes.fromhex(implant["hex"])
    entry_offset = int(implant["entry_vaddr"] - implant["vaddr"])
    trampoline = code[entry_offset:]
    # A split-site gate first replays the displaced gap instruction(s), then
    # saves state.  The fixture has one replay word, followed by the 80-byte
    # frame reservation and 16 sequential stores (ra, gp, a0-a3, t8/t9, then
    # $t0/$t1 and $s0-$s7).  The replayed gap itself contains a NOP.
    words = [int.from_bytes(trampoline[i:i + 4], "big")
             for i in range(0, 76, 4)]
    assert words[0] == 0x24A5024C
    assert words[1] == 0
    assert words[2] == 0x27BDFFA8
    stores = words[3:19]
    assert len(stores) == 16
    assert all((word >> 26) == 0x2B and ((word >> 21) & 31) == 29
               for word in stores)
    assert all((word & 0xFFFF) == 16 + index * 4
               for index, word in enumerate(stores, start=0))


def test_split_jalr_bounded_normalization_patch_ir_and_qemu_behavior(tmp_path):
    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")

    target, registered = build_executable_split_jalr_target(tmp_path)
    effect = {
        "kind": "bounded_normalization", "argument": 3, "max_offset": 8,
        "termination": 0, "fallback": "call_original",
        "evidence": ["test"],
    }
    edit = {
        "site": registered["vaddr"],
        "expected_hex": registered["bytes_hex"],
        "evidence": ["test"], "mode": "wrapper",
        "contract": {"abi": "test", "bounds": "test", "preserve": "test",
                     "invalid": "test"},
        "effect": effect,
    }
    built = build_candidate(target, [edit], tmp_path / "split-normalized")
    record = built["record"]
    implant = record["implants"][0]
    assert implant["patch_ir"]["operation"] == "bounded_normalization_gate"
    assert implant["patch_ir"]["source_sequence"] == "split_t9_jalr"
    assert implant["patch_ir"]["original_target"] == registered["got_value"]
    assert implant["patch_ir"]["replayed_gap_hex"] == \
        registered["replayed_gap_hex"]
    assert qemu_run(built["candidate"]).returncode == 21

    data = bytearray(target.read_bytes())
    needle = b"A" * 128
    index = data.find(needle)
    assert index >= 0
    # The displaced gap advances $a3 by four bytes; the terminating input must
    # be visible through the post-replay argument pointer.
    data[index + 4] = 0
    terminated = tmp_path / "terminated-split-target"
    terminated.write_bytes(data)
    terminated_built = build_candidate(
        terminated, [edit], tmp_path / "terminated-split-normalized")
    assert qemu_run(terminated_built["candidate"]).returncode == 20


def test_direct_jal_wrapper_external_target_is_not_rebased(tmp_path):
    target, registered = build_direct_jal_target(tmp_path)
    edit = {
        "site": registered["vaddr"],
        "expected_hex": registered["bytes_hex"],
        "evidence": ["test"],
        "mode": "wrapper",
        "contract": {
            "abi": "test wrapper", "bounds": "test",
            "preserve": "test", "invalid": "test",
        },
        "source": "int repair_entry(void) { return 0; }",
    }
    built = build_candidate(target, [edit], tmp_path / "wrapper-external")
    record = built["record"]
    implant = record["implants"][0]
    assert implant["rebased_jumps"] == 0
    assert implant["architecture_generated_trampoline"] is True
    patch_ir = implant["patch_ir"]
    assert patch_ir["operation"] == "wrapper_gate"
    assert patch_ir["original_target"] == registered["target"]
    off = implant["entry_offset"] + (
        next(item["offset"] for item in patch_ir["proof"]["control_transfers"]
             if item["kind"] == "j"))
    actual_target = patch_ir["original_target"]
    candidate = built["candidate"].read_bytes()
    file_off = record["placements"][0]["file_off"]
    word = struct.unpack(">I", candidate[file_off + off:file_off + off + 4])[0]
    encoded = ((word & 0x03FFFFFF) << 2) | (
        (implant["vaddr"] + off + 4) & 0xF0000000)
    assert actual_target == registered["target"]
    assert encoded == registered["target"]


def test_direct_jal_diagnostic_marker_restores_original_target(tmp_path):
    from repair_tool.firmware.loop import FirmwareWorkflow

    edit = {
        "site": 0x413B38,
        "expected_hex": "0c104e99afa50018",
    }
    target, registered = build_direct_jal_target(tmp_path)
    edit["site"] = registered["vaddr"]
    edit["expected_hex"] = registered["bytes_hex"]
    flow = object.__new__(FirmwareWorkflow)
    flow.baseline_bytes = target
    marker = flow._patch_site_hit_proposal({
        **edit, "_baseline_path": target})
    diagnostic = marker["edits"][0]
    assert diagnostic["mode"] == "wrapper"
    assert "direct-JAL" in diagnostic["contract"]["abi"]
    assert "original direct helper" in diagnostic["contract"]["preserve"]
    with pytest.raises(RepairError, match="Forbidden MIPS syscall"):
        build_candidate(target, marker["edits"], tmp_path / "production-build")
    built = build_candidate(target, marker["edits"],
                            tmp_path / "marker-build", allow_witness_trace=True)
    record = built["record"]
    callee = record["wrapper_original_callees"][0]
    assert callee["original_call_kind"] == "direct_jal"
    assert callee["original_direct_target"] == registered["target"]
    assert "_baseline_path" not in diagnostic


def test_no_padding_candidate_appends_executable_pt_load(tmp_path):
    """A no-padding static MIPS ELF keeps its relocated-table fallback."""
    runner = build_no_padding_runner(tmp_path / "no-padding")
    with ElfAnalysis(runner) as analysis:
        assert all(region["capacity"] < 16
                   for region in analysis.executable_padding_regions())
        site = analysis.call_sites(("concat_impl",))[0]
    edit = make_edit(site)
    code = "03e00008000000000000000000000000"

    relocated = build_candidate(
        runner, [edit], tmp_path / "relocated-phdr-build",
        code_hex_by_site={edit["site"]: code})
    relocated_record = relocated["record"]["appended_pt_load"]
    assert relocated_record["phdr_table_relocated"] is True
    assert relocated_record["descriptor_reused"] is False
    assert relocated_record["implant_vaddr"] != relocated_record["vaddr"]

    from elftools.elf.elffile import ELFFile
    with open(relocated["candidate"], "rb") as stream:
        relocated_elf = ELFFile(stream)
        assert relocated_elf.header["e_phoff"] == relocated_record["file_offset"]
        assert relocated_elf.header["e_phnum"] == relocated_record[
            "phdr_index"] + 1
        segments = list(relocated_elf.iter_segments())
        phdr = next(item for item in segments
                    if item.header["p_type"] == "PT_PHDR")
        load = segments[relocated_record["phdr_index"]]
        assert phdr.header["p_offset"] == relocated_record["file_offset"]
        assert load.header["p_offset"] == relocated_record["file_offset"]
        assert load.header["p_vaddr"] == relocated_record["vaddr"]
        assert load.header["p_filesz"] == relocated_record["filesz"]
        assert load.header["p_flags"] & 1

    data = bytearray(runner.read_bytes())
    with open(runner, "rb") as stream:
        elf = ELFFile(stream)
        phoff = elf.header["e_phoff"]
        phentsize = elf.header["e_phentsize"]
        original_phnum = elf.header["e_phnum"]
        phdr_index = next(index for index, segment in enumerate(
            elf.iter_segments()) if segment.header["p_type"] == "PT_PHDR")
        stack_index = next(index for index, segment in enumerate(
            elf.iter_segments()) if segment.header["p_type"] == "PT_GNU_STACK")
    data = bytearray(runner.read_bytes())
    with open(runner, "rb") as stream:
        elf = ELFFile(stream)
        phoff = elf.header["e_phoff"]
        phentsize = elf.header["e_phentsize"]
        stack_index = next(index for index, segment in enumerate(
            elf.iter_segments()) if segment.header["p_type"] == "PT_GNU_STACK")
    struct.pack_into(">" + "I" * 8, data,
                     phoff + stack_index * phentsize, *([0] * 8))
    # Real GO-RT uses an otherwise-zero PT_NULL with p_align=4.
    struct.pack_into(">I", data,
                     phoff + stack_index * phentsize + 28, 4)
    no_padding = tmp_path / "no-padding-ptnull"
    no_padding.write_bytes(data)

    built = build_candidate(
        no_padding, [edit], tmp_path / "appended-build",
        code_hex_by_site={edit["site"]: code})
    record = built["record"]
    assert record["edits"][0]["placement_strategy"] == "appended_pt_load"
    appended = record["appended_pt_load"]
    implant = record["implants"][0]
    assert implant["vaddr"] == appended["vaddr"]

    with ElfAnalysis(built["candidate"]) as candidate:
        segment = next(
            item for item in candidate.executable_segments()
            if item["vaddr"] == appended["vaddr"])
        assert segment["offset"] == appended["file_offset"]
        assert segment["filesz"] == len(bytes.fromhex(code))
        assert segment["flags"] & 1
        assert candidate.bytes_at(implant["vaddr"], implant["size"]) == \
            bytes.fromhex(code)
        redirect = candidate.bytes_at(record["edits"][0]["redirect_vaddr"],
                                      record["edits"][0]["redirect_span"])
        target = (((redirect[2] << 8) | redirect[3]) << 16) \
            | ((redirect[6] << 8) | redirect[7])
        assert target == implant["entry_vaddr"]


def test_dynamic_split_wrapper_uses_first_load_tail_and_pc_relative_redirect(
        tmp_path, monkeypatch):
    if not _tool_ok():
        pytest.skip("clang not available")
    from elftools.elf.elffile import ELFFile
    target, registered = build_executable_split_jalr_target(tmp_path)
    data = bytearray(target.read_bytes())
    monkeypatch.setattr(
        ElfAnalysis, "executable_padding_regions",
        lambda self, alignment=8: [])
    struct.pack_into(">H", data, 16, 3)
    dynamic = tmp_path / "split-dynamic"
    dynamic.write_bytes(data)
    dynamic.chmod(0o755)

    edit = {
        "site": registered["vaddr"],
        "expected_hex": registered["bytes_hex"],
        "evidence": ["test"], "mode": "wrapper",
        "contract": {"abi": "test", "bounds": "test", "preserve": "test",
                     "invalid": "test"},
        "source": "int repair_entry(void) { return 0; }",
    }
    built = build_candidate(dynamic, [edit], tmp_path / "dynamic-wrapper")
    record = built["record"]
    edit_record = record["edits"][0]
    assert edit_record["placement_strategy"] == "dynamic_first_load_tail"
    assert "appended_pt_load" not in record

    redirect = struct.unpack(">3I", bytes.fromhex(edit_record["redirect_hex"]))
    assert redirect[0] & 0xFFFF0000 == 0x04110000
    assert redirect[1:] == (0, 0)
    source = (tmp_path / "dynamic-wrapper" / "repair.c").read_text()
    assert "bal repair_entry" in source
    assert "addiu $ra, $ra," in source
    with ElfAnalysis(dynamic) as analysis:
        reg_site = analysis.indirect_call_at(registered["vaddr"])
    delay_word = int(reg_site["preserved_delay_hex"], 16)
    assert f".word 0x{delay_word:08x}" in source


def test_dynamic_canonical_wrapper_uses_bal_and_replays_delay(
        tmp_path, monkeypatch):
    if not _tool_ok():
        pytest.skip("clang not available")
    from elftools.elf.elffile import ELFFile
    source_asm = SPLIT_JALR_NORMALIZATION_ASM.replace(
        "    lw $t9, %call16(normalize_me)($gp)\n"
        "    addiu $a3, $a3, 4\n"
        "    addiu $a2, $zero, 1\n"
        "    jalr $t9\n"
        "     move $a1, $zero\n",
        "    lw $t9, %call16(normalize_me)($gp)\n"
        "    nop\n"
        "    jalr $t9\n"
        "     move $a1, $zero\n")
    target, registered = build_executable_split_jalr_target(
        tmp_path, source_asm=source_asm)
    data = bytearray(target.read_bytes())
    monkeypatch.setattr(
        ElfAnalysis, "executable_padding_regions",
        lambda self, alignment=8: [])
    struct.pack_into(">H", data, 16, 3)
    dynamic = tmp_path / "canonical-dynamic"
    dynamic.write_bytes(data)
    dynamic.chmod(0o755)
    with ElfAnalysis(dynamic) as analysis:
        registered_at = analysis.indirect_call_at(registered["vaddr"])
    assert registered_at["sequence"] == "canonical_16_byte"
    assert registered_at["redirect_span"] == 8
    assert registered_at["position_independent"] is True

    edit = {
        "site": registered["vaddr"],
        "expected_hex": registered["bytes_hex"],
        "evidence": ["test"], "mode": "wrapper",
        "contract": {"abi": "test", "bounds": "test", "preserve": "test",
                     "invalid": "test"},
        "source": "int repair_entry(void) { return 0; }",
    }
    built = build_candidate(dynamic, [edit], tmp_path / "canonical-wrapper")
    edit_record = built["record"]["edits"][0]
    redirect = struct.unpack(">2I", bytes.fromhex(edit_record["redirect_hex"]))
    assert redirect[0] & 0xFFFF0000 == 0x04110000
    assert redirect[1] == 0
    source = (tmp_path / "canonical-wrapper" / "repair.c").read_text()
    assert "bal repair_entry" in source
    delay_word = int(registered_at["preserved_delay_hex"], 16)
    assert f".word 0x{delay_word:08x}" in source

    with ElfAnalysis(dynamic) as original:
        first_load = min(original.executable_segments(),
                         key=lambda item: item["offset"])
    with open(built["candidate"], "rb") as stream:
        candidate_elf = ELFFile(stream)
        first_segment = next(
            segment for segment in candidate_elf.iter_segments()
            if segment.header["p_type"] == "PT_LOAD"
            and segment.header["p_flags"] & 1)
        first_offset = int(first_segment.header["p_offset"])
        first_vaddr = int(first_segment.header["p_vaddr"])
        assert first_offset + first_segment.header["p_filesz"] >= (
            edit_record["implant_vaddr"] - first_vaddr + first_offset
            + built["record"]["implants"][0]["size"])
        assert first_segment.header["p_vaddr"] == first_load["vaddr"]


def test_multi_edit_keeps_distinct_build_artifacts(runner, ledger, tmp_path):
    if not _tool_ok():
        pytest.skip("clang not available")
    book, sites = ledger
    clean = validate_proposal({"edits": [
        make_edit(sites[0], site_index=0),
        make_edit(sites[1], site_index=1, source="""
int repair_entry(char *dst, const char *src) {
    (void)dst; (void)src; return 7;
}
"""),
    ]}, book)
    built = build_candidate(runner, clean["edits"], tmp_path / "artifacts")
    artifacts = built["record"]["artifacts"]
    assert [Path(item["source"]).as_posix() for item in artifacts] == [
        "edit-001/repair.c", "edit-002/repair.c"]
    assert artifacts[0]["object_sha256"] != artifacts[1]["object_sha256"]
    for item in artifacts:
        assert (tmp_path / "artifacts" / item["source"]).is_file()
        assert (tmp_path / "artifacts" / item["object"]).is_file()


def test_candidate_patch_record(runner, ledger, tmp_path):
    if not _tool_ok():
        pytest.skip("clang not available")
    book, sites = ledger
    clean = validate_proposal({"edits": [make_edit(sites[0], site_index=0),
                                         make_edit(sites[1], site_index=1)]}, book)
    built = build_candidate(runner, clean["edits"], tmp_path / "build")
    record = built["record"]
    assert record["target_sha256"] != record["candidate_sha256"]
    edit = record["edits"][0]
    implant_vaddr = edit["implant_vaddr"]
    redirect = bytes.fromhex(edit["redirect_hex"])
    words = struct.unpack(">4I", redirect)
    assert (words[0] >> 26) == 0x0F                       # lui $t9, hi(implant)
    assert (words[0] & 0xFFFF) == (implant_vaddr >> 16)
    assert (words[1] >> 26) == 0x0D                       # ori $t9, lo
    assert (words[1] & 0xFFFF) == (implant_vaddr & 0xFFFF)
    assert (words[2] & 0x3F) == 0x09                      # jalr $t9
    with ElfAnalysis(runner) as analysis:
        original = analysis.bytes_at(edit["site"], 16)
    assert redirect[12:] == original[12:]                 # delay preserved


def test_dynamic_zero_gap_split_wrapper_preserves_delay_and_file_layout(
        tmp_path, monkeypatch):
    if not _tool_ok():
        pytest.skip("clang not available")
    source_asm = SPLIT_JALR_NORMALIZATION_ASM.replace(
        "    lw $t9, %call16(normalize_me)($gp)\n"
        "    addiu $a3, $a3, 4\n"
        "    addiu $a2, $zero, 1\n"
        "    jalr $t9\n"
        "     move $a1, $zero\n",
        "    lw $t9, %call16(normalize_me)($gp)\n"
        "    lw $a1, 0($sp)\n"
        "    jalr $t9\n"
        "     move $a0, $s0\n")
    target, registered = build_executable_split_jalr_target(
        tmp_path, source_asm=source_asm)
    data = bytearray(target.read_bytes())
    monkeypatch.setattr(
        ElfAnalysis, "executable_padding_regions",
        lambda self, alignment=8: [])
    struct.pack_into(">H", data, 16, 3)  # ET_DYN
    dynamic = tmp_path / "split-zero-gap-dynamic"
    dynamic.write_bytes(data)
    dynamic.chmod(0o755)
    with ElfAnalysis(dynamic) as analysis:
        registered_at = analysis.indirect_call_at(registered["vaddr"])
        assert analysis.elf.header["e_type"] == "ET_DYN"
        assert registered_at["sequence"] == "split_t9_jalr"
        assert registered_at["redirect_span"] == 4

    edit = {
        "site": registered["vaddr"],
        "expected_hex": registered["bytes_hex"],
        "evidence": ["test"], "mode": "wrapper",
        "contract": {"abi": "test", "bounds": "test", "preserve": "test",
                     "invalid": "test"},
        "source": "int repair_entry(void) { return 0; }",
    }
    built = build_candidate(dynamic, [edit], tmp_path / "zero-gap-wrapper")
    edit_record = built["record"]["edits"][0]
    redirect_bytes = bytes.fromhex(edit_record["redirect_hex"])
    assert len(redirect_bytes) == 4
    word = struct.unpack(">I", redirect_bytes)[0]
    assert word & 0xFFFF0000 == 0x04110000  # bal <offset>
    cand_bytes = built["candidate"].read_bytes()
    orig_bytes = dynamic.read_bytes()
    with ElfAnalysis(dynamic) as analysis:
        redirect_off = analysis.vaddr_to_offset(edit_record["redirect_vaddr"])
    # Original tail after the 4-byte jalr slot must not be shifted.
    assert cand_bytes[redirect_off + 4:len(orig_bytes)] == orig_bytes[redirect_off + 4:]


def test_canonical_non_pic_supports_return_capacity_and_return_normalization_gates(
        runner, ledger, tmp_path):
    from repair_tool.arch.mips32 import build_patch_trampoline

    _, sites = ledger
    canonical = dict(sites[0])
    canonical["sequence"] = "canonical_16_byte"
    canonical["position_independent"] = False

    cap_gate = build_patch_trampoline(
        canonical, "return_capacity_gate", 0x00450000, entry_offset=64)
    assert cap_gate["source_sequence"] == "canonical_16_byte"
    assert cap_gate["delay_slot_policy"] == "preserve_original_inline_delay_slot"
    assert cap_gate["proof"]["writes"]

    norm_gate = build_patch_trampoline(
        canonical, "return_normalization_gate", 0x00450000, entry_offset=0,
        intent={
            "kind": "return_normalization",
            "max_offset": 48,
            "termination": 0,
            "fallback": "return_original",
            "evidence": ["e1"],
        })
    assert norm_gate["source_sequence"] == "canonical_16_byte"
    assert norm_gate["delay_slot_policy"] == "preserve_original_inline_delay_slot"
    assert "return" in norm_gate["original_call_recovery"]

    edit = {
        "site": canonical["vaddr"],
        "expected_hex": canonical["bytes_hex"],
        "evidence": ["e1"],
        "mode": "wrapper",
        "contract": {"abi": "o32", "bounds": "48", "preserve": "valid",
                     "invalid": "overflow"},
        "effect": {
            "kind": "return_normalization",
            "max_offset": 48,
            "termination": 0,
            "fallback": "return_original",
            "evidence": ["e1"],
        },
    }
    built = build_candidate(runner, [edit], tmp_path / "canonical-ret-norm")
    assert built["record"]["implants"][0]["patch_ir"]["operation"] == "return_normalization_gate"


def test_pic_redirect_passthrough_uses_gp_got_load_instead_of_absolute_target(
        runner, tmp_path, monkeypatch):
    """ET_DYN redirect_passthrough must reload $t9 via $gp GOT load, and
    build_candidate must reject structured effects on position-independent sites."""
    from repair_tool.arch.mips32_encoding import build_patch_trampoline
    split_site = {
        "vaddr": 0x19b4,
        "callee": "strcpy",
        "sequence": "split_t9_jalr",
        "position_independent": True,
        "redirect_vaddr": 0x19bc,
        "jalr_vaddr": 0x19bc,
        "redirect_span": 4,
        "got_value": 0x2b30,
        "bytes_hex": "f080998f0000458c09f8200321200002",
        "replayed_gap_hex": "",
        "preserved_delay_hex": "21200002",
    }
    split_tramp = build_patch_trampoline(
        split_site, "redirect_passthrough", 0x3b60, byte_order="<")
    # lw $t9, -32528($gp) (f080998f), jr $t9 (08002003), nop (00000000)
    assert split_tramp["code_hex"] == "f080998f0800200300000000"
    assert "lw $t9, off($gp)" in split_tramp["original_call_recovery"]

    canonical_site = {
        "vaddr": 0x1800,
        "callee": "strcpy",
        "sequence": "canonical_16_byte",
        "position_independent": True,
        "redirect_vaddr": 0x1800,
        "redirect_span": 8,
        "got_value": 0x2b30,
        "bytes_hex": "f080998f0000000009f8200300000000",
    }
    can_tramp = build_patch_trampoline(
        canonical_site, "redirect_passthrough", 0x3c00, byte_order="<")
    # lw $t9, -32528($gp) (f080998f), jr $ra (0800e003), nop (00000000)
    assert can_tramp["code_hex"] == "f080998f0800e00300000000"
    assert can_tramp["original_call_recovery"] == "lw $t9, off($gp); jr $ra; nop"

    with ElfAnalysis(runner) as analysis:
        site = next((c for c in analysis.indirect_calls("")
                     if c.get("redirectable")), None)
    if site is None:
        pytest.skip("fixture has no redirectable indirect call")
    orig_indirect_call_at = ElfAnalysis.indirect_call_at
    monkeypatch.setattr(
        ElfAnalysis, "indirect_call_at",
        lambda self, addr: {**orig_indirect_call_at(self, addr),
                            "position_independent": True})
    edit = {
        "site": site["vaddr"],
        "expected_hex": site["bytes_hex"],
        "evidence": ["e1"],
        "mode": "wrapper",
        "contract": {"abi": "o32", "bounds": "16", "preserve": "valid",
                     "invalid": "overflow"},
        "effect": {
            "kind": "bounded_normalization",
            "argument": 0,
            "max_offset": 16,
            "termination": 0,
            "fallback": "clamp",
            "evidence": ["e1"],
        },
    }
    with pytest.raises(RepairError, match="non-PIC"):
        build_candidate(runner, [edit], tmp_path / "pic-structured-reject")
