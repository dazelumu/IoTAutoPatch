"""PR-N1: MIPS32 reaching definitions and independent edits of shared GOT calls."""
import shutil
import struct
import subprocess

import pytest

from repair_tool.arch.mips32 import (
    EF_MIPS_ABI_O32, REG_GP, REG_T9, ElfAnalysis, Mips32BigEndianBackend,
    encode_addiu, encode_beq, encode_bne, encode_j, encode_jal, encode_jalr,
    encode_jr, encode_lw, encode_or,
)
from repair_tool.arch.mips32_cfg import find_reached_jalr_sites
from repair_tool.firmware.implant import CLANG, build_candidate
from repair_tool.firmware.local_preservation import verify_final_elf_preservation


BASE = 0x400000
LOAD = BASE + 0x100
GOT = BASE + 0x1000
LW = encode_lw(REG_T9, REG_GP, -0x7FF0)
CALL = encode_jalr(REG_T9)
RETURN = encode_jr(31)
MOVE = encode_or(REG_T9, 2, 0)
ARG = encode_addiu(4, 4, 4)
ARMS = (LOAD + 12, LOAD + 28)
HOISTED = (
    LW, encode_beq(4, 0, 5), 0,       # branch directly to second jalr
    CALL, ARG, encode_beq(0, 0, 3), 0,
    CALL, 0, RETURN, 0,
)


def _reached(words, reg=REG_T9, **kwargs):
    memory = {LOAD + i * 4: word for i, word in enumerate(words)}
    return find_reached_jalr_sites(memory.get, LOAD, reg, LOAD, LOAD + 4 * len(words),
                                   **kwargs)


def test_both_arms_and_no_fallthrough_after_call():
    assert _reached(HOISTED) == [(addr, False) for addr in ARMS]
    # No independent incoming edge to arm two. A preceding call kills t9.
    assert _reached([LW, 0, CALL, ARG, CALL, 0]) == [(LOAD + 8, False)]
    assert _reached([LW, encode_beq(4, 0, 5), 0, CALL, 0, CALL, 0, RETURN, 0]) == [
        (LOAD + 12, False)]


@pytest.mark.parametrize("reg", [REG_T9, REG_GP])
def test_clobber_in_gap_or_branch_delay(reg):
    kill = encode_addiu(reg, 0, 1)
    assert _reached([LW, kill, CALL, 0]) == []
    assert _reached([LW, encode_bne(4, 0, 3), kill, CALL, 0, CALL, 0]) == []
    assert _reached([LW, encode_j(LOAD + 4, LOAD + 12), kill, CALL, 0]) == []


@pytest.mark.parametrize("op,rt", [(4, 0), (5, 0), (6, 0), (7, 0), (1, 0), (1, 1)])
def test_delay_slot_move_reaches_both_edges(op, rt):
    branch = op << 26 | 4 << 21 | rt << 16 | 3
    assert _reached([0, branch, MOVE, CALL, 0, CALL, 0], 2) == [
        (LOAD + 12, True), (LOAD + 20, True)]


@pytest.mark.parametrize("op,rt", [(20, 0), (21, 0), (22, 0), (23, 0), (1, 2), (1, 3)])
def test_likely_branch_annuls_untaken_delay(op, rt):
    branch = op << 26 | 4 << 21 | rt << 16 | 3
    assert _reached([LW, branch, encode_addiu(REG_GP, 0, 1), CALL, 0, CALL, 0]) == [
        (LOAD + 12, False)]
    assert _reached([0, branch, MOVE, CALL, 0, CALL, 0], 2) == [(LOAD + 20, True)]


@pytest.mark.parametrize("jump", [
    encode_beq(0, 0, 3), 20 << 26 | 3, 1 << 26 | 1 << 16 | 3,
    1 << 26 | 3 << 16 | 3, encode_j(LOAD + 4, LOAD + 20),
])
def test_unconditional_branch_and_jump_have_no_fallthrough(jump):
    assert _reached([LW, jump, 0, CALL, 0, CALL, 0]) == [(LOAD + 20, False)]


@pytest.mark.parametrize("transfer", [
    RETURN, encode_jalr(8), encode_jal(LOAD + 4, LOAD + 12),
    *(1 << 26 | rt << 16 | 1 for rt in range(16, 20)),
])
def test_calls_and_indirect_jumps_stop(transfer):
    assert _reached([LW, transfer, 0, CALL, 0]) == []


def test_scratch_definition_and_join_keep_both_t9_states():
    assert _reached([0, CALL, 0], 2) == []
    assert _reached([0, MOVE, encode_addiu(2, 0, 1), CALL, 0], 2) == []
    # Only the taken edge of beql executes the move. Both paths visit the join.
    assert _reached([0, 20 << 26 | 4 << 21 | 2, MOVE, 0, CALL, 0], 2) == [
        (LOAD + 16, True)]


def test_loop_backedge_and_window_bounds():
    words = [LW, encode_beq(4, 0, 3), 0, encode_bne(5, 0, -3), 0, CALL, 0]
    assert _reached(words) == [(LOAD + 20, False)]
    assert _reached(words, max_window_words=4) == []
    assert _reached(words, max_window_words=5) == [(LOAD + 20, False)]
    assert _reached([LW] + [0] * 63 + [CALL, 0]) == [(LOAD + 256, False)]
    assert _reached([LW] + [0] * 64 + [CALL, 0]) == []
    assert _reached([LW, encode_beq(0, 0, -2), 0, CALL, 0]) == []
    assert _reached([LW, encode_beq(0, 0, 2), None, CALL, 0]) == []


def _elf(tmp_path, words=HOISTED, *, pie=False):
    """Two file-backed LOADs with a real symbol table and room for both repairs."""
    data = bytearray(0x1300)

    def put(offset, fmt, *values):
        struct.pack_into(">" + fmt, data, offset, *values)

    put(0, "16sHHIIIIIHHHHHH", b"\x7fELF\x01\x02\x01", 3 if pie else 2, 8, 1,
        LOAD, 52, 0x1200, EF_MIPS_ABI_O32, 52, 32, 2, 40, 6, 5)
    put(52, "8I", 1, 0, BASE, BASE, 0x200, 0x200, 5, 0x1000)
    put(84, "8I", 1, 0x1000, GOT, GOT, 8, 8, 6, 0x1000)
    put(0x100, f"{len(words)}I", *words)
    put(0x1C0, "II", RETURN, 0)
    put(0x1000, "II", BASE + 0x1C0, BASE + 0x1C0)
    names = b"\0.text\0.got\0.symtab\0.strtab\0.shstrtab\0"
    strings = b"\0sprintf\0"
    data[0x1100:0x1100 + len(names)] = names
    data[0x1140:0x1140 + len(strings)] = strings
    put(0x1170, "IIIBBH", 1, BASE + 0x1C0, 8, 0x12, 0, 1)
    put(0x1228, "10I", names.index(b".text"), 1, 6, LOAD, 0x100, 0x100, 0, 0, 4, 0)
    put(0x1250, "10I", names.index(b".got"), 1, 3, GOT, 0x1000, 8, 0, 0, 4, 4)
    put(0x1278, "10I", names.index(b".symtab"), 2, 0, 0, 0x1160, 32, 4, 1, 4, 16)
    put(0x12A0, "10I", names.index(b".strtab"), 3, 0, 0, 0x1140, len(strings), 0, 0, 1, 0)
    put(0x12C8, "10I", names.index(b".shstrtab"), 3, 0, 0, 0x1100, len(names), 0, 0, 1, 0)
    path = tmp_path / "mips32be"
    path.write_bytes(data)
    return path


def test_shared_sites_are_independent_and_reject_load_address(tmp_path):
    with ElfAnalysis(_elf(tmp_path)) as view:
        sites = view.indirect_calls("sprintf")
        assert [site["vaddr"] for site in sites] == list(ARMS)
        for addr, site in zip(ARMS, sites):
            assert site["call_shape"] == "shared_got_jalr"
            assert site["sequence"] == "split_t9_jalr"
            assert site["shared_got_load"] is site["redirectable"] is True
            assert site["got_load_vaddr"] == LOAD
            assert site["got_vaddr"] == GOT
            assert site["got_load_hex"] == view.bytes_at(LOAD, 4).hex()
            assert site["bytes_hex"] == view.bytes_at(addr, 8).hex()
            assert site["redirect_vaddr"] == site["jalr_vaddr"] == addr
            assert site["redirect_span"] == 4
            assert site["replayed_gap_hex"] == site["replayed_delay_hex"] == ""
            assert site["preserved_delay_hex"] == view.bytes_at(addr + 4, 4).hex()
            assert view.indirect_call_at(addr) == site
        with pytest.raises(ValueError, match="jalr_vaddr") as error:
            view.indirect_call_at(LOAD)
        assert all(f"{addr:#x}" in str(error.value) for addr in ARMS)


def test_branch_only_and_linear_keys(tmp_path):
    words = [LW, encode_beq(0, 0, 3), 0, RETURN, 0, CALL, 0]
    with ElfAnalysis(_elf(tmp_path, words)) as view:
        site, = view.indirect_calls("sprintf")
        assert site["vaddr"] == LOAD + 20
        assert site["shared_got_load"] is False
        assert view.indirect_call_at(LOAD + 20)["redirect_span"] == 4
        with pytest.raises(ValueError, match=hex(LOAD + 20)):
            view.indirect_call_at(LOAD)
    with ElfAnalysis(_elf(tmp_path, [LW, 0, CALL, 0])) as view:
        site, = view.indirect_calls("sprintf")
        assert site["vaddr"] == LOAD
        assert site["sequence"] == "canonical_16_byte"
        assert "got_load_vaddr" not in site
        assert view.indirect_call_at(LOAD)["redirect_span"] == 16


def test_multiple_reaching_loads_index_call_once(tmp_path):
    words = [LW, encode_beq(4, 0, 3), 0, encode_lw(REG_T9, REG_GP, -0x7FEC), 0, CALL, 0]
    with ElfAnalysis(_elf(tmp_path, words)) as view:
        site, = view.indirect_calls("sprintf")
        assert site["jalr_vaddr"] == LOAD + 20
        assert site["got_load_vaddr"] == LOAD
    with ElfAnalysis(_elf(tmp_path, words)) as view:
        view._relocation_got_map_cache = {GOT: "sprintf", GOT + 4: "printf"}
        site, = view.indirect_calls("")
        assert not site["redirectable"]
        assert site["redirect_blocker"]["kind"] == "ambiguous_got_callee"
        with pytest.raises(ValueError, match="different GOT callees"):
            view.indirect_call_at(LOAD + 20)


def test_shared_registration_rechecks_geometry(tmp_path):
    with ElfAnalysis(_elf(tmp_path)) as view:
        site = view.indirect_calls("sprintf")[0]
        site["redirect_vaddr"] = LOAD
        with pytest.raises(ValueError, match="geometry"):
            view.indirect_call_at(ARMS[0])


def test_external_likely_branch_blocks_only_its_target(tmp_path):
    # A second entry after the return can reach arm two without loading $t9.
    offset = (ARMS[1] - (LOAD + 4 * (len(HOISTED) + 1))) // 4
    beql = (20 << 26) | (4 << 21) | (offset & 0xFFFF)
    with ElfAnalysis(_elf(tmp_path, [*HOISTED, beql, 0])) as view:
        first, second = view.indirect_calls("sprintf")
        assert first["redirectable"] is True
        assert second["redirectable"] is False
        assert second["redirect_blocker"]["target"] == ARMS[1]
        with pytest.raises(ValueError, match="blocked"):
            view.indirect_call_at(ARMS[1])


def test_shared_scratch_load_with_move_in_branch_delay(tmp_path):
    lw = encode_lw(2, REG_GP, -0x7FF0)
    with ElfAnalysis(_elf(tmp_path, [lw, HOISTED[1], MOVE, *HOISTED[3:]])) as view:
        for arm in ARMS:
            site = view.indirect_call_at(arm)
            assert site["shared_got_load"] is True
            assert site["got_load_hex"] == f"{lw:08x}"
            assert site["redirect_vaddr"] == arm
            assert site["redirect_span"] == 4


def test_blocked_one_word_uses_only_safe_tail(tmp_path, monkeypatch):
    words = [LW, encode_beq(0, 0, 3), 0, RETURN, 0, ARG, 0, CALL, ARG]
    with ElfAnalysis(_elf(tmp_path, words, pie=True)) as view:
        monkeypatch.setattr(view, "_one_word_redirect_blocker", lambda *_: {"kind": "blocked"})
        site = view.indirect_call_at(LOAD + 28)
        assert site["redirect_span"] == 12
        assert site["redirect_vaddr"] == LOAD + 20
        assert site["replayed_gap_hex"] == view.bytes_at(LOAD + 20, 8).hex()
        assert site["replayed_delay_hex"] == site["delay_slot_hex"]
        assert len(Mips32BigEndianBackend().encode_redirect(site, BASE + 0x200)) == 12
    with ElfAnalysis(_elf(tmp_path)) as view:
        monkeypatch.setattr(view, "_one_word_redirect_blocker", lambda *_: {"kind": "blocked"})
        assert all(not site["redirectable"] for site in view.indirect_calls(""))
        with pytest.raises(ValueError, match="blocked"):
            view.indirect_call_at(ARMS[1])


def test_unsafe_call_delay_is_evidence_only(tmp_path):
    words = list(HOISTED)
    words[4] = encode_addiu(REG_T9, 0, 1)
    with ElfAnalysis(_elf(tmp_path, words)) as view:
        assert [s["redirectable"] for s in view.indirect_calls("")] == [False, True]
        with pytest.raises(ValueError, match="delay slot"):
            view.indirect_call_at(ARMS[0])


@pytest.mark.parametrize("pie", [False, True])
@pytest.mark.parametrize("mode", ["leaf", "wrapper"])
def test_two_arm_build_and_final_preservation(tmp_path, mode, pie):
    if mode == "wrapper" and (not shutil.which(CLANG) or "mips" not in subprocess.run(
            [CLANG, "-print-targets"], capture_output=True, text=True).stdout):
        pytest.skip("compiled wrapper needs a MIPS-enabled clang")
    target = _elf(tmp_path, pie=pie)
    with ElfAnalysis(target) as view:
        edits = [{"site": site["vaddr"], "expected_hex": site["bytes_hex"], "mode": mode,
                  "source": "int repair_entry(void) { return 0; }"}
                 for site in view.indirect_calls("sprintf")]
    code = {arm: "03e0000800000000" for arm in ARMS} if mode == "leaf" else None
    result = build_candidate(target, edits, tmp_path / "out", code_hex_by_site=code)
    record = result["record"]
    assert [edit["redirect_vaddr"] for edit in record["edits"]] == list(ARMS)
    assert len({entry["entry_vaddr"] for entry in record["implants"]}) == 2
    if mode == "wrapper":
        assert [item["original_callee_got_offset"]
                for item in record["wrapper_original_callees"]] == [LW & 0xFFFF] * 2
    with ElfAnalysis(result["candidate"]) as final:
        assert final.read_word(LOAD) == LW
        for arm, edit in zip(ARMS, record["edits"]):
            entry = edit["entry_vaddr"]
            if pie:
                # bal uses a signed, PC-relative offset and preserves the delay.
                assert final.read_word(arm) == 0x04110000 | (((entry - arm - 4) // 4) & 0xFFFF)
            else:
                assert final.read_word(arm) == encode_jal(arm, entry)
            assert final.read_word(arm + 4) == HOISTED[(arm - LOAD) // 4 + 1]
    verdict = verify_final_elf_preservation(
        baseline_binary=target, candidate_binary=result["candidate"],
        patch_record=record, expected_sites=ARMS)
    assert verdict.passed, verdict.violations
