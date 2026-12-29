"""PR-Q1 split-call ordering, including final ELF verification in both byte orders."""
import shutil
import struct
import subprocess

import pytest

from repair_tool.arch import mips32
from repair_tool.arch.mips32_effects import (
    InstructionEffects, decode_mips32_effects, split_replay_delay_hazard,
)
from repair_tool.arch.mips32_encoding import (
    encode_addiu, encode_beq, encode_jal, encode_lui, encode_lw, encode_or, encode_sw,
)
from repair_tool.arch.registry import backend_for_target_bytes
from repair_tool.errors import RepairError
from repair_tool.firmware.implant import CLANG, build_candidate
from repair_tool.firmware.local_preservation import verify_final_elf_preservation
from test_pr1_arch_implant_p0 import BASE, CANONICAL, DIRECT, SPLIT, _edit, _elf

JALR = SPLIT + 12
LUI = 0x3C050045            # lui $a1,0x45
MOVE = 0x00403025           # move $a2,$v0
ARG = 0x27A40020            # addiu $a0,$sp,0x20
DELAY = 0x24A58034          # addiu $a1,$a1,-0x7fcc
CALL = 0x0320F809           # jalr $t9
HAZARD = "RAW+WAW on $a1 (reg 5)"


def _r(funct, *, op=0, rs=4, rt=5, rd=6, shamt=0):
    return op << 26 | rs << 21 | rt << 16 | rd << 11 | shamt << 6 | funct


def _effects(reads=(), writes=(), *, load=False, store=False, unknown=False):
    return InstructionEffects(frozenset(reads), frozenset(writes), load, store, unknown)


@pytest.mark.parametrize("funct", [0, 2, 3])
def test_immediate_shifts(funct):
    assert decode_mips32_effects(_r(funct, rs=0, shamt=4)) == _effects([5], [6])


@pytest.mark.parametrize("funct", [4, 6, 7, 32, 33, 34, 35, 36, 37, 38, 39, 42, 43])
def test_variable_shifts_and_register_alu(funct):
    assert decode_mips32_effects(_r(funct)) == _effects([4, 5], [6])


@pytest.mark.parametrize("word,expected", [
    (0, _effects()),
    (MOVE, _effects([2], [6])),
    (LUI, _effects([], [5])),
    (DELAY, _effects([5], [5])),
    (_r(10), _effects([4, 5, 6], [6])),
    (_r(11), _effects([4, 5, 6], [6])),
    (_r(16, rs=0, rt=0), _effects([], [6], unknown=True)),
    (_r(18, rs=0, rt=0), _effects([], [6], unknown=True)),
    (_r(2, op=28), _effects([4, 5], [6])),
    (_r(0, op=31), _effects([4], [5])),
    (_r(4, op=31), _effects([4, 5], [5])),
    (_r(32, op=31, rs=0, shamt=16), _effects([5], [6])),
    (_r(32, op=31, rs=0, shamt=24), _effects([5], [6])),
    (encode_lw(0, 0, 0), _effects(load=True)),
    (encode_sw(0, 0, 0), _effects(store=True)),
    (encode_or(0, 0, 6), _effects([6])),
])
def test_special_and_zero_effects(word, expected):
    assert decode_mips32_effects(word) == expected


@pytest.mark.parametrize("op", [*range(8, 15), *range(32, 39), 40, 41, 42, 43, 46])
def test_immediate_and_memory_effects(op):
    word = op << 26 | 4 << 21 | 5 << 16 | 0xFFFF
    if op >= 40:
        expected = _effects([4, 5], store=True)
    elif op >= 32:
        expected = _effects([4, 5] if op in (34, 38) else [4], [5], load=True)
    else:
        expected = _effects([4], [5])
    assert decode_mips32_effects(word) == expected


@pytest.mark.parametrize("word", [
    CALL, 8, 12, 13, 24, 26, 52, _r(0, op=28), _r(2, op=31),
    _r(32, op=31, shamt=2), 2 << 26, 4 << 26, 17 << 26, 48 << 26, 56 << 26,
])
def test_unknown_blocks_only_moved_instructions(word):
    assert decode_mips32_effects(word) == _effects(unknown=True)
    assert split_replay_delay_hazard([], word) is None
    assert split_replay_delay_hazard([0], word) == "unmodeled_instruction_effect"
    assert split_replay_delay_hazard([LUI, word], DELAY) == "unmodeled_instruction_effect"


@pytest.mark.parametrize("tail,delay,expected", [
    ([LUI, ARG], DELAY, HAZARD),
    ([0, LUI], encode_or(6, 5, 0), "RAW on $a1 (reg 5)"),
    ([LUI], encode_lui(5, 12), "WAW on $a1 (reg 5)"),
    ([encode_or(6, 5, 0)], LUI, "WAR on $a1 (reg 5)"),
    ([encode_or(16, 4, 0)], encode_or(5, 16, 0), "RAW on $s0 (reg 16)"),
    ([_r(10)], encode_lui(6, 1), "WAW+WAR on $a2 (reg 6)"),
    ([LUI], _r(4, op=31), HAZARD),
    ([LUI], 34 << 26 | 5 << 16, HAZARD),
    ([encode_or(5, 6, 0)], encode_or(6, 5, 0), "RAW on $a1 (reg 5), WAR on $a2 (reg 6)"),
    ([_r(16, rs=0, rt=0)], 0, "unmodeled_instruction_effect"),
    ([MOVE, ARG], DELAY, None),
    ([encode_lui(0, 2)], encode_addiu(4, 0, 1), None),
    ([LUI, DELAY], ARG, None),  # Tail-internal dependencies retain their order.
    ([0, 0], 0, None),
])
def test_register_hazards(tail, delay, expected):
    assert split_replay_delay_hazard(tail, delay) == expected


@pytest.mark.parametrize("tail_op,delay_op", [
    (encode_sw, encode_lw), (encode_lw, encode_sw),
    (encode_sw, encode_sw), (encode_lw, encode_lw),
])
def test_memory_order_across_disjoint_registers(tail_op, delay_op):
    hazard = split_replay_delay_hazard([tail_op(4, 8, 0), 0], delay_op(5, 9, 16))
    if tail_op is delay_op is encode_lw:
        assert hazard is None
    else:
        assert hazard == "memory_ordering_hazard"


@pytest.fixture(params=["<", ">"], ids=["mips32le", "mips32be"])
def order(request):
    return request.param


def _target(tmp_path, order, first=LUI, *, pic=False, delay=DELAY):
    data = _elf(order, pic=pic)
    struct.pack_into(order + "4I", data, SPLIT - BASE + 4, first, ARG, CALL, delay)
    path = tmp_path / "input"
    path.write_bytes(data)
    return path


def _build(path, order, mode):
    edit = _edit(path.read_bytes(), SPLIT, 20, mode)
    code = {SPLIT: struct.pack(order + "2I", 0x03E00008, 0).hex()} if mode == "leaf" else None
    return build_candidate(path, [edit], path.parent / "out", code_hex_by_site=code)


def _verify(path, built):
    return verify_final_elf_preservation(
        baseline_binary=path, candidate_binary=built["candidate"],
        patch_record=built["record"], expected_sites=[SPLIT])


@pytest.mark.parametrize("site,pic", [(SPLIT, False), (SPLIT, True), (CANONICAL, True)])
def test_leaf_cannot_discard_required_replay(tmp_path, order, site, pic):
    path = _target(tmp_path, order, MOVE, pic=pic)
    edit = _edit(path.read_bytes(), site, 20 if site == SPLIT else 16)
    code = {site: struct.pack(order + "2I", 0x03E00008, 0).hex()}
    with pytest.raises(RepairError, match="Leaf mode cannot drop replayed instructions") as exc:
        build_candidate(path, [edit], tmp_path / "out", code_hex_by_site=code)
    assert exc.value.status == "repair_invalid"

    # Raw injection at an indirect site places the supplied bytes at entry.
    # Recreate a legacy leaf record with replay metadata omitted.
    built = build_candidate(path, [dict(edit, mode="wrapper")], tmp_path / "legacy",
                            code_hex_by_site=code)
    record = built["record"]
    for key in ("edits", "implants", "artifacts"):
        row, = record[key]
        row["mode"] = "leaf"
        row.pop("replayed_gap_hex", None)
        row.pop("replayed_delay_hex", None)
    verdict = verify_final_elf_preservation(
        baseline_binary=path, candidate_binary=built["candidate"], patch_record=record)
    assert verdict.fail_tag == "FAIL_LOCAL_EQUIV"
    assert "Leaf mode cannot drop replayed instructions" in str(verdict.violations)


@pytest.mark.parametrize("site,pic,mode", [
    (CANONICAL, True, "wrapper"), (CANONICAL, False, "leaf"), (DIRECT, False, "leaf"),
])
def test_compiled_modes_preserve_call_site(tmp_path, order, mips_clang, site, pic, mode):
    path = _target(tmp_path, order, pic=pic)
    edit = _edit(path.read_bytes(), site, 16 if site == CANONICAL else 8, mode)
    built = build_candidate(path, [edit], tmp_path / "out")
    verdict = verify_final_elf_preservation(
        baseline_binary=path, candidate_binary=built["candidate"], patch_record=built["record"])
    assert verdict.passed, verdict.violations


def test_inline_dependency_falls_back_and_preserves_elf(tmp_path, order):
    path = _target(tmp_path, order)
    with mips32.ElfAnalysis(path, byte_order=order) as view:
        site, = view.indirect_calls("beta")
        assert site == view.indirect_call_at(SPLIT)
        assert site["redirectable"] and site["redirect_vaddr"] == JALR
        assert site["redirect_span"] == 4
        assert site["replayed_gap_hex"] == site["replayed_delay_hex"] == ""
        assert site["preserved_delay_hex"] == struct.pack(order + "I", DELAY).hex()
        # Registration must recompute the plan even with stale scan evidence.
        site.update(redirect_span=12, redirect_vaddr=JALR - 8, position_independent=True)
        assert view.indirect_call_at(SPLIT)["redirect_span"] == 4

    built = _build(path, order, "leaf")
    edit, = built["record"]["edits"]
    assert (edit["redirect_vaddr"], edit["redirect_span"]) == (JALR, 4)
    with mips32.ElfAnalysis(built["candidate"], byte_order=order) as final:
        assert final.bytes_at(JALR - 8, 16) == struct.pack(
            order + "4I", LUI, ARG, encode_jal(JALR, edit["entry_vaddr"]), DELAY)
    verdict = _verify(path, built)
    assert verdict.passed, verdict.violations
    edit["replayed_gap_hex"] = struct.pack(order + "2I", LUI, ARG).hex()
    verdict = _verify(path, built)
    assert verdict.fail_tag == "FAIL_LOCAL_EQUIV"
    assert any(HAZARD in problem for problem in verdict.violations)


@pytest.mark.parametrize("first,delay", [
    (encode_sw(6, 8, 0), encode_lw(5, 9, 0)),
    (_r(18, rs=0, rt=0), DELAY),
    (MOVE, _r(16, rs=0, rt=0)),
])
def test_memory_and_unknown_fallback(tmp_path, order, first, delay):
    path = _target(tmp_path, order, first, delay=delay)
    with mips32.ElfAnalysis(path, byte_order=order) as view:
        site, = view.indirect_calls("beta")
        assert site == view.indirect_call_at(SPLIT)
        assert site["redirect_span"] == 4


@pytest.mark.parametrize("shared", [False, True])
def test_blocked_fallback_reports_hazard(tmp_path, order, shared, monkeypatch):
    path = _target(tmp_path, order)
    if shared:
        # Reach the tail via an unconditional branch after the GOT load.
        data = bytearray(path.read_bytes())
        struct.pack_into(order + "6I", data, SPLIT - BASE + 4,
                         encode_beq(0, 0, 1), 0, LUI, ARG, CALL, DELAY)
        path.write_bytes(data)
    with mips32.ElfAnalysis(path, byte_order=order) as view:
        monkeypatch.setattr(view, "_one_word_redirect_blocker", lambda *_: {"kind": "blocked"})
        site, = view.indirect_calls("beta")
        assert not site["redirectable"]
        assert site["redirect_blocker"]["hazard"] == HAZARD
        assert site["redirect_blocker"]["one_word_blocker"]["kind"] == "blocked"
        with pytest.raises(ValueError, match=r"RAW\+WAW on \$a1"):
            view.indirect_call_at(site["vaddr"])


def test_independent_abi_check_rejects_reordered_tail(tmp_path, order):
    path = _target(tmp_path, order)
    backend = backend_for_target_bytes(path.read_bytes())
    with backend.analyze_elf(path) as view:
        site = view.indirect_call_at(SPLIT)
        gap = view.bytes_at(JALR - 8, 8)
    site.update(redirect_vaddr=JALR - 8, redirect_span=12, replayed_gap_hex=gap.hex())
    with pytest.raises(ValueError, match=r"RAW\+WAW on \$a1"):
        backend.validate_wrapper_abi(gap + bytes(136), BASE + 0x300, BASE + 0x2F0, site)
    # A fabricated replay flag cannot turn an absolute JALR into a PIC BAL.
    site["replayed_delay_hex"] = site["preserved_delay_hex"]
    with pytest.raises(ValueError, match="original delay slot"):
        backend.validate_wrapper_abi(gap + bytes(140), BASE + 0x300, BASE + 0x2F0, site)


@pytest.fixture(scope="module")
def mips_clang():
    if not shutil.which(CLANG) or "mips" not in subprocess.run(
            [CLANG, "-print-targets"], capture_output=True, text=True).stdout:
        pytest.skip("compiled wrapper needs a MIPS-enabled clang")


@pytest.mark.parametrize("first,pic", [(MOVE, False), (LUI, True)])
def test_safe_split_remains_replayable(tmp_path, order, first, pic):
    path = _target(tmp_path, order, first, pic=pic)
    with mips32.ElfAnalysis(path, byte_order=order) as view:
        site, = view.indirect_calls("beta")
        assert site == view.indirect_call_at(SPLIT)
        assert site["redirect_span"] == 12
        assert site["redirect_vaddr"] == JALR - 8
        assert site["replayed_gap_hex"] == struct.pack(order + "2I", first, ARG).hex()
        assert site["replayed_delay_hex"] == (site["delay_slot_hex"] if pic else "")


@pytest.mark.parametrize("first,pic,width", [(LUI, False, 4), (MOVE, False, 12), (LUI, True, 12)])
def test_compiled_wrapper_order_and_preservation(tmp_path, order, mips_clang, first, pic, width):
    path = _target(tmp_path, order, first, pic=pic)
    built = _build(path, order, "wrapper")
    edit, = built["record"]["edits"]
    entry = edit["entry_vaddr"]
    assert edit["redirect_span"] == width
    with mips32.ElfAnalysis(built["candidate"], byte_order=order) as final:
        assert final.read_word(JALR + 4) == DELAY
        if pic:
            bal = 0x04110000 | (((entry - (JALR - 4)) // 4) & 0xFFFF)
            assert final.bytes_at(JALR - 8, 12) == struct.pack(order + "3I", bal, 0, 0)
            assert final.bytes_at(entry, 16) == struct.pack(order + "4I", 0x27FF0008, LUI, ARG, DELAY)
        elif width == 12:
            assert final.bytes_at(entry, 8) == struct.pack(order + "2I", MOVE, ARG)
        else:
            assert final.bytes_at(JALR - 8, 16) == struct.pack(
                order + "4I", LUI, ARG, encode_jal(JALR, entry), DELAY)
    verdict = _verify(path, built)
    assert verdict.passed, verdict.violations


def test_check3_rejects_legacy_unsafe_wrapper_even_if_planner_accepts(
        tmp_path, order, mips_clang, monkeypatch):
    path = _target(tmp_path, order)
    # Reproduce a formerly accepted ELF with consistent redirect, object,
    # record and digests. Keep the defective planner in place during Check 3.
    monkeypatch.setattr(mips32, "split_replay_delay_hazard", lambda *_: None)
    built = _build(path, order, "wrapper")
    edit, = built["record"]["edits"]
    assert edit["redirect_span"] == 12 and not edit["replayed_delay_hex"]
    verdict = _verify(path, built)
    assert not verdict.passed and verdict.fail_tag == "FAIL_LOCAL_EQUIV"
    assert any(HAZARD in problem for problem in verdict.violations), verdict.violations
