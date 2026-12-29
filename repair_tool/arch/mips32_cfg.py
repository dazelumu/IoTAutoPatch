"""Bounded control flow from one MIPS32 GOT load to its indirect calls."""
from __future__ import annotations

from collections.abc import Callable

from .mips32_encoding import (
    FUNCT_JALR, FUNCT_JR, NOP, OPCODE_J, OPCODE_JAL, OPCODE_SPECIAL,
    REG_GP, REG_T9, is_jalr_t9, is_move_t9_from, sign_extend16,
    writes_register, writes_t9,
)

BRANCH_OPCODES = frozenset({4, 5, 6, 7, 20, 21, 22, 23})


def _apply_step(word: int, lw_target: int, has_t9: bool) -> tuple[bool, bool]:
    """Return whether the definition survives and whether it is in $t9."""
    if word == NOP:
        return True, has_t9
    if writes_register(word, lw_target) or writes_register(word, REG_GP):
        return False, False
    if is_move_t9_from(word, lw_target):
        return True, True
    if writes_t9(word):
        return False, False
    return True, has_t9


def _unconditional(op: int, rs: int, rt: int) -> bool:
    return (op == OPCODE_J or (op in {4, 20} and rs == rt == 0)
            or (op == 1 and rs == 0 and rt in {1, 3}))


def _has_delay_slot(word: int) -> bool:
    op, rs, rt = word >> 26, (word >> 21) & 31, (word >> 16) & 31
    return (op in BRANCH_OPCODES or op in {OPCODE_J, OPCODE_JAL, 29}  # JALX
            or (op == 1 and rt in {0, 1, 2, 3, 16, 17, 18, 19})
            or (op in {16, 17, 18} and rs == 8)  # coprocessor branches
            or (op == OPCODE_SPECIAL and (word & 63) in {FUNCT_JR, FUNCT_JALR}))


def is_linear_call(read_word: Callable[[int], int | None], load: int,
                   lw_target: int, jalr: int) -> bool:
    """Recognize old load-keyed sites, including a shortcut to the same call.

    A conditional skip over argument setup can converge at the same jalr.
    Require the definition to survive the entire fall-through path too.
    """
    has_t9 = lw_target == REG_T9
    for pc in range(load + 4, jalr, 4):
        word = read_word(pc)
        if word is None:
            return False
        op, rs, rt = word >> 26, (word >> 21) & 31, (word >> 16) & 31
        if op in BRANCH_OPCODES or op == 1:
            if (not has_t9 or op not in {4, 5, 6, 7} or _unconditional(op, rs, rt)
                    or pc + 4 + (sign_extend16(word & 0xFFFF) << 2) != jalr):
                return False
            continue
        if op in {OPCODE_J, OPCODE_JAL} or (
                op == OPCODE_SPECIAL and (word & 63) in {FUNCT_JR, FUNCT_JALR}):
            return False
        ok, has_t9 = _apply_step(word, lw_target, has_t9)
        if not ok:
            return False
    return has_t9


def find_reached_jalr_sites(
    read_word: Callable[[int], int | None], lw_vaddr: int, lw_target: int,
    seg_start: int, seg_end: int, *, max_window_words: int = 64,
) -> list[tuple[int, bool]]:
    """Find the first consuming jalr on each path while the load is live."""
    start = lw_vaddr + 4
    end = min(seg_end, start + 4 * max_window_words)
    if lw_vaddr < seg_start or start >= end:
        return []
    if lw_vaddr >= seg_start + 4:
        previous = read_word(lw_vaddr - 4)
        if previous is not None and _has_delay_slot(previous):
            return []
    pending = [(start, lw_target == REG_T9)]
    visited: set[tuple[int, bool]] = set()
    reached: set[int] = set()
    while pending:
        pc, has_t9 = pending.pop()
        if (pc, has_t9) in visited:
            continue
        visited.add((pc, has_t9))
        word = read_word(pc)
        if word is None:
            continue
        if is_jalr_t9(word):
            if has_t9:
                reached.add(pc)
            continue

        op = word >> 26
        rs, rt = (word >> 21) & 31, (word >> 16) & 31
        if (op == OPCODE_JAL or (op == 1 and rt in {16, 17, 18, 19})
                or (op == OPCODE_SPECIAL and (word & 63) in {FUNCT_JR, FUNCT_JALR})):
            continue
        if op == OPCODE_J or op in BRANCH_OPCODES or (op == 1 and rt in {0, 1, 2, 3}):
            delay = read_word(pc + 4) if pc + 4 < end else None
            ok, next_t9 = ((False, False) if delay is None
                           else _apply_step(delay, lw_target, has_t9))
            if op == OPCODE_J:
                target = ((pc + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
            else:
                target = pc + 4 + (sign_extend16(word & 0xFFFF) << 2)
            if ok and start <= target < end:
                pending.append((target, next_t9))
            if not _unconditional(op, rs, rt) and pc + 8 < end:
                # Branch-likely annuls the slot on the untaken edge.
                if op in {20, 21, 22, 23} or (op == 1 and rt in {2, 3}):
                    pending.append((pc + 8, has_t9))
                elif ok:
                    pending.append((pc + 8, next_t9))
            continue

        ok, next_t9 = _apply_step(word, lw_target, has_t9)
        if ok and pc + 4 < end:
            pending.append((pc + 4, next_t9))
    return [(pc, lw_target != REG_T9) for pc in sorted(reached)]
