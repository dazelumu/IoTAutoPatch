"""MIPS32 register and memory effects for checking split call replay order."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class InstructionEffects:
    """GPR and memory accesses, with unknown set for unmodeled dependencies."""

    reads: frozenset[int]
    writes: frozenset[int]
    reads_mem: bool
    writes_mem: bool
    unknown: bool = False


_EMPTY: frozenset[int] = frozenset()
_NOP = InstructionEffects(_EMPTY, _EMPTY, False, False)
_UNKNOWN = InstructionEffects(_EMPTY, _EMPTY, False, False, unknown=True)
_GPR_NAMES = (
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
    "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
    "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra",
)


def _effects(
    *sources: int,
    dest: int = 0,
    reads_mem: bool = False,
    writes_mem: bool = False,
    unknown: bool = False,
) -> InstructionEffects:
    # Register zero always reads as a constant and discards writes. A load
    # into zero still accesses memory, as does a store of the constant zero.
    return InstructionEffects(
        frozenset(reg for reg in sources if reg),
        frozenset((dest,)) if dest else _EMPTY,
        reads_mem,
        writes_mem,
        unknown,
    )


def decode_mips32_effects(word: int) -> InstructionEffects:
    """Decode a host-order MIPS32 word, conservatively flagging unknown effects.

    A conditional or partial write also consumes the previous destination.
    Memory effects deliberately make no assumption about disjoint addresses.
    """
    if word == 0:
        return _NOP
    op = word >> 26
    rs = (word >> 21) & 31
    rt = (word >> 16) & 31
    rd = (word >> 11) & 31
    shamt = (word >> 6) & 31
    funct = word & 63

    if op == 0:  # SPECIAL
        if funct in (0, 2, 3):  # sll, srl, sra
            return _effects(rt, dest=rd)
        if funct in (4, 6, 7):  # sllv, srlv, srav
            return _effects(rs, rt, dest=rd)
        if funct in (10, 11):  # movz, movn
            return _effects(rs, rt, rd, dest=rd)
        if funct in (16, 18):  # mfhi, mflo depend on untracked HI/LO
            return _effects(dest=rd, unknown=True)
        if funct in (32, 33, 34, 35, 36, 37, 38, 39, 42, 43):
            return _effects(rs, rt, dest=rd)
        return _UNKNOWN

    if op == 28:  # SPECIAL2
        if funct == 2:  # mul
            return _effects(rs, rt, dest=rd)
        return _UNKNOWN

    if op == 31:  # SPECIAL3
        if funct == 0:  # ext
            return _effects(rs, dest=rt)
        if funct == 4:  # ins
            return _effects(rs, rt, dest=rt)
        if funct == 32 and shamt in (16, 24):  # seb, seh
            return _effects(rt, dest=rd)
        return _UNKNOWN

    if 8 <= op <= 14:  # addi[u], slti[u], andi, ori, xori
        return _effects(rs, dest=rt)
    if op == 15:  # lui
        return _effects(dest=rt)
    if op in (34, 38):  # lwl, lwr merge with the old register
        return _effects(rs, rt, dest=rt, reads_mem=True)
    if op in (32, 33, 35, 36, 37):  # lb, lh, lw, lbu, lhu
        return _effects(rs, dest=rt, reads_mem=True)
    if op in (40, 41, 42, 43, 46):  # sb, sh, swl, sw, swr
        return _effects(rs, rt, writes_mem=True)
    return _UNKNOWN


def _register_hazards(
    tail_reads: frozenset[int],
    tail_writes: frozenset[int],
    delay: InstructionEffects,
) -> list[str]:
    """Group conflicts by GPR so read-modify-write delays report all causes."""
    raw = tail_writes & delay.reads
    waw = tail_writes & delay.writes
    war = tail_reads & delay.writes
    hazards = []
    for reg in sorted(raw | waw | war):
        kinds = []
        if reg in raw:
            kinds.append("RAW")
        if reg in waw:
            kinds.append("WAW")
        if reg in war:
            kinds.append("WAR")
        hazards.append(f"{'+'.join(kinds)} on ${_GPR_NAMES[reg]} (reg {reg})")
    return hazards


def split_replay_delay_hazard(
    tail_words: Sequence[int], delay_word: int,
) -> str | None:
    """Explain dependencies broken by moving the delay before the entire tail.

    RAW, WAW and WAR describe the original order, tail then delay. The tail
    retains its internal order, so only dependencies across that boundary
    matter. An empty tail moves nothing, even for an unmodeled delay.
    """
    if not tail_words:
        return None
    delay = decode_mips32_effects(delay_word)
    tail = [decode_mips32_effects(word) for word in tail_words]
    if delay.unknown or any(effect.unknown for effect in tail):
        return "unmodeled_instruction_effect"

    reads = _EMPTY.union(*(effect.reads for effect in tail))
    writes = _EMPTY.union(*(effect.writes for effect in tail))
    reads_mem = any(effect.reads_mem for effect in tail)
    writes_mem = any(effect.writes_mem for effect in tail)

    hazards = _register_hazards(reads, writes, delay)
    if ((writes_mem and (delay.reads_mem or delay.writes_mem))
            or (reads_mem and delay.writes_mem)):
        hazards.append("memory_ordering_hazard")
    return ", ".join(hazards) or None
