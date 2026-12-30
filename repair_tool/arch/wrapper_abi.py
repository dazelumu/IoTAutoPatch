"""Decode the two-exit wrapper contracts independently of the gate emitters."""
from __future__ import annotations

import struct

from .arm32_encoding import ARM_BX_LR, decode_branch_target
from .mips32_effects import split_replay_delay_hazard
from .platforms import EF_MIPS_ARCH_1, EF_MIPS_ARCH_MASK


def check_arm_wrapper(tail: bytes, entry: int, repair: int, site: dict) -> None:
    """Check ARM-state argument forwarding, predicates and both branch destinations."""
    if len(tail) != 56:
        raise ValueError("ARM wrapper must contain 14 instructions")
    words = struct.unpack("<14I", tail)
    if words[0] != 0xE92D500F or words[9] != 0xE8BD500F:
        raise ValueError("ARM push/pop must preserve r0-r3, r12 and lr")
    if words[1] != 0xE24DD008 or words[7] != 0xE28DD008:
        raise ValueError("ARM unbalanced stack argument frame")
    if words[2:6] != (0xE59DC020, 0xE58DC000, 0xE59DC024, 0xE58DC004):
        raise ValueError("ARM stack arguments five and six not forwarded")
    for index, opcode, target in ((6, 0xEB, repair), (10, 0x1A, entry + 48),
                                  (11, 0xEA, site["target"])):
        word = words[index]
        pc = entry + 4 * index
        if word >> 24 != opcode or decode_branch_target(word, pc) != target:
            raise ValueError(f"ARM branch at {pc:#x} must use opcode {opcode:#x} to {target:#x}")
    if words[8] != 0xE3500000 or words[12:] != (0xE3A00000, ARM_BX_LR):
        raise ValueError("ARM rejection must test r0, clear r0 and bx lr")


def _offset(word):
    return (word & 0x7fff) - (word & 0x8000)


def _stack_slots(words, opcode, frame):
    slots = {}
    for word in words:
        register = (word >> 16) & 31
        offset = _offset(word)
        if word >> 26 != opcode or (word >> 21) & 31 != 29:
            raise ValueError("MIPS expected stack register save/restore")
        if 0 <= offset < 16:
            raise ValueError("MIPS saved state aliases o32 argument home slots")
        if offset < 24 or offset >= frame or offset % 4 or offset in slots.values():
            raise ValueError("MIPS invalid or aliased stack save offset")
        slots[register] = offset
    return slots


def _jump_destination(word, pc):
    return ((pc + 4) & 0xf0000000) | ((word & 0x03ffffff) << 2)


def _clears(word, reg):
    # or/addu rd,zero,zero and addiu rt,zero,0.
    return word in ((reg << 11) | 0x25, (reg << 11) | 0x21, 0x24000000 | (reg << 16))


def check_mips_replay(site: dict, order: str) -> bytes:
    """Verify the split replay order independently of redirect selection."""
    gap = bytes.fromhex(site.get("replayed_gap_hex", ""))
    delay = bytes.fromhex(site.get("replayed_delay_hex", ""))
    if not gap:
        return delay
    preserved = bytes.fromhex(site.get("preserved_delay_hex", ""))
    if len(gap) % 4 or len(preserved) != 4:
        raise ValueError("MIPS incomplete split replay or preserved delay")
    if not delay:
        words = struct.unpack(f"{order}{len(gap) // 4}I", gap)
        inline, = struct.unpack(order + "I", preserved)
        hazard = split_replay_delay_hazard(words, inline)
        if hazard is not None:
            raise ValueError(f"MIPS split replay delay hazard: {hazard}")
    # Only an early BAL skips the original delay. A claimed replay must
    # neither hide an inline dependency nor duplicate the original slot.
    expected = preserved if site.get("position_independent") else b""
    if delay != expected or site.get("delay_slot_hex", preserved.hex()) != preserved.hex():
        raise ValueError("MIPS split replay disagrees with the original delay slot")
    return gap + delay


def check_mips_wrapper(
    tail: bytes, entry: int, repair: int, site: dict, order: str, *,
    e_flags: int | None = None,
) -> None:
    """Verify the direct JAL and GOT wrapper paths, including link and delay slots."""
    direct = site["sequence"] == "direct_jal"
    pic = site.get("position_independent", False)
    replay = check_mips_replay(site, order)
    if pic and site["redirect_span"] > 4:
        # BAL links to PC+8, skipping the original JALR pair.
        replay = struct.pack(order + "I", 0x27ff0008) + replay
    if not tail.startswith(replay):
        raise ValueError("MIPS displaced argument, delay or return-link replay changed")
    entry += len(replay)
    tail = tail[len(replay):]
    count = 32 if direct else 34
    if len(tail) != count * 4:
        raise ValueError("MIPS incomplete or unexpected wrapper instruction sequence")
    words = struct.unpack(f"{order}{count}I", tail)
    frame = -_offset(words[0])
    if words[0] >> 16 != 0x27bd or not 56 <= frame <= 32767 - 20 or frame % 8:
        raise ValueError("MIPS invalid addiu stack frame")
    release = 0x27bd0000 | frame
    saved = _stack_slots(words[1:9], 0x2b, frame)
    if set(saved) != {31, 28, 2, 3, 4, 5, 6, 7}:
        raise ValueError("MIPS must save ra, gp, v0-v1 and a0-a3")
    fwd_legacy = (0x8fa80000 + frame + 16, 0xafa80010, 0x8fa80000 + frame + 20, 0xafa80014)
    fwd_mips1 = (0x8fa80000 + frame + 16, 0x8fa90000 + frame + 20, 0xafa80010, 0xafa90014)
    mips1_strict = e_flags is not None and (e_flags & EF_MIPS_ARCH_MASK) == EF_MIPS_ARCH_1
    accepted = (fwd_mips1,) if mips1_strict else (fwd_mips1, fwd_legacy)
    if words[9:13] not in accepted:
        raise ValueError("MIPS stack arguments five and six not forwarded")
    call, pc = words[13], entry + 52
    if pic:
        call_ok = call >> 16 == 0x0411 and pc + 4 + 4 * _offset(call) == repair
    else:
        call_ok = call >> 26 == 3 and _jump_destination(call, pc) == repair
    if not call_ok or words[14]:
        raise ValueError("MIPS invalid repair_entry call or delay slot")

    if direct:
        # Save the decision in $at, then restore all registers. Both paths
        # release the frame in the BNE delay slot.
        if words[15] not in (0x00400825, 0x00400821):
            raise ValueError("MIPS wrapper lost repair decision")
        restores = words[16:24]
        if words[24:26] != (0x14200003, release):
            raise ValueError("MIPS invalid rejection branch or unbalanced stack")
        if (words[26] >> 26 != 2 or _jump_destination(words[26], entry + 104) != site["target"]
                or words[27]):
            raise ValueError("MIPS original tail jump or delay slot changed")
        reject = 28
    else:
        # Both paths restore ra/gp/a0-a3. Only the allow path reloads v0-v1.
        restores = words[15:21] + words[23:25]
        if {(w >> 16) & 31 for w in words[23:25]} != {2, 3}:
            raise ValueError("MIPS rejection bypasses register restoration")
        if words[21:23] != (0x14400007, 0):
            raise ValueError("MIPS invalid rejection branch or delay slot")
        got = struct.unpack_from(order + "I", bytes.fromhex(site["bytes_hex"]))[0] & 0xffff
        if words[25:29] != (0x8f990000 | got, release, 0x03200008, 0) or words[31] != release:
            raise ValueError("MIPS original GOT target or stack release changed")
        reject = 29
    if _stack_slots(restores, 0x23, frame) != saved:
        raise ValueError("MIPS asymmetric register save/restore")
    if (not _clears(words[reject], 2) or not _clears(words[reject + 1], 3)
            or words[-2:] != (0x03e00008, 0)):
        raise ValueError("MIPS rejection must clear v0/v1 before jr ra and preserve its delay slot")
