"""Pure-Python AArch64 (A64) fixed-width 32-bit instruction decoders and encoders."""
from __future__ import annotations

import struct

A64_NOP = 0xD503201F
A64_RET = 0xD65F03C0

REGISTER_NAMES = tuple(f"x{i}" for i in range(31)) + ("sp",)


def sign_extend(value: int, bits: int) -> int:
    """Sign-extend a bit-width integer."""
    mask = 1 << (bits - 1)
    return (value & ((1 << bits) - 1)) - (value & mask) * 2


def is_nop(word: int) -> bool:
    """Return True when word is A64 NOP."""
    return word == A64_NOP


def is_ret(word: int) -> bool:
    """Return True when word is A64 RET (Xn)."""
    return (word & 0xFFFFFC1F) == 0xD65F0000


def is_b(word: int) -> bool:
    """Return True when word is unconditional A64 B imm26."""
    return (word >> 26) == 0b000101


def is_bl(word: int) -> bool:
    """Return True when word is A64 BL imm26."""
    return (word >> 26) == 0b100101


def is_br(word: int) -> int | None:
    """Return register index when word is BR Xn, else None."""
    if (word & 0xFFFFFC1F) == 0xD61F0000:
        return (word >> 5) & 0x1F
    return None


def is_blr(word: int) -> int | None:
    """Return register index when word is BLR Xn, else None."""
    if (word & 0xFFFFFC1F) == 0xD63F0000:
        return (word >> 5) & 0x1F
    return None


def decode_branch_target(word: int, pc: int) -> int | None:
    """Decode target virtual address for A64 B or BL imm26."""
    if is_b(word) or is_bl(word):
        imm26 = sign_extend(word & 0x03FFFFFF, 26)
        return pc + (imm26 << 2)
    return None


def decode_cond_branch_target(word: int, pc: int) -> int | None:
    """Decode PC-relative target for B.cond, CBZ/CBNZ, and TBZ/TBNZ."""
    # B.cond: 0101 0100 imm19 0 cond
    if (word & 0xFF000010) == 0x54000000:
        imm19 = sign_extend((word >> 5) & 0x7FFFF, 19)
        return pc + (imm19 << 2)
    # CBZ / CBNZ: sf 011010 op imm19 Rt
    if (word & 0x7E000000) == 0x34000000:
        imm19 = sign_extend((word >> 5) & 0x7FFFF, 19)
        return pc + (imm19 << 2)
    # TBZ / TBNZ: b5 011011 op b40 imm14 Rt
    if (word & 0x7E000000) == 0x36000000:
        imm14 = sign_extend((word >> 5) & 0x3FFF, 14)
        return pc + (imm14 << 2)
    return None


def encode_b(from_pc: int, to_pc: int) -> bytes:
    """Encode 4-byte A64 B to ``to_pc`` from ``from_pc``."""
    if from_pc & 3 or to_pc & 3:
        raise ValueError("AArch64 branch endpoints must be 4-byte aligned")
    delta_words = (to_pc - from_pc) >> 2
    if not -(1 << 25) <= delta_words < (1 << 25):
        raise ValueError(f"AArch64 B out of +/-128MiB range: {from_pc:#x} -> {to_pc:#x}")
    word = 0x14000000 | (delta_words & 0x03FFFFFF)
    return struct.pack("<I", word)


def encode_bl(from_pc: int, to_pc: int) -> bytes:
    """Encode 4-byte A64 BL to ``to_pc`` from ``from_pc``."""
    if from_pc & 3 or to_pc & 3:
        raise ValueError("AArch64 call endpoints must be 4-byte aligned")
    delta_words = (to_pc - from_pc) >> 2
    if not -(1 << 25) <= delta_words < (1 << 25):
        raise ValueError(f"AArch64 BL out of +/-128MiB range: {from_pc:#x} -> {to_pc:#x}")
    word = 0x94000000 | (delta_words & 0x03FFFFFF)
    return struct.pack("<I", word)


def decode_adrp(word: int, pc: int) -> dict | None:
    """Decode ADRP/ADR into {op, rd, page_target}."""
    # ADRP: 1 immlo(2) 10000 immhi(19) Rd(5)
    # ADR:  0 immlo(2) 10000 immhi(19) Rd(5)
    if (word & 0x1F000000) != 0x10000000:
        return None
    op = bool(word >> 31)
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    rd = word & 0x1F
    imm21 = sign_extend((immhi << 2) | immlo, 21)
    if op:
        return {"op": "adrp", "rd": rd, "target": (pc & ~0xFFF) + (imm21 << 12)}
    return {"op": "adr", "rd": rd, "target": pc + imm21}


def decode_add_sub_imm(word: int) -> dict | None:
    """Decode ADD/SUB (immediate, 32-bit or 64-bit) into {op, rd, rn, imm, is_64}."""
    # sf op S 100010 sh imm12(12) Rn(5) Rd(5)
    if (word & 0x1F000000) != 0x11000000:
        return None
    sf = bool((word >> 31) & 1)
    op = "sub" if ((word >> 30) & 1) else "add"
    sh = (word >> 22) & 0x3
    if sh > 1:
        return None
    imm12 = ((word >> 10) & 0xFFF) << (12 if sh == 1 else 0)
    rn = (word >> 5) & 0x1F
    rd = word & 0x1F
    return {"op": op, "rd": rd, "rn": rn, "imm": imm12, "is_64": sf}


def decode_movz_movk_movn(word: int) -> dict | None:
    """Decode MOVZ/MOVN/MOVK immediate instructions."""
    # sf opc(2) 100101 hw(2) imm16(16) Rd(5)
    if (word & 0x1F800000) != 0x12800000:
        return None
    sf = bool((word >> 31) & 1)
    opc = (word >> 29) & 0x3
    op = {0: "movn", 2: "movz", 3: "movk"}.get(opc)
    if op is None:
        return None
    hw = (word >> 21) & 0x3
    imm16 = (word >> 5) & 0xFFFF
    rd = word & 0x1F
    shift = hw * 16
    if not sf and shift >= 32:
        return None
    val = imm16 << shift
    if op == "movn":
        mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
        val = (~val) & mask
    return {"op": op, "rd": rd, "imm16": imm16, "shift": shift, "value": val, "is_64": sf}


def decode_mov_reg(word: int) -> dict | None:
    """Decode register-to-register MOV (ORR Xd, XZR, Xm) alias."""
    # 64-bit ORR shifted-reg with shift=0, N=0, imm6=0, Rn=31
    if (word & 0x7FE0FFE0) == 0x2A0003E0:
        sf = bool((word >> 31) & 1)
        rm = (word >> 16) & 0x1F
        rd = word & 0x1F
        return {"rd": rd, "rm": rm, "is_64": sf}
    return None


def decode_ldr_str_uimm(word: int) -> dict | None:
    """Decode unsigned-offset 32-bit/64-bit LDR/STR [Xn, #imm]."""
    # size(2) 111 0 01 opc(2) imm12(12) Rn(5) Rt(5)
    if (word & 0x3B000000) != 0x39000000:
        return None
    size = (word >> 30) & 0x3
    opc = (word >> 22) & 0x3
    if size not in (2, 3) or opc not in (0, 1):
        # Also allow 8-bit/16-bit unsigned loads/stores with scale = size
        if opc not in (0, 1):
            return None
    imm12 = (word >> 10) & 0xFFF
    rn = (word >> 5) & 0x1F
    rt = word & 0x1F
    return {
        "load": opc == 1,
        "rt": rt,
        "rn": rn,
        "offset": imm12 << size,
        "bytes": 1 << size,
    }


def decode_stp_ldp(word: int) -> dict | None:
    """Decode 32-bit/64-bit STP/LDP (signed-offset, pre-index, post-index)."""
    # opc(2) 101 0 mode(3) L(1) imm7(7) Rt2(5) Rn(5) Rt(5)
    if (word & 0x3A000000) != 0x28000000:
        return None
    opc = (word >> 30) & 0x3
    mode = (word >> 23) & 0x7  # 1=post, 2=offset, 3=pre
    if opc not in (0, 2) or mode not in (1, 2, 3):
        return None
    is_load = bool((word >> 22) & 1)
    scale = 3 if opc == 2 else 2
    imm7 = sign_extend((word >> 15) & 0x7F, 7)
    rt2 = (word >> 10) & 0x1F
    rn = (word >> 5) & 0x1F
    rt = word & 0x1F
    return {
        "load": is_load,
        "mode": {1: "post", 2: "offset", 3: "pre"}[mode],
        "rt": rt,
        "rt2": rt2,
        "rn": rn,
        "offset": imm7 << scale,
    }


def decode_sp_adjust(word: int) -> int | None:
    """Return positive frame bytes allocated on SP (SUB SP, SP, #N or pre-index STP SP)."""
    add_sub = decode_add_sub_imm(word)
    if add_sub is not None and add_sub["is_64"] and add_sub["rd"] == 31 and add_sub["rn"] == 31:
        if add_sub["op"] == "sub":
            return int(add_sub["imm"])
    pair = decode_stp_ldp(word)
    if pair is not None and not pair["load"] and pair["mode"] == "pre" and pair["rn"] == 31 and pair["offset"] < 0:
        return -int(pair["offset"])
    return None


def decode_sp_buffer_ref(word: int) -> tuple[int, int] | None:
    """Return (rd, sp_offset) when word computes SP+imm into Xd (not SP)."""
    add_sub = decode_add_sub_imm(word)
    if add_sub is not None and add_sub["is_64"] and add_sub["op"] == "add":
        if add_sub["rn"] == 31 and add_sub["rd"] != 31:
            return add_sub["rd"], int(add_sub["imm"])
    return None
