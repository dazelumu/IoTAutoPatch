"""Minimal ARM32 (ARM-state, little-endian) instruction encoding and decoding."""
from __future__ import annotations

import struct

ARM_NOP = 0xE1A00000  # mov r0, r0
ARM_BX_LR = 0xE12FFF1E
ARM_COND_ALWAYS = 0xE
ARM_COND_UNCOND = 0xF

REGISTER_NAMES = (
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
    "r8", "r9", "r10", "r11", "r12", "sp", "lr", "pc",
)


def sign_extend(value: int, bits: int) -> int:
    """Sign-extend an unsigned ``bits``-wide integer."""
    mask = 1 << (bits - 1)
    return (value & (mask - 1)) - (value & mask)


def read_u32(data: bytes, offset: int = 0) -> int:
    """Unpack one 32-bit little-endian ARM instruction word."""
    return struct.unpack_from("<I", data, offset)[0]


def word_to_bytes(word: int) -> bytes:
    """Pack one 32-bit little-endian ARM instruction word."""
    return struct.pack("<I", word & 0xFFFFFFFF)


def arm_condition(word: int) -> int:
    """Return the 4-bit condition field of an ARM instruction word."""
    return (word >> 28) & 0xF


def is_conditional(word: int) -> bool:
    """Return True if the instruction carries a predicate other than AL/NV."""
    cond = arm_condition(word)
    return cond not in (ARM_COND_ALWAYS, ARM_COND_UNCOND)


def is_b(word: int) -> bool:
    """Return True if ``word`` is an ARM ``B{cond} imm24`` instruction."""
    return arm_condition(word) != ARM_COND_UNCOND and ((word >> 24) & 0xF) == 0xA


def is_bl(word: int) -> bool:
    """Return True if ``word`` is an ARM ``BL{cond} imm24`` instruction."""
    return arm_condition(word) != ARM_COND_UNCOND and ((word >> 24) & 0xF) == 0xB


def is_blx_imm(word: int) -> bool:
    """Return True if ``word`` is an unconditional ``BLX imm24H`` instruction."""
    return (word & 0xFE000000) == 0xFA000000


def is_blx_reg(word: int) -> int | None:
    """Return target register index if ``word`` is ``BLX Rm``, else None."""
    if arm_condition(word) != ARM_COND_UNCOND and (word & 0x0FFFFFF0) == 0x012FFF30:
        return word & 0xF
    return None


def is_bx_reg(word: int) -> int | None:
    """Return target register index if ``word`` is ``BX Rm``, else None."""
    if arm_condition(word) != ARM_COND_UNCOND and (word & 0x0FFFFFF0) == 0x012FFF10:
        return word & 0xF
    return None


def is_bx_lr(word: int) -> bool:
    """Return True if ``word`` is ``BX LR`` (conditional or unconditional)."""
    return is_bx_reg(word) == 14


def is_unconditional_branch(word: int) -> bool:
    """Return True for unconditional ``B``."""
    return (word & 0xFF000000) == 0xEA000000


def decode_branch_target(word: int, pc: int) -> int | None:
    """Decode target virtual address for ARM ``B``, ``BL``, or ``BLX imm``."""
    if is_b(word) or is_bl(word):
        imm24 = sign_extend(word & 0xFFFFFF, 24)
        return (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF
    if is_blx_imm(word):
        imm24 = sign_extend(word & 0xFFFFFF, 24)
        h_bit = (word >> 23) & 2
        return (pc + 8 + (imm24 << 2) + h_bit) & 0xFFFFFFFF
    return None


def _encode_branch_with_prefix(prefix: int, site: int, target: int) -> bytes:
    """Encode an ARM 24-bit PC-relative branch word with the given top nibble."""
    if site & 3 or target & 3:
        raise ValueError("ARM branch addresses must be 4-byte aligned")
    delta = target - (site + 8)
    if delta < -0x02000000 or delta > 0x01FFFFFC:
        raise ValueError(
            f"ARM branch target {target:#x} from {site:#x} exceeds +-32MB range"
        )
    imm24 = (delta >> 2) & 0xFFFFFF
    return word_to_bytes(prefix | imm24)


def encode_b(site: int, target: int, *, cond: int = ARM_COND_ALWAYS) -> bytes:
    """Encode unconditional or predicated ARM ``B target`` at ``site``."""
    if not 0 <= cond <= 0xE:
        raise ValueError(f"Invalid ARM branch condition: {cond:#x}")
    return _encode_branch_with_prefix((cond << 28) | 0x0A000000, site, target)


def encode_bl(site: int, target: int, *, cond: int = ARM_COND_ALWAYS) -> bytes:
    """Encode unconditional or predicated ARM ``BL target`` at ``site``."""
    if not 0 <= cond <= 0xE:
        raise ValueError(f"Invalid ARM branch condition: {cond:#x}")
    return _encode_branch_with_prefix((cond << 28) | 0x0B000000, site, target)


def encode_bl_redirect(site: dict, target: int) -> bytes:
    """Re-encode the original ARM-state BL with its predicate intact."""
    if not isinstance(site, dict) or site.get("sequence") != "direct_bl":
        raise ValueError("ARM32 redirect requires a direct_bl patch site")
    vaddr = site.get("redirect_vaddr", site.get("vaddr"))
    raw = site.get("bytes_hex", site.get("site_hex"))
    if type(vaddr) is not int or not isinstance(raw, str) or len(raw) != 8:
        raise ValueError("ARM32 redirect requires the original BL address and bytes")
    original = bytes.fromhex(raw)
    if len(original) != 4 or not is_bl(read_u32(original)):
        raise ValueError("ARM32 redirect requires an ARM BL instruction")
    return encode_bl(vaddr, target, cond=arm_condition(read_u32(original)))


def is_push_lr(word: int) -> bool:
    """Return True if ``word`` saves LR onto the descending stack (function prologue)."""
    if arm_condition(word) == ARM_COND_UNCOND:
        return False
    # STMFD sp!, {..., lr} / PUSH {..., lr}
    if (word & 0x0FFF0000) == 0x092D0000 and bool(word & (1 << 14)):
        return True
    # STR lr, [sp, #-4]!
    return (word & 0x0FFFFFFF) == 0x052DE004


def is_pop_pc(word: int) -> bool:
    """Return True if ``word`` pops PC from the stack (function epilogue)."""
    if arm_condition(word) == ARM_COND_UNCOND:
        return False
    # LDMFD sp!, {..., pc} / POP {..., pc}
    if (word & 0x0FFF0000) == 0x08BD0000 and bool(word & (1 << 15)):
        return True
    # LDR pc, [sp], #4
    return (word & 0x0FFFFFFF) == 0x049DF004


def expand_arm_imm12(imm12: int) -> int:
    """Decode a rotated ARM modified immediate constant."""
    rot = ((imm12 >> 8) & 0xF) * 2
    val = imm12 & 0xFF
    if rot == 0:
        return val
    return ((val >> rot) | (val << (32 - rot))) & 0xFFFFFFFF


def encode_arm_imm12(value: int) -> int | None:
    """Encode a 32-bit constant as ARM rotated imm12 if possible, else None."""
    value &= 0xFFFFFFFF
    for rot in range(16):
        shift = rot * 2
        candidate = ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF if shift else value
        if candidate <= 0xFF:
            return (rot << 8) | candidate
    return None


def decode_movw_movt(word: int) -> tuple[str, int, int] | None:
    """Decode ARMv6T2/ARMv7 ``MOVW`` / ``MOVT Rd, #imm16`` as ``(op, rd, imm16)``."""
    if arm_condition(word) == ARM_COND_UNCOND:
        return None
    top = word & 0x0FF00000
    if top == 0x03000000:
        op = "movw"
    elif top == 0x03400000:
        op = "movt"
    else:
        return None
    rd = (word >> 12) & 0xF
    imm16 = ((word >> 4) & 0xF000) | (word & 0xFFF)
    return op, rd, imm16


def decode_data_proc(word: int) -> dict | None:
    """Decode ARM data-processing ``mov``, ``mvn``, ``add``, ``sub`` instructions."""
    if arm_condition(word) == ARM_COND_UNCOND or ((word >> 26) & 3) != 0:
        return None
    is_imm = bool((word >> 25) & 1)
    if not is_imm and (word & 0x90) == 0x90:
        # Multiply or extra load/store extension encoding.
        return None
    if is_bx_reg(word) is not None or is_blx_reg(word) is not None:
        return None
    if not is_imm and (word & 0x0FF000F0) == 0x01200070:
        return None  # bkpt
    if is_imm and ((word >> 20) & 0x1F) in (0x10, 0x12, 0x14, 0x16):
        # MSR / MOVW / MOVT live in opcode 1000..1011 with S=0.
        return None
    opcode = (word >> 21) & 0xF
    op_map = {0x2: "sub", 0x4: "add", 0xD: "mov", 0xF: "mvn"}
    op = op_map.get(opcode)
    if op is None:
        return None
    rn = (word >> 16) & 0xF
    rd = (word >> 12) & 0xF
    if is_imm:
        return {
            "op": op,
            "rd": rd,
            "rn": rn,
            "imm": expand_arm_imm12(word & 0xFFF),
            "rm": None,
            "shift": 0,
            "cond": arm_condition(word),
        }
    # Register form (keep shift check strict to avoid misreading shifts as plain reg ops).
    rm = word & 0xF
    shift_imm5 = (word >> 7) & 0x1F
    shift_type = (word >> 5) & 3
    if (word >> 4) & 1:
        return None
    return {
        "op": op,
        "rd": rd,
        "rn": rn,
        "imm": None,
        "rm": rm,
        "shift_imm": shift_imm5,
        "shift_type": shift_type,
        "cond": arm_condition(word),
    }


def decode_ldr_str(word: int) -> dict | None:
    """Decode ARM single-register ``LDR``/``STR`` immediate or register-offset."""
    if arm_condition(word) == ARM_COND_UNCOND or ((word >> 26) & 3) != 1:
        return None
    reg_offset = bool((word >> 25) & 1)
    if reg_offset and ((word >> 4) & 1):
        # Media instructions occupy I=1 bit4=1 space.
        return None
    p_bit = bool((word >> 24) & 1)
    u_bit = bool((word >> 23) & 1)
    byte_bit = bool((word >> 22) & 1)
    w_bit = bool((word >> 21) & 1)
    load_bit = bool((word >> 20) & 1)
    rn = (word >> 16) & 0xF
    rd = (word >> 12) & 0xF
    if not reg_offset:
        raw_imm = word & 0xFFF
        offset = raw_imm if u_bit else -raw_imm
        return {
            "load": load_bit,
            "byte": byte_bit,
            "rn": rn,
            "rd": rd,
            "offset": offset,
            "rm": None,
            "pre_indexed": p_bit,
            "writeback": w_bit,
            "cond": arm_condition(word),
        }
    rm = word & 0xF
    return {
        "load": load_bit,
        "byte": byte_bit,
        "rn": rn,
        "rd": rd,
        "offset": None,
        "rm": rm,
        "u_bit": u_bit,
        "pre_indexed": p_bit,
        "writeback": w_bit,
        "cond": arm_condition(word),
    }


def decode_pc_relative_ldr(word: int, pc: int) -> tuple[int, int] | None:
    """Return ``(rd, literal_pool_vaddr)`` for ARM ``LDR Rd, [pc, #imm]``."""
    info = decode_ldr_str(word)
    if (
        info is None
        or not info["load"]
        or info["byte"]
        or info["rn"] != 15
        or info["offset"] is None
        or not info["pre_indexed"]
    ):
        return None
    return info["rd"], (pc + 8 + info["offset"]) & 0xFFFFFFFF


def decode_sp_adjust(word: int) -> int | None:
    """Return allocated stack bytes when ``word`` is ``SUB sp, sp, #imm``."""
    dp = decode_data_proc(word)
    if (
        dp is None
        or dp["op"] != "sub"
        or dp["rd"] != 13
        or dp["rn"] != 13
        or dp["imm"] is None
    ):
        return None
    return dp["imm"]


def decode_sp_buffer_ref(word: int) -> tuple[int, int] | None:
    """Return ``(rd, sp_offset)`` for ``ADD Rd, sp, #imm`` or ``MOV Rd, sp``."""
    dp = decode_data_proc(word)
    if dp is None or dp["cond"] not in (ARM_COND_ALWAYS, ARM_COND_UNCOND):
        return None
    if dp["op"] == "add" and dp["rn"] == 13 and dp["imm"] is not None:
        return dp["rd"], dp["imm"]
    if dp["op"] == "mov" and dp["rm"] == 13 and dp["shift_imm"] == 0:
        return dp["rd"], 0
    return None
