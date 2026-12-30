"""MIPS32/o32 implant primitives: object validation, trampolines, relocation.

These functions own every instruction-level MIPS detail that the
architecture-neutral implant stage (``firmware/implant.py``) needs: which
relocations a repair object may carry, how a wrapper trampoline is written,
how J/JAL and PC16 immediates are rebased at the final implant address, and
how the controller patches the wrapper's original-callee GOT load.
"""
from __future__ import annotations

import struct
from pathlib import Path

from ..errors import RepairError
from .mips32_encoding import (OPCODE_J, OPCODE_JAL, REG_GP, REG_T9,
                              encode_lw, encode_ori, is_safe_split_delay_word,
                              is_safe_split_tail_word, word_to_bytes)

MAX_CODE_BYTES = 4096


def reject_syscalls(code: bytes, byte_order: str) -> None:
    """Reject SPECIAL/SYSCALL with any embedded code in production text."""
    for word, in struct.iter_unpack(byte_order + "I", code):
        if word & 0xFC00003F == 0x0000000C:
            raise RepairError("repair_invalid", "Forbidden MIPS syscall instruction")


def validate_repair_object(object_path: Path, *, byte_order: str,
                           little_endian: bool, mode: str = "leaf",
                           original_target: int | None = None,
                           separate_trampoline: bool = False,
                           max_code_bytes: int = MAX_CODE_BYTES,
                           allow_witness_trace: bool = False) -> dict:
    """Validate a model object (leaf) or controller wrapper object.

    Leaf mode keeps the historical contract: exactly `repair_entry`, no
    undefined symbols, and only own-.text R_MIPS_26 jumps. Wrapper mode allows
    the controller-generated `repair_trampoline`, but still permits no
    undefined symbols or other external dependencies.
    """
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    # Direct-call wrappers append the gate after compiling repair_entry.
    # Standalone objects must still obey all self-contained relocation rules.
    if separate_trampoline and (mode != "wrapper" or original_target is not None):
        raise RepairError("repair_invalid", "Invalid separate trampoline contract")
    embedded_wrapper = mode == "wrapper" and not separate_trampoline
    with open(object_path, "rb") as stream:
        elf = ELFFile(stream)
        if elf.header["e_machine"] != "EM_MIPS" or elf.elfclass != 32 \
                or elf.little_endian != little_endian \
                or elf.header["e_type"] != "ET_REL":
            raise RepairError("repair_invalid",
                              "Repair object must be an ELF32 MIPS ET_REL "
                              "object matching the target byte order")
        for section in elf.iter_sections():
            if section.header["sh_flags"] & 0x2 and section.name != ".text":
                if section.name in {".data", ".bss"} \
                        and int(section.header["sh_size"]) == 0:
                    continue
                if section.header["sh_type"] in {
                        "SHT_MIPS_REGINFO", "SHT_MIPS_ABIFLAGS"}:
                    continue
                raise RepairError(
                    "repair_invalid",
                    f"Repair object has an unsupported allocated section: "
                    f"{section.name}; all executable code/data must be in .text")
        defined_functions = []
        undefined = []
        repair_entry_symbol = None
        trampoline_symbol = None
        for section in elf.iter_sections():
            if section.header["sh_type"] == "SHT_SYMTAB":
                for symbol in section.iter_symbols():
                    if symbol["st_info"]["type"] != "STT_FUNC":
                        continue
                    if symbol["st_shndx"] == "SHN_UNDEF":
                        undefined.append(symbol.name)
                    elif symbol.name:
                        defined_functions.append(symbol.name)
                        if symbol.name == "repair_entry":
                            repair_entry_symbol = symbol
                        elif symbol.name == "repair_trampoline":
                            trampoline_symbol = symbol
        if mode not in {"leaf", "wrapper"}:
            raise RepairError("repair_invalid", "Unknown repair object mode")
        expected_functions = (["repair_entry"]
                              if not embedded_wrapper else
                              ["repair_entry", "repair_trampoline"])
        if defined_functions != expected_functions:
            raise RepairError("repair_invalid",
                              f"Object must define exactly "
                              f"{', '.join(expected_functions)}, got: "
                              f"{defined_functions or 'nothing'}")
        if repair_entry_symbol is None:
            raise RepairError("repair_invalid",
                              "repair_entry symbol is missing")
        if embedded_wrapper and trampoline_symbol is None:
            raise RepairError("repair_invalid",
                              "repair_trampoline symbol is missing")
        if undefined:
            raise RepairError("repair_invalid",
                              f"Repair must be self-contained (no external refs): {undefined}")
        # Collect relocations. Allowed: R_MIPS_26 (type 4) against the
        # object's own .text (PC-region jumps) and anything in non-alloc
        # sections (.pdr debug records). All others make the implant
        # address-dependent in ways we cannot rebase.
        text = elf.get_section_by_name(".text")
        if text is None or not text.data():
            raise RepairError("repair_invalid", "Object has no .text")
        text_index = elf.get_section_index(".text")
        entry_value = int(repair_entry_symbol["st_value"])
        entry_size = int(repair_entry_symbol["st_size"])
        if repair_entry_symbol["st_shndx"] != text_index or entry_value != 0 \
                or entry_size <= 0 or entry_size % 4 or entry_size > len(text.data()):
            raise RepairError(
                "repair_invalid",
                "repair_entry must start at offset 0 in .text and be "
                "word-aligned")
        if embedded_wrapper:
            trampoline_value = int(trampoline_symbol["st_value"])
            if trampoline_symbol["st_shndx"] != text_index \
                    or trampoline_value % 4 or trampoline_value < entry_size \
                    or trampoline_value > len(text.data()):
                raise RepairError(
                    "repair_invalid",
                    "repair_trampoline must be word-aligned and inside .text")
        jumps: list[dict] = []
        branches: list[dict] = []
        external_targets: dict[int, int] = {}
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            target = elf.get_section(section.header["sh_info"])
            if target is None or not (target.header["sh_flags"] & 0x2):  # SHF_ALLOC
                continue                                  # debug section: fine
            symtab = elf.get_section(section.header["sh_link"])
            for rel in section.iter_relocations():
                symbol = symtab.get_symbol(rel["r_info_sym"])
                # pyelftools reports STT_SECTION symbols with an empty name;
                # identify the object's own .text via st_shndx instead.
                if symbol.name:
                    own_text = (symbol.name in expected_functions
                                and symbol["st_shndx"] == text_index)
                else:
                    own_text = (symbol["st_info"]["type"] == "STT_SECTION"
                                and symbol["st_shndx"] == text_index)
                if section.name == ".rel.text" and rel["r_info_type"] == 4 \
                        and own_text and target.name == ".text":
                    # J-type jump to the object's own .text: rebased at
                    # implant time (link-time .text base is 0).
                    offset = int(rel["r_offset"])
                    if offset < 0 or offset % 4 or offset + 4 > len(text.data()):
                        raise RepairError(
                            "repair_invalid",
                            "R_MIPS_26 relocation has an invalid text offset")
                    word = struct.unpack(
                        byte_order + "I",
                        text.data()[offset:offset + 4])[0]
                    if word >> 26 not in (2, 3):
                        raise RepairError(
                            "repair_invalid",
                            "R_MIPS_26 relocation is not attached to J/JAL")
                    encoded_target = (word & 0x03FFFFFF) << 2
                    section_symbol = own_text and not symbol.name
                    if (original_target is not None
                            and embedded_wrapper
                            and offset >= trampoline_value
                            and (encoded_target == original_target
                                 or section_symbol)):
                        external_targets[offset] = original_target
                    else:
                        jumps.append({"offset": offset})
                    continue
                if (section.name == ".rel.text"
                        and rel["r_info_type"] == 10 and own_text
                        and target.name == ".text"):
                    offset = int(rel["r_offset"])
                    if (offset < 0 or offset % 4
                            or offset + 4 > len(text.data())):
                        raise RepairError(
                            "repair_invalid",
                            "R_MIPS_PC16 relocation has an invalid text offset")
                    word = struct.unpack(
                        byte_order + "I",
                        text.data()[offset:offset + 4])[0]
                    if (word & 0xFFFF0000) != 0x04110000:
                        raise RepairError(
                            "repair_invalid",
                            "R_MIPS_PC16 relocation is not attached to B/BAL")
                    branches.append({
                        "offset": offset,
                        "target": int(symbol["st_value"]),
                    })
                    continue
                raise RepairError("repair_invalid",
                                  f"Object has an unsupported relocation "
                                  f"(type {rel['r_info_type']} against "
                                  f"'{symbol.name}' in {target.name}); "
                                  "leaf code must be position-independent")
        code = text.data()
        if allow_witness_trace is True and max_code_bytes == MAX_CODE_BYTES:
            max_code_bytes = 8192
        if len(code) > max_code_bytes:
            raise RepairError("repair_invalid",
                              f"Repair code exceeds {max_code_bytes} bytes")
        if len(code) % 4:
            raise RepairError("repair_invalid", "Repair code not word-aligned")
        if allow_witness_trace is not True:
            reject_syscalls(code, byte_order)
        if original_target is not None and embedded_wrapper:
            # Clang may emit the absolute JAL as a literal word with no
            # R_MIPS_26 relocation. Recover every controller-generated
            # trampoline JAL whose link-time target equals the original call
            # target; it must survive implant relocation verbatim.
            for offset in range(trampoline_value, len(code) - 3, 4):
                word = struct.unpack_from(
                    byte_order + "I", code, offset)[0]
                if (word >> 26 in {OPCODE_J, OPCODE_JAL}
                        and (word & 0x03FFFFFF) << 2 == original_target):
                    external_targets[offset] = original_target
    return {"code_hex": code.hex(), "size": len(code), "mode": mode,
            "function": "repair_entry", "jumps": jumps,
            "branches": branches, **({
                "entry_offset": int(repair_entry_symbol["st_value"]),
                "trampoline_offset": int(trampoline_symbol["st_value"]),
                **({"external_targets": external_targets}
                   if external_targets else {}),
            } if embedded_wrapper else {})}


def wrapper_source(source: str, replayed_gap_hex: str = "",
                   replayed_delay_hex: str = "",
                   sequence: str = "",
                   original_target: int | None = None,
                   byte_order: str = ">",
                   position_independent: bool = False,
                   redirect_vaddr: int | None = None,
                   return_vaddr: int | None = None) -> str:
    """Append the controller-generated MIPS o32 repair_trampoline to model C."""
    # BAL links to PC+8. A one-word redirect keeps the original delay
    # inline, while an early BAL must resume *after* the skipped JALR pair.
    return_skip = 0
    if original_target is None and (position_independent or sequence == "split_t9_jalr"):
        if sequence == "canonical_16_byte" and not replayed_gap_hex:
            distance = 16
        elif sequence == "split_t9_jalr" and len(replayed_gap_hex) in (0, 16):
            distance = 8 + len(replayed_gap_hex) // 2
        else:
            raise RepairError("repair_invalid", "Unsupported wrapper replay geometry")
        if (type(redirect_vaddr) is not int or redirect_vaddr % 4
                or return_vaddr != redirect_vaddr + distance):
            raise RepairError("repair_invalid", "Invalid wrapper return geometry")
        if position_independent:
            return_skip = distance - 8

    try:
        gap = bytes.fromhex(replayed_gap_hex)
        delay = bytes.fromhex(replayed_delay_hex) if return_skip else b""
    except ValueError as exc:
        raise RepairError("repair_invalid", "Invalid wrapper replay bytes") from exc
    if len(gap) % 4 or (return_skip and len(delay) != 4):
        raise RepairError("repair_invalid", "Incomplete wrapper replay instruction")
    replay_words = [word for word, in struct.iter_unpack(byte_order + "I", gap)]
    if sequence == "split_t9_jalr" and not all(
            is_safe_split_tail_word(word) for word in replay_words):
        raise RepairError("repair_invalid", "Unsafe split call replay")
    if delay:
        word = struct.unpack(byte_order + "I", delay)[0]
        if not is_safe_split_delay_word(word):
            raise RepairError("repair_invalid", "Unsafe wrapper delay slot")
        replay_words.append(word)
    replay_asm = "".join(
        f'        ".word 0x{word:08x}\\n\\t"\n'
        for word in replay_words
    )
    if original_target is not None:
        direct_call_asm = (
            f'        "j 0x{original_target:08x}\\n\\t"\n'
            '        "nop\\n\\t"\n'
        )
        state = [("$ra", 24), ("$gp", 28), ("$v0", 32), ("$v1", 36),
                 ("$a0", 40), ("$a1", 44), ("$a2", 48), ("$a3", 52)]
        # The original JAL delay slot stays inline at the call site and has
        # already executed when this trampoline is entered.  Replaying it here
        # would execute it twice.  Forward caller 5th/6th o32 stack args
        # (caller $sp+16/$sp+20 -> 72($sp)/76($sp)) into repair_entry's 16/20($sp).
        direct_trampoline_asm = (
            '        "addiu $sp, $sp, -56\\n\\t"\n'
            + "".join(f'        "sw {reg}, {off}($sp)\\n\\t"\n'
                      for reg, off in state)
            + '        "lw $t0, 72($sp)\\n\\t"\n'
              '        "lw $t1, 76($sp)\\n\\t"\n'
              '        "sw $t0, 16($sp)\\n\\t"\n'
              '        "sw $t1, 20($sp)\\n\\t"\n'
              '        "jal repair_entry\\n\\t"\n'
              '        "nop\\n\\t"\n'
              '        "move $at, $v0\\n\\t"\n'
            + "".join(f'        "lw {reg}, {off}($sp)\\n\\t"\n'
                      for reg, off in state)
            + '        "bnez $at, 1f\\n\\t"\n'
              '        "addiu $sp, $sp, 56\\n\\t"\n'  # branch delay: both exits
            + direct_call_asm
            + '        "1:\\n\\t"\n'
              '        "move $v0, $zero\\n\\t"\n'
              '        "move $v1, $zero\\n\\t"\n'
              '        "jr $ra\\n\\t"\n'
              '        "nop\\n\\t"\n'
        )
        return source + (
            "\n\n__attribute__((naked, used)) void repair_trampoline(void) {\n"
            '    __asm__ volatile(".set noreorder\\n\\t"\n' +
            direct_trampoline_asm +
            '        : :\n    );\n}\n'
        )
    original_call_asm = (
        '        "lw $t9, %[got_offset]($gp)\\n\\t"\n'
        '        "addiu $sp, $sp, 56\\n\\t"\n'
        '        "jr $t9\\n\\t"\n'
        '        "nop\\n\\t"\n'
    )
    internal_call_asm = (
        '        "bal repair_entry\\n\\t"\n        "nop\\n\\t"\n'
        if position_independent else
        '        "jal repair_entry\\n\\t"\n        "nop\\n\\t"\n'
    )
    return source + r"""

#define REPAIR_ORIGINAL_GOT_OFFSET 0

__attribute__((naked, used)) void repair_trampoline(void) {
    __asm__ volatile(
        ".set noreorder\n\t"
""" + (f'        "addiu $ra, $ra, {return_skip}\\n\\t"\n'
       if return_skip else "") + replay_asm + r"""        "addiu $sp, $sp, -56\n\t"
        "sw $ra, 24($sp)\n\t"
        "sw $gp, 28($sp)\n\t"
        "sw $v0, 32($sp)\n\t"
        "sw $v1, 36($sp)\n\t"
        "sw $a0, 40($sp)\n\t"
        "sw $a1, 44($sp)\n\t"
        "sw $a2, 48($sp)\n\t"
        "sw $a3, 52($sp)\n\t"
        "lw $t0, 72($sp)\n\t"
        "lw $t1, 76($sp)\n\t"
        "sw $t0, 16($sp)\n\t"
        "sw $t1, 20($sp)\n\t"
""" + internal_call_asm + r"""        "lw $ra, 24($sp)\n\t"
        "lw $gp, 28($sp)\n\t"
        "lw $a0, 40($sp)\n\t"
        "lw $a1, 44($sp)\n\t"
        "lw $a2, 48($sp)\n\t"
        "lw $a3, 52($sp)\n\t"
        "bnez $v0, 1f\n\t"
        "nop\n\t"
        "lw $v0, 32($sp)\n\t"
        "lw $v1, 36($sp)\n\t"
""" + original_call_asm + r"""        "1:\n\t"
        "move $v0, $zero\n\t"
        "move $v1, $zero\n\t"
        "addiu $sp, $sp, 56\n\t"
        "jr $ra\n\t"
        "nop\n\t"
        : :""" + r'[got_offset] "i"(REPAIR_ORIGINAL_GOT_OFFSET)' + r""");
}
"""


def relocate_implant(implant: bytearray, implant_vaddr: int, *,
                     byte_order: str,
                     external_targets: dict[int, int],
                     branches: list[dict],
                     jumps: list[dict]) -> None:
    """Rebase direct-original J/JAL, PC16 branches and own-text jumps in place."""
    for off, expected_target in external_targets.items():
        if off < 0 or off + 4 > len(implant):
            raise RepairError(
                "repair_invalid",
                "Direct wrapper original-target offset is invalid")
        jump_pc = implant_vaddr + off
        if ((jump_pc + 4) & 0xF0000000) != (
                expected_target & 0xF0000000):
            raise RepairError(
                "repair_invalid",
                "Direct wrapper original target crosses the 256MB "
                "JAL region")
        word = struct.unpack(
            byte_order + "I", implant[off:off + 4])[0]
        word = ((word & 0xFC000000) |
                ((expected_target >> 2) & 0x03FFFFFF))
        struct.pack_into(byte_order + "I", implant, off, word)
    # PIC wrapper calls use R_MIPS_PC16 relocations.  Resolve them at
    # final placement so ET_DYN load bias cannot invalidate them.
    for branch in branches:
        off = branch["offset"]
        word = struct.unpack_from(
            byte_order + "I", implant, off)[0]
        branch_pc = implant_vaddr + off
        target = implant_vaddr + int(branch["target"])
        delta = target - (branch_pc + 4)
        if delta % 4 or not -131068 <= delta <= 131068:
            raise RepairError(
                "repair_invalid",
                "R_MIPS_PC16 branch leaves the implant text")
        imm = (delta // 4) & 0xFFFF
        struct.pack_into(
            byte_order + "I", implant, off,
            (word & 0xFFFF0000) | imm)
    for jump in jumps:
        off = jump["offset"]
        word = struct.unpack(
            byte_order + "I", implant[off:off + 4])[0]
        imm26 = word & 0x3FFFFFF
        new_target = implant_vaddr + imm26 * 4
        if imm26 * 4 >= len(implant):
            raise RepairError(
                "repair_invalid",
                "Rebased jump target leaves the repair text")
        jump_pc = implant_vaddr + off
        if (new_target >> 28) != ((jump_pc + 4) >> 28):
            raise RepairError("repair_invalid",
                              "Rebased jump leaves the 256MB region")
        word = (word & 0xFC000000) | ((new_target >> 2) & 0x3FFFFFF)
        struct.pack_into(byte_order + "I", implant, off, word)


def original_callee_load_offset(expected_hex: str, *, byte_order: str) -> int:
    """GOT offset of the original call site's leading ``lw $t9, off($gp)``."""
    original_words = struct.unpack(
        byte_order + "I", bytes.fromhex(expected_hex[:8]))
    return original_words[0] & 0xFFFF


def patch_original_callee_load(data: bytearray, wrapper_off: int,
                               trampoline_size: int, original_lw_offset: int,
                               *, byte_order: str) -> int:
    """Rewrite the wrapper's placeholder GOT load; return its file offset."""
    # Locate the unique placeholder `lw $t9, 0($gp)` inside the
    # controller-generated trampoline. The compiler emits function order
    # and prologue words deterministically, but deriving the position is
    # safer than assuming an assembler layout.
    trampoline_bytes = data[wrapper_off:wrapper_off + trampoline_size]
    lw_word_off = trampoline_bytes.find(word_to_bytes(
        encode_lw(REG_T9, REG_GP, 0), byte_order))
    if lw_word_off < 0 or lw_word_off % 4:
        lw_word_off = trampoline_bytes.find(word_to_bytes(
            encode_ori(REG_T9, REG_T9, 0), byte_order))
        if lw_word_off >= 0 and lw_word_off % 4:
            lw_word_off = -1
    if lw_word_off < 0:
        raise RepairError("repair_invalid",
                          "Wrapper original-callee load is missing")
    lw_word_off += wrapper_off
    lw_word = struct.unpack(
        byte_order + "I",
        data[lw_word_off:lw_word_off + 4])[0]
    if lw_word not in {
            encode_lw(REG_T9, REG_GP, 0),
            encode_ori(REG_T9, REG_T9, 0)}:
        raise RepairError("repair_invalid",
                          "Wrapper original-callee load was altered unexpectedly")
    if lw_word == encode_ori(REG_T9, REG_T9, 0):
        # Some Clang releases materialize the zero immediate with
        # ORI after the preceding LUI. Patch that ORI immediate to
        # the original GOT offset.
        struct.pack_into(
            byte_order + "I", data, lw_word_off,
            encode_ori(REG_T9, REG_T9, original_lw_offset))
    data[lw_word_off:lw_word_off + 4] = word_to_bytes(
        encode_lw(REG_T9, REG_GP, original_lw_offset),
        byte_order)
    return lw_word_off
