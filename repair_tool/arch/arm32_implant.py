"""ARM32/AAPCS implant primitives: object validation, trampolines, relocation.

Mirrors ``mips32_implant.py`` for little-endian ARM32 EABI5 targets: validates
freestanding ``ET_REL`` objects, generates PIC ARM-state wrapper trampolines
preserving AAPCS arguments (``r0-r3`` plus 5th/6th stack slots), rebases
PC-relative ``B``/``BL`` relocations, and emits controller-proven patch gates.
"""
from __future__ import annotations

import struct
from pathlib import Path

from ..errors import RepairError
from .arm32_encoding import (ARM_BX_LR, arm_condition, encode_b, encode_bl,
                             is_b, is_bl, is_conditional)

MAX_CODE_BYTES = 4096

# Allowed ARM ELF relocation types inside self-contained .text implants.
_R_ARM_PC24 = 1
_R_ARM_V4BX = 40
_R_ARM_CALL = 28
_R_ARM_JUMP24 = 29
_ALLOWED_BRANCH_RELOCS = {_R_ARM_PC24, _R_ARM_CALL, _R_ARM_JUMP24}

# Controller-proven ARM-state trampoline template (56 bytes = 14 words).
# Word 6 (offset 24) is `bl repair_entry`; word 11 (offset 44) is `b original_target`.
_WRAPPER_TEMPLATE_WORDS = (
    0xE92D500F,  # push  {r0-r3, r12, lr}
    0xE24DD008,  # sub   sp, sp, #8
    0xE59DC020,  # ldr   r12, [sp, #32]   (caller [sp, #0] = arg4)
    0xE58DC000,  # str   r12, [sp, #0]
    0xE59DC024,  # ldr   r12, [sp, #36]   (caller [sp, #4] = arg5)
    0xE58DC004,  # str   r12, [sp, #4]
    0xEB000000,  # bl    repair_entry     (patched with final vaddr)
    0xE28DD008,  # add   sp, sp, #8
    0xE3500000,  # cmp   r0, #0
    0xE8BD500F,  # pop   {r0-r3, r12, lr}
    0x1A000000,  # bne   +8 (word 12: mov r0, #0)
    0xEA000000,  # b     original_target  (patched with final vaddr)
    0xE3A00000,  # mov   r0, #0
    ARM_BX_LR,   # bx    lr
)


def validate_repair_object(object_path: Path, *, mode: str = "leaf",
                           original_target: int | None = None,
                           separate_trampoline: bool = False,
                           max_code_bytes: int = MAX_CODE_BYTES,
                           allow_witness_trace: bool = False) -> dict:
    """Validate an ARM32 LE freestanding ``.o`` for leaf or wrapper implant."""
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    if mode not in {"leaf", "wrapper"}:
        raise RepairError("repair_invalid", "Unknown repair object mode")

    # Direct-call wrappers append the gate after compiling repair_entry.
    # Standalone objects must still obey all self-contained relocation rules.
    if separate_trampoline and (mode != "wrapper" or original_target is not None):
        raise RepairError("repair_invalid", "Invalid separate trampoline contract")
    embedded_wrapper = mode == "wrapper" and not separate_trampoline
    with open(object_path, "rb") as stream:
        elf = ELFFile(stream)
        if elf.header["e_machine"] != "EM_ARM" or elf.elfclass != 32 \
                or not elf.little_endian or elf.header["e_type"] != "ET_REL":
            raise RepairError(
                "repair_invalid",
                "Repair object must be an ELF32 little-endian ARM ET_REL object",
            )
        for section in elf.iter_sections():
            if section.header["sh_flags"] & 0x2 and section.name != ".text":
                if section.name in {".data", ".bss"} \
                        and int(section.header["sh_size"]) == 0:
                    continue
                if section.header["sh_type"] in {"ARM_EXIDX", "SHT_ARM_EXIDX"} \
                        or section.name.startswith(".ARM.exidx"):
                    continue
                raise RepairError(
                    "repair_invalid",
                    f"Repair object has an unsupported allocated section: "
                    f"{section.name}; all executable code/data must be in .text",
                )

        defined_functions: list[str] = []
        undefined: list[str] = []
        text_index = elf.get_section_index(".text")
        mapping = {}
        repair_entry_symbol = None
        trampoline_symbol = None
        for section in elf.iter_sections():
            if section.header["sh_type"] == "SHT_SYMTAB":
                for symbol in section.iter_symbols():
                    # ARM literal pools can contain words that resemble SVC.
                    kind = symbol.name.partition(".")[0]
                    if symbol["st_shndx"] == text_index and kind in {"$a", "$d", "$t"}:
                        offset = symbol["st_value"]
                        if (offset % 4 or kind == "$t" or offset in mapping
                                or (offset == 0 and kind == "$d")):
                            raise RepairError("repair_invalid", "Invalid ARM mapping symbol")
                        mapping[offset] = kind
                    if symbol["st_info"]["type"] != "STT_FUNC":
                        if symbol["st_shndx"] == "SHN_UNDEF" and symbol.name:
                            # Allow undefined placeholder ONLY if wrapper mode
                            # resolves it below to original_target.
                            if not (embedded_wrapper and original_target is not None
                                    and symbol.name == "__original_callee"):
                                undefined.append(symbol.name)
                        continue
                    if symbol["st_shndx"] == "SHN_UNDEF":
                        if not (embedded_wrapper and original_target is not None
                                and symbol.name == "__original_callee"):
                            undefined.append(symbol.name)
                    elif symbol.name:
                        defined_functions.append(symbol.name)
                        if symbol.name == "repair_entry":
                            repair_entry_symbol = symbol
                        elif symbol.name == "repair_trampoline":
                            trampoline_symbol = symbol

        expected_functions = (
            ["repair_entry"] if not embedded_wrapper
            else ["repair_entry", "repair_trampoline"]
        )
        if defined_functions != expected_functions:
            raise RepairError(
                "repair_invalid",
                f"Object must define exactly {', '.join(expected_functions)}, "
                f"got: {defined_functions or 'nothing'}",
            )
        if repair_entry_symbol is None:
            raise RepairError("repair_invalid", "repair_entry symbol is missing")
        if embedded_wrapper and trampoline_symbol is None:
            raise RepairError("repair_invalid", "repair_trampoline symbol is missing")
        if undefined:
            raise RepairError(
                "repair_invalid",
                f"Repair must be self-contained (no external refs): {undefined}",
            )

        text = elf.get_section_by_name(".text")
        if text is None or not text.data():
            raise RepairError("repair_invalid", "Object has no .text")
        code = text.data()
        entry_value = int(repair_entry_symbol["st_value"])
        entry_size = int(repair_entry_symbol["st_size"])
        if entry_value & 1:
            raise RepairError("repair_invalid", "Thumb repair_entry is unsupported")
        if repair_entry_symbol["st_shndx"] != text_index or entry_value != 0 \
                or entry_size <= 0 or entry_size % 4 or entry_size > len(code):
            raise RepairError(
                "repair_invalid",
                "repair_entry must start at offset 0 in .text and be word-aligned",
            )
        if embedded_wrapper:
            trampoline_value = int(trampoline_symbol["st_value"])
            if trampoline_value & 1:
                raise RepairError(
                    "repair_invalid", "Thumb repair_trampoline is unsupported")
            if trampoline_symbol["st_shndx"] != text_index \
                    or trampoline_value % 4 or trampoline_value < entry_size \
                    or trampoline_value > len(code):
                raise RepairError(
                    "repair_invalid",
                    "repair_trampoline must be word-aligned and inside .text",
                )

        branches: list[dict] = []
        external_targets: dict[int, int] = {}
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            target = elf.get_section(section.header["sh_info"])
            if target is None or not (target.header["sh_flags"] & 0x2):
                continue
            if target.header["sh_type"] in {"ARM_EXIDX", "SHT_ARM_EXIDX"} \
                    or target.name.startswith(".ARM.exidx"):
                continue
            symtab = elf.get_section(section.header["sh_link"])
            for rel in section.iter_relocations():
                rel_type = int(rel["r_info_type"])
                if rel_type == _R_ARM_V4BX and target.name == ".text":
                    continue
                symbol = symtab.get_symbol(rel["r_info_sym"])
                offset = int(rel["r_offset"])
                if section.name == ".rel.text" and rel_type in _ALLOWED_BRANCH_RELOCS \
                        and target.name == ".text":
                    if offset < 0 or offset % 4 or offset + 4 > len(code):
                        raise RepairError(
                            "repair_invalid",
                            "ARM branch relocation has an invalid text offset",
                        )
                    word = struct.unpack_from("<I", code, offset)[0]
                    if not (is_b(word) or is_bl(word)):
                        raise RepairError(
                            "repair_invalid",
                            "ARM branch relocation is not attached to B/BL",
                        )
                    if embedded_wrapper and original_target is not None \
                            and symbol.name == "__original_callee" \
                            and offset >= trampoline_value:
                        external_targets[offset] = original_target
                        continue
                    own_text = (
                        (symbol.name in expected_functions
                         and symbol["st_shndx"] == text_index)
                        if symbol.name
                        else (symbol["st_info"]["type"] == "STT_SECTION"
                              and symbol["st_shndx"] == text_index)
                    )
                    if own_text:
                        sym_val = int(symbol["st_value"])
                        if sym_val & 1:
                            raise RepairError(
                                "repair_invalid",
                                "Thumb internal target is unsupported",
                            )
                        branches.append({"offset": offset, "target": sym_val})
                        continue
                raise RepairError(
                    "repair_invalid",
                    f"Object has an unsupported relocation (type {rel_type} "
                    f"against '{symbol.name}' in {target.name}); ARM32 implants "
                    "only permit intra-text B/BL relocations",
                )

        if allow_witness_trace is True and max_code_bytes == MAX_CODE_BYTES:
            max_code_bytes = 8192
        if len(code) > max_code_bytes:
            raise RepairError(
                "repair_invalid", f"Repair code exceeds {max_code_bytes} bytes")
        if len(code) % 4:
            raise RepairError("repair_invalid", "Repair code not word-aligned")
        if allow_witness_trace is not True:
            is_code = True
            for offset in range(0, len(code), 4):
                if offset in mapping:
                    is_code = mapping[offset] == "$a"
                if is_code and (code[offset + 3] & 0x0F) == 0x0F:
                    raise RepairError("repair_invalid",
                                      "ARM repair contains forbidden SVC instruction")

    return {
        "code_hex": code.hex(),
        "size": len(code),
        "mode": mode,
        "function": "repair_entry",
        "jumps": [],
        "branches": branches,
        **({
            "entry_offset": entry_value,
            "trampoline_offset": int(trampoline_symbol["st_value"]),
            **({"external_targets": external_targets} if external_targets else {}),
        } if embedded_wrapper else {}),
    }


def wrapper_source(source: str, **geometry) -> str:
    """Append the PIC ARM-state AAPCS ``repair_trampoline`` to model C source."""
    if not geometry.get("original_target") and geometry.get("sequence") not in (
        "", "direct_bl"
    ):
        raise RepairError(
            "repair_invalid",
            f"Unsupported ARM32 call sequence for wrapper: {geometry.get('sequence')!r}",
        )
    return source + r"""

extern void __original_callee(void);

__attribute__((naked, used)) void repair_trampoline(void) {
    __asm__ volatile(
        ".arm\n\t"
        "push {r0-r3, r12, lr}\n\t"
        "sub sp, sp, #8\n\t"
        "ldr r12, [sp, #32]\n\t"
        "str r12, [sp, #0]\n\t"
        "ldr r12, [sp, #36]\n\t"
        "str r12, [sp, #4]\n\t"
        "bl repair_entry\n\t"
        "add sp, sp, #8\n\t"
        "cmp r0, #0\n\t"
        "pop {r0-r3, r12, lr}\n\t"
        "bne 1f\n\t"
        "b __original_callee\n\t"
        "1:\n\t"
        "mov r0, #0\n\t"
        "bx lr\n\t"
    );
}
"""


def relocate_implant(implant: bytearray, implant_vaddr: int, *,
                     external_targets: dict[int, int],
                     branches: list[dict],
                     jumps: list[dict]) -> None:
    """Rebase ARM32 PC-relative branches inside ``implant`` at ``implant_vaddr``."""
    del jumps  # ARM32 uses PC-relative branches only.
    for off, expected_target in external_targets.items():
        if off < 0 or off + 4 > len(implant):
            raise RepairError(
                "repair_invalid", "ARM wrapper original-target offset is invalid")
        word = struct.unpack_from("<I", implant, off)[0]
        cond = arm_condition(word)
        encoder = encode_bl if is_bl(word) else encode_b
        try:
            implant[off:off + 4] = encoder(
                implant_vaddr + off, int(expected_target), cond=cond)
        except ValueError as exc:
            raise RepairError("repair_invalid", str(exc)) from exc
    for branch in branches:
        off = int(branch["offset"])
        if off < 0 or off + 4 > len(implant):
            raise RepairError("repair_invalid", "ARM branch offset out of bounds")
        word = struct.unpack_from("<I", implant, off)[0]
        cond = arm_condition(word)
        target = implant_vaddr + int(branch["target"])
        # Preserve instruction class (B vs BL) and predicate while rebasing.
        encoder = encode_bl if is_bl(word) else encode_b
        try:
            # Note: link-time B/BL against a symbol already resolves at exact offset
            # when llvm/clang computes sym_val - pc_val, so rebasing relative to
            # implant_vaddr preserves exact PC-relative displacement.
            implant[off:off + 4] = encoder(implant_vaddr + off, target, cond=cond)
        except ValueError as exc:
            raise RepairError("repair_invalid", str(exc)) from exc


def build_arm_trampoline(site: dict, operation: str, implant_address: int,
                         *, entry_offset: int = 0) -> dict:
    """Emit a controller-proven ARM32 structured gate or wrapper trampoline."""
    if not isinstance(site, dict) or site.get("sequence") != "direct_bl":
        raise ValueError("ARM32 structured trampoline requires a direct_bl site")
    target = site.get("target")
    if not isinstance(target, int):
        raise ValueError("direct_bl site must contain integer original target")
    if operation == "redirect_passthrough":
        code = encode_b(implant_address, target)
        return {
            "schema": "patch-ir-v1",
            "architecture": "arm32le",
            "operation": operation,
            "site": site.get("vaddr"),
            "original_target": target,
            "implant_vaddr": implant_address,
            "code_hex": code.hex(),
            "instructions": ["b original_target"],
        }
    if operation == "wrapper_gate":
        trampoline_vaddr = implant_address + entry_offset
        entry_vaddr = implant_address
        words = list(_WRAPPER_TEMPLATE_WORDS)
        words[6] = struct.unpack("<I", encode_bl(trampoline_vaddr + 24, entry_vaddr))[0]
        words[11] = struct.unpack("<I", encode_b(trampoline_vaddr + 44, target))[0]
        code = b"".join(struct.pack("<I", w) for w in words)
        return {
            "schema": "patch-ir-v1",
            "architecture": "arm32le",
            "operation": operation,
            "site": site.get("vaddr"),
            "original_target": target,
            "entry_vaddr": entry_vaddr,
            "trampoline_vaddr": trampoline_vaddr,
            "code_hex": code.hex(),
            "instructions": [
                "push {r0-r3, r12, lr}",
                "sub sp, sp, #8",
                "ldr r12, [sp, #32]; str r12, [sp, #0]",
                "ldr r12, [sp, #36]; str r12, [sp, #4]",
                "bl repair_entry",
                "add sp, sp, #8",
                "cmp r0, #0",
                "pop {r0-r3, r12, lr}",
                "bne +8",
                "b original_target",
                "mov r0, #0",
                "bx lr",
            ],
        }
    raise ValueError(f"Unsupported ARM32 Patch IR operation: {operation!r}")


def validate_trampoline_code(code: bytes, implant_vaddr: int) -> None:
    """Prove injected ARM32 machine code is aligned and free of trap/svc words."""
    if not code or len(code) % 4 or implant_vaddr & 3:
        raise RepairError(
            "repair_invalid", "ARM32 trampoline must be non-empty and 4-byte aligned")
    for off in range(0, len(code), 4):
        word = struct.unpack_from("<I", code, off)[0]
        # Reject SVC (#imm) and BKPT (#imm) instructions in raw diagnostic payloads.
        if (not is_conditional(word) or True) and (word & 0x0F000000) == 0x0F000000:
            raise RepairError(
                "repair_invalid", "ARM32 trampoline contains forbidden SVC instruction")
        if (word & 0x0FF000F0) == 0x01200070:
            raise RepairError(
                "repair_invalid", "ARM32 trampoline contains forbidden BKPT instruction")
