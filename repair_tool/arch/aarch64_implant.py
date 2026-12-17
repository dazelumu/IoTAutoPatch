"""AArch64/AAPCS64 implant primitives: ELF64 ET_REL validation, trampolines, relocation."""
from __future__ import annotations

import struct
from pathlib import Path

from ..errors import RepairError
from .aarch64_encoding import (
    A64_RET,
    encode_b,
    encode_bl,
    is_b,
    is_bl,
    is_ret,
)

MAX_CODE_BYTES = 2048

# Allowed AArch64 static relocations inside self-contained .text objects.
_R_AARCH64_CALL26 = 283
_R_AARCH64_JUMP26 = 282
_ALLOWED_BRANCH_RELOCS = {_R_AARCH64_CALL26, _R_AARCH64_JUMP26}

# Controller-proven AAPCS64 trampoline template (68 bytes = 17 words, verified via clang).
# Word 5 (offset 20): BL repair_entry
# Word 13 (offset 52): B original_target
_WRAPPER_TEMPLATE_WORDS = (
    0xA9BB7BFD,  # stp x29, x30, [sp, #-80]!
    0xA90107E0,  # stp x0, x1, [sp, #16]
    0xA9020FE2,  # stp x2, x3, [sp, #32]
    0xA90317E4,  # stp x4, x5, [sp, #48]
    0xA9041FE6,  # stp x6, x7, [sp, #64]
    0x94000000,  # bl repair_entry (patched)
    0x2A0003E9,  # mov w9, w0
    0xA94107E0,  # ldp x0, x1, [sp, #16]
    0xA9420FE2,  # ldp x2, x3, [sp, #32]
    0xA94317E4,  # ldp x4, x5, [sp, #48]
    0xA9441FE6,  # ldp x6, x7, [sp, #64]
    0xA8C57BFD,  # ldp x29, x30, [sp], #80
    0x35000069,  # cbnz w9, +12 (word 15)
    0x14000000,  # b original_target (patched)
    0xD503201F,  # nop
    0xD2800000,  # mov x0, #0
    A64_RET,     # ret
)


def validate_repair_object(
    object_path: Path,
    *,
    mode: str = "leaf",
    original_target: int | None = None,
    max_code_bytes: int = MAX_CODE_BYTES,
) -> dict:
    """Validate an AArch64 little-endian ELF64 freestanding ``.o`` for leaf/wrapper."""
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    if mode not in {"leaf", "wrapper"}:
        raise RepairError("repair_invalid", "Unknown repair object mode")

    with open(object_path, "rb") as stream:
        elf = ELFFile(stream)
        if (
            elf.header["e_machine"] != "EM_AARCH64"
            or elf.elfclass != 64
            or not elf.little_endian
            or elf.header["e_type"] != "ET_REL"
        ):
            raise RepairError(
                "repair_invalid",
                "Repair object must be an ELF64 little-endian AArch64 ET_REL object",
            )
        for section in elf.iter_sections():
            if section.header["sh_flags"] & 0x2 and section.name != ".text":
                if section.name in {".data", ".bss"} and int(section.header["sh_size"]) == 0:
                    continue
                if section.name.startswith((".eh_frame", ".note.")):
                    continue
                raise RepairError(
                    "repair_invalid",
                    f"Repair object has an unsupported allocated section: "
                    f"{section.name}; all executable code/data must be in .text",
                )

        defined_functions: list[str] = []
        undefined: list[str] = []
        repair_entry_symbol = None
        trampoline_symbol = None
        for section in elf.iter_sections():
            if section.header["sh_type"] == "SHT_SYMTAB":
                for symbol in section.iter_symbols():
                    if symbol["st_info"]["type"] != "STT_FUNC":
                        if symbol["st_shndx"] == "SHN_UNDEF" and symbol.name:
                            if not (
                                mode == "wrapper"
                                and original_target is not None
                                and symbol.name == "__original_callee"
                            ):
                                undefined.append(symbol.name)
                        continue
                    if symbol["st_shndx"] == "SHN_UNDEF":
                        if not (
                            mode == "wrapper"
                            and original_target is not None
                            and symbol.name == "__original_callee"
                        ):
                            undefined.append(symbol.name)
                    elif symbol.name:
                        defined_functions.append(symbol.name)
                        if symbol.name == "repair_entry":
                            repair_entry_symbol = symbol
                        elif symbol.name == "repair_trampoline":
                            trampoline_symbol = symbol

        expected_functions = (
            ["repair_entry"] if mode == "leaf" else ["repair_entry", "repair_trampoline"]
        )
        if defined_functions != expected_functions:
            raise RepairError(
                "repair_invalid",
                f"Object must define exactly {', '.join(expected_functions)}, "
                f"got: {defined_functions or 'nothing'}",
            )
        if repair_entry_symbol is None:
            raise RepairError("repair_invalid", "repair_entry symbol is missing")
        if mode == "wrapper" and trampoline_symbol is None:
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
        text_index = elf.get_section_index(".text")
        entry_value = int(repair_entry_symbol["st_value"])
        entry_size = int(repair_entry_symbol["st_size"])
        if repair_entry_symbol["st_shndx"] != text_index or entry_value != 0 or entry_size <= 0 or entry_size % 4 or entry_size > len(code):
            raise RepairError(
                "repair_invalid",
                "repair_entry must start at offset 0 in .text and be word-aligned",
            )
        trampoline_value = 0
        if mode == "wrapper":
            trampoline_value = int(trampoline_symbol["st_value"])
            if (
                trampoline_symbol["st_shndx"] != text_index
                or trampoline_value % 4
                or trampoline_value < entry_size
                or trampoline_value > len(code)
            ):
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
            if target.name.startswith((".eh_frame", ".note.")):
                continue
            symtab = elf.get_section(section.header["sh_link"])
            for rel in section.iter_relocations():
                rel_type = int(rel["r_info_type"])
                symbol = symtab.get_symbol(rel["r_info_sym"])
                offset = int(rel["r_offset"])
                addend = int(rel["r_addend"]) if "r_addend" in rel.entry else 0
                if section.name in (".rela.text", ".rel.text") and rel_type in _ALLOWED_BRANCH_RELOCS and target.name == ".text":
                    if offset < 0 or offset % 4 or offset + 4 > len(code):
                        raise RepairError("repair_invalid", "AArch64 branch relocation offset invalid")
                    word = struct.unpack_from("<I", code, offset)[0]
                    if not (is_b(word) or is_bl(word)):
                        raise RepairError("repair_invalid", "AArch64 branch relocation not attached to B/BL")
                    if (
                        mode == "wrapper"
                        and original_target is not None
                        and symbol.name == "__original_callee"
                        and offset >= trampoline_value
                    ):
                        external_targets[offset] = original_target
                        continue
                    own_text = (
                        symbol.name in expected_functions and symbol["st_shndx"] == text_index
                        if symbol.name
                        else symbol["st_info"]["type"] == "STT_SECTION" and symbol["st_shndx"] == text_index
                    )
                    if own_text:
                        sym_val = int(symbol["st_value"]) + addend
                        branches.append({"offset": offset, "target": sym_val, "type": rel_type})
                        continue
                raise RepairError(
                    "repair_invalid",
                    f"Unsupported AArch64 relocation type {rel_type} in {section.name} "
                    f"for symbol {symbol.name or '<section>'}",
                )

    if len(code) > max_code_bytes or len(code) % 4:
        raise RepairError("repair_invalid", "Repair .text exceeds code budget or alignment")
    words = [struct.unpack_from("<I", code, i)[0] for i in range(0, len(code), 4)]
    if mode == "leaf" and not any(is_ret(w) for w in words):
        raise RepairError("repair_invalid", "Repair function has no A64 RET instruction")
    validate_trampoline_code(code, 0x400000)

    return {
        "valid": True,
        "mode": mode,
        "code_bytes": len(code),
        "code_hex": code.hex(),
        "trampoline_offset": trampoline_value,
        "jumps": [],
        "branches": branches,
        "external_targets": external_targets,
    }


def wrapper_source(source: str, **kwargs) -> str:
    """Append AAPCS64 controller wrapper assembly around model ``repair_entry``."""
    del kwargs
    return source.rstrip() + """

extern int repair_entry(unsigned long, unsigned long, unsigned long,
                        unsigned long, unsigned long, unsigned long);
extern void __original_callee(void);

__attribute__((naked)) void repair_trampoline(void) {
    __asm__ volatile(
        "stp x29, x30, [sp, #-80]!\\n\\t"
        "stp x0, x1, [sp, #16]\\n\\t"
        "stp x2, x3, [sp, #32]\\n\\t"
        "stp x4, x5, [sp, #48]\\n\\t"
        "stp x6, x7, [sp, #64]\\n\\t"
        "bl repair_entry\\n\\t"
        "mov w9, w0\\n\\t"
        "ldp x0, x1, [sp, #16]\\n\\t"
        "ldp x2, x3, [sp, #32]\\n\\t"
        "ldp x4, x5, [sp, #48]\\n\\t"
        "ldp x6, x7, [sp, #64]\\n\\t"
        "ldp x29, x30, [sp], #80\\n\\t"
        "cbnz w9, 1f\\n\\t"
        "b __original_callee\\n\\t"
        "1:\\n\\t"
        "mov x0, #0\\n\\t"
        "ret\\n\\t"
    );
}
"""


def relocate_implant(
    implant: bytearray,
    implant_vaddr: int,
    *,
    external_targets: dict[int, int],
    branches: list[dict],
    jumps: list[dict],
) -> None:
    """Rebase AArch64 PC-relative B/BL relocations inside ``implant`` at ``implant_vaddr``."""
    del jumps
    for off, expected_target in external_targets.items():
        if off < 0 or off + 4 > len(implant):
            raise RepairError("repair_invalid", "AArch64 wrapper original-target offset is invalid")
        word = struct.unpack_from("<I", implant, off)[0]
        encoder = encode_bl if is_bl(word) else encode_b
        try:
            implant[off:off + 4] = encoder(implant_vaddr + off, int(expected_target))
        except ValueError as exc:
            raise RepairError("repair_invalid", str(exc)) from exc
    for branch in branches:
        off = int(branch["offset"])
        if off < 0 or off + 4 > len(implant):
            raise RepairError("repair_invalid", "AArch64 branch offset out of bounds")
        word = struct.unpack_from("<I", implant, off)[0]
        target = implant_vaddr + int(branch["target"])
        encoder = encode_bl if is_bl(word) else encode_b
        try:
            implant[off:off + 4] = encoder(implant_vaddr + off, target)
        except ValueError as exc:
            raise RepairError("repair_invalid", str(exc)) from exc


def build_aarch64_trampoline(
    site: dict, operation: str, implant_address: int, *, entry_offset: int = 0
) -> dict:
    """Emit a controller-proven AAPCS64 wrapper or passthrough trampoline."""
    if not isinstance(site, dict) or site.get("sequence") != "direct_bl":
        raise ValueError("AArch64 structured trampoline requires a direct_bl site")
    target = site.get("target")
    if not isinstance(target, int):
        raise ValueError("direct_bl site must contain integer original target")
    if operation == "redirect_passthrough":
        code = encode_b(implant_address, target)
        return {
            "schema": "patch-ir-v1",
            "architecture": "aarch64le",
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
        words[5] = struct.unpack("<I", encode_bl(trampoline_vaddr + 20, entry_vaddr))[0]
        words[13] = struct.unpack("<I", encode_b(trampoline_vaddr + 52, target))[0]
        code = b"".join(struct.pack("<I", w) for w in words)
        return {
            "schema": "patch-ir-v1",
            "architecture": "aarch64le",
            "operation": operation,
            "site": site.get("vaddr"),
            "original_target": target,
            "entry_vaddr": entry_vaddr,
            "trampoline_vaddr": trampoline_vaddr,
            "code_hex": code.hex(),
            "instructions": [
                "stp x29, x30, [sp, #-80]!",
                "stp x0..x7, [sp, #16..#64]",
                "bl repair_entry",
                "mov w9, w0",
                "ldp x0..x7; ldp x29, x30, [sp], #80",
                "cbnz w9, +12",
                "b original_target",
                "mov x0, #0",
                "ret",
            ],
        }
    raise ValueError(f"Unsupported AArch64 Patch IR operation: {operation!r}")


def validate_trampoline_code(code: bytes, implant_vaddr: int) -> None:
    """Prove injected AArch64 machine code is aligned and free of SVC/BRK/HLT traps."""
    if not code or len(code) % 4 or implant_vaddr & 3:
        raise RepairError("repair_invalid", "AArch64 trampoline must be non-empty and 4-byte aligned")
    for off in range(0, len(code), 4):
        word = struct.unpack_from("<I", code, off)[0]
        # Exception generation instructions: 1101 0100 xxx imm16 xx ll (SVC/HVC/SMC/BRK/HLT)
        if (word & 0xFF000000) == 0xD4000000:
            raise RepairError("repair_invalid", "AArch64 trampoline contains forbidden exception/trap instruction")
