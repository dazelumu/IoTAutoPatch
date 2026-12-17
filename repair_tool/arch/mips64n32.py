"""MIPS64 N32 big-endian architecture backend and ELF32 analysis."""
from __future__ import annotations

import struct
from pathlib import Path

from ..errors import RepairError
from .mips32 import ElfAnalysis, Mips32Backend
from .mips32_encoding import EF_MIPS_ABI_MASK, EF_MIPS_MICROMIPS
from .names import MIPS64N32BE, MIPS_E_FLAGS_ABI2
from .platforms import ARCHITECTURE_PLATFORMS


class Mips64N32ElfAnalysis(ElfAnalysis):
    """Static view of one ELF32 big-endian MIPS64 N32 executable or library."""

    def __init__(self, path: Path, *, byte_order: str = ">"):
        """Validate a big-endian ELF32 MIPS64 N32 binary and initialize tables."""
        self.path = Path(path)
        if byte_order != ">":
            raise ValueError("MIPS64 N32 big-endian byte order must be '>'")
        self.byte_order = byte_order
        self.word_struct = struct.Struct(">I")
        self.data = self.path.read_bytes()
        if self.data[:6] != b"\x7fELF\x01\x02":
            raise ValueError("Target ELF32 byte order does not match MIPS64 N32 BE")
        if self.data[19] != 8:
            raise ValueError("Target must be MIPS (e_machine=8)")
        e_flags = self.word_struct.unpack(self.data[36:40])[0]
        if e_flags & EF_MIPS_MICROMIPS:
            raise ValueError("Target uses microMIPS; only MIPS64 N32 BE is supported")
        if (e_flags & EF_MIPS_ABI_MASK) != 0 or not (e_flags & MIPS_E_FLAGS_ABI2):
            raise ValueError("Target ABI is not N32 (EF_MIPS_ABI2); only MIPS64 N32 is supported")
        self._init_elf_tables()


class Mips64N32BigEndianBackend(Mips32Backend):
    """Architecture backend for ELF32 big-endian MIPS64 N32 binaries."""

    abi = "n32"
    call_sequence = "lw $t9; nop; jalr $t9; delay"
    direct_call_sequence = "jal target; delay"

    def __init__(self):
        """Bind MIPS64 N32 BE platform compiler target and flags."""
        plat = ARCHITECTURE_PLATFORMS[MIPS64N32BE]
        super().__init__(
            name=MIPS64N32BE,
            endianness=plat.endianness,
            compiler_target=plat.repair_compiler_target,
            compiler_flags=plat.repair_compiler_flags,
            byte_order=plat.byte_order,
        )

    def analyze_elf(self, path: Path) -> Mips64N32ElfAnalysis:
        """Open a big-endian ELF32 MIPS64 N32 binary for static analysis."""
        return Mips64N32ElfAnalysis(path, byte_order=self.byte_order)

    def wrapper_source(self, source: str, **geometry) -> str:
        """Append the controller-generated MIPS64 N32 repair_trampoline."""
        replayed_gap_hex = geometry.get("replayed_gap_hex", "")
        replayed_delay_hex = geometry.get("replayed_delay_hex", "")
        sequence = geometry.get("sequence", "")
        original_target = geometry.get("original_target")
        position_independent = bool(geometry.get("position_independent", False))
        redirect_vaddr = geometry.get("redirect_vaddr")
        return_vaddr = geometry.get("return_vaddr")
        return_skip = 0
        if position_independent and original_target is None:
            if redirect_vaddr is None or return_vaddr is None:
                raise RepairError(
                    "repair_invalid",
                    "Position-independent wrapper lacks return geometry",
                )
            return_skip = int(return_vaddr) - (int(redirect_vaddr) + 4)
            if return_skip not in (0, 8, 12):
                raise RepairError(
                    "repair_invalid",
                    "Position-independent wrapper return geometry is unsupported",
                )
        replay_delay = (
            sequence == "canonical_16_byte"
            or (position_independent and original_target is None and return_skip > 0)
        )
        replay_hex = replayed_gap_hex + (replayed_delay_hex if replay_delay else "")
        replay_words = [
            int.from_bytes(bytes.fromhex(replay_hex[idx:idx + 8]), "big")
            for idx in range(0, len(replay_hex), 8)
        ]
        replay_asm = "".join(f'        ".word 0x{word:08x}\\n\\t"\n' for word in replay_words)
        state = [
            ("$ra", 8), ("$gp", 16), ("$v0", 24), ("$v1", 32),
            ("$a0", 40), ("$a1", 48), ("$a2", 56), ("$a3", 64),
            ("$a4", 72), ("$a5", 80),
        ]
        save_asm = "".join(f'        "sd {reg}, {off}($sp)\\n\\t"\n' for reg, off in state)
        restore_asm = "".join(f'        "ld {reg}, {off}($sp)\\n\\t"\n' for reg, off in state)
        if original_target is not None:
            direct_trampoline_asm = (
                '        "daddiu $sp, $sp, -96\\n\\t"\n'
                + save_asm
                + '        "jal repair_entry\\n\\t"\n'
                  '        "nop\\n\\t"\n'
                  '        "sd $v0, 0($sp)\\n\\t"\n'
                + restore_asm
                + '        "ld $at, 0($sp)\\n\\t"\n'
                  '        "bnez $at, 1f\\n\\t"\n'
                  '        "daddiu $sp, $sp, 96\\n\\t"\n'
                  f'        "j 0x{original_target:08x}\\n\\t"\n'
                  '        "nop\\n\\t"\n'
                  '        "1:\\n\\t"\n'
                  '        "move $v0, $zero\\n\\t"\n'
                  '        "move $v1, $zero\\n\\t"\n'
                  '        "jr $ra\\n\\t"\n'
                  '        "nop\\n\\t"\n'
            )
            return source + (
                "\n\n__attribute__((naked, used)) void repair_trampoline(void) {\n"
                '    __asm__ volatile(".set noreorder\\n\\t"\n'
                + direct_trampoline_asm
                + '        : :\n    );\n}\n'
            )
        internal_call_asm = (
            '        "bal repair_entry\\n\\t"\n        "nop\\n\\t"\n'
            if position_independent
            else '        "jal repair_entry\\n\\t"\n        "nop\\n\\t"\n'
        )
        skip_asm = (
            f'        "daddiu $ra, $ra, {return_skip}\\n\\t"\n'
            if position_independent and return_skip
            else ""
        )
        return source + (
            "\n\n#define REPAIR_ORIGINAL_GOT_OFFSET 0\n\n"
            "__attribute__((naked, used)) void repair_trampoline(void) {\n"
            '    __asm__ volatile(\n'
            + replay_asm
            + '        "daddiu $sp, $sp, -96\\n\\t"\n'
            + skip_asm
            + save_asm
            + internal_call_asm
            + '        "sd $v0, 0($sp)\\n\\t"\n'
            + restore_asm
            + '        "ld $at, 0($sp)\\n\\t"\n'
              '        "bnez $at, 1f\\n\\t"\n'
              '        "nop\\n\\t"\n'
              '        "lw $t9, %[got_offset]($gp)\\n\\t"\n'
              '        "daddiu $sp, $sp, 96\\n\\t"\n'
              '        "jr $t9\\n\\t"\n'
              '        "nop\\n\\t"\n'
              '        "1:\\n\\t"\n'
              '        "move $v0, $zero\\n\\t"\n'
              '        "move $v1, $zero\\n\\t"\n'
              '        "daddiu $sp, $sp, 96\\n\\t"\n'
              '        "jr $ra\\n\\t"\n'
              '        "nop\\n\\t"\n'
              '        : :[got_offset] "i"(REPAIR_ORIGINAL_GOT_OFFSET));\n'
              '}\n'
        )


MIPS64N32BE_BACKEND = Mips64N32BigEndianBackend()
