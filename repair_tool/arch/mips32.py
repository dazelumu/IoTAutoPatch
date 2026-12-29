"""MIPS32 (big/little-endian, o32) architecture backends and ELF analysis."""
from __future__ import annotations

import bisect
import os
import re
import struct
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_D_TAG
from elftools.elf.relocation import RelocationSection

from .mips32_cfg import BRANCH_OPCODES, find_reached_jalr_sites, is_linear_call
from .mips32_dataflow import ElfDataflowMixin
from .mips32_encoding import (
    ARGUMENT_REGISTERS,
    CALLER_SAVED_REGISTERS,
    CALL_SEQUENCE_SPAN,
    DATA_TABLE_CONTEXT_RADIUS,
    EF_MIPS_ABI_MASK,
    EF_MIPS_ABI_O32,
    EF_MIPS_MICROMIPS,
    FUNCT_ADDU,
    FUNCT_JALR,
    FUNCT_JR,
    INSTRUCTION_JR_RA,
    MAX_ALLOCATION_EXPAND_BYTES,
    MAX_BOUNDED_COPY_BYTES,
    MAX_BOUNDED_NORMALIZATION_OFFSET,
    MAX_CAPACITY_GUARD_OFFSET,
    MAX_GP_BASE_OFFSET_DISTANCE,
    MAX_INLINE_COPY_DEPTH,
    MAX_INLINE_COPY_HELPERS,
    MAX_INLINE_COPY_INSTRUCTIONS,
    MAX_LITERAL_PAIR_DISTANCE,
    MAX_REQUEST_SOURCE_CONSUMERS,
    MAX_REQUEST_SOURCE_MATCHES,
    MAX_REQUEST_SOURCE_REFERENCES,
    MAX_SPLIT_CALL_DISTANCE,
    MAX_TRAMPOLINE_BYTES,
    NOP,
    OPCODE_ADDIU,
    OPCODE_J,
    OPCODE_JAL,
    OPCODE_LUI,
    OPCODE_LW,
    OPCODE_ORI,
    OPCODE_SPECIAL,
    REG_GP,
    REG_RA,
    REG_SP,
    REG_T0,
    REG_T9,
    REG_V0,
    REG_V1,
    REQUEST_SOURCE_LITERAL_CONSUMERS,
    SPLIT_REDIRECT_SPAN,
    STORE_OPCODES,
    build_patch_trampoline,
    bytes_to_word,
    contains_request_field_literal,
    encode_addiu,
    encode_beq,
    encode_bne,
    encode_call_redirect,
    encode_j,
    encode_jal,
    encode_jalr,
    encode_jr,
    encode_lbu,
    encode_lui,
    encode_lw,
    encode_or,
    encode_ori,
    encode_sb,
    encode_sw,
    is_jalr_t9,
    is_lw_t9_from_gp,
    is_move_t9_from,
    is_safe_split_delay_word,
    is_safe_split_tail_word,
    lw_gp_target,
    request_argument_source,
    request_source_class,
    sign_extend16,
    validate_trampoline_code,
    word_to_bytes,
    writes_register,
    writes_t9,
)
from .names import (
    ARCHITECTURE_CAPABILITY_SCHEMA,
    MIPS32BE,
    MIPS32LE,
)
from .platforms import ARCHITECTURE_PLATFORMS, ArchitecturePlatform

_GOT_TAGS = {ENUM_D_TAG[name]: name for name in (
    "DT_PLTGOT", "DT_SYMTAB", "DT_STRTAB", "DT_STRSZ", "DT_SYMENT",
    "DT_MIPS_LOCAL_GOTNO", "DT_MIPS_SYMTABNO", "DT_MIPS_GOTSYM",
)}

_contains_request_field_literal = contains_request_field_literal
_is_jalr_t9 = is_jalr_t9
_is_lw_t9_from_gp = is_lw_t9_from_gp
_is_move_t9_from = is_move_t9_from
_is_safe_split_delay_word = is_safe_split_delay_word
_is_safe_split_tail_word = is_safe_split_tail_word
_lw_gp_target = lw_gp_target
_request_argument_source = request_argument_source
_request_source_class = request_source_class
_writes_register = writes_register
_writes_t9 = writes_t9
_sign_extend16 = sign_extend16


class Mips32Backend:
    """Capability and dispatch boundary for one MIPS32/o32 byte order."""

    name: str
    elf_machine = "MIPS"
    elf_class = "ELF32"
    endianness: str
    abi = "o32"
    compiler_target: str
    compiler_flags: tuple[str, ...]
    byte_order: str
    call_sequence = "lw $t9; nop; jalr $t9; delay"
    split_call_sequence = "lw $t9; replayable gaps; jalr $t9; delay"
    direct_call_sequence = "jal target; delay"
    redirect_sequence = "lui/ori/jalr/original delay"
    split_redirect_sequence = "replay tail gaps; wrapper; lui/ori/jalr at tail"
    direct_redirect_sequence = "direct JAL immediate target replacement"
    call_sequence_span = CALL_SEQUENCE_SPAN

    def __init__(self, *, name: str, endianness: str, compiler_target: str,
                 compiler_flags: tuple[str, ...], byte_order: str):
        self.name = name
        self.endianness = endianness
        self.compiler_target = compiler_target
        self.compiler_flags = compiler_flags
        self.byte_order = byte_order

    @property
    def platform(self) -> ArchitecturePlatform:
        """Emulator, toolchain and ELF identity facts for this backend."""
        return ARCHITECTURE_PLATFORMS[self.name]

    @property
    def qemu_user(self) -> str:
        """QEMU user-mode emulator executable for this architecture."""
        return self.platform.qemu_user

    def validate_repair_object(self, object_path: Path, *, mode: str = "leaf",
                               original_target: int | None = None,
                               separate_trampoline: bool = False,
                               max_code_bytes: int | None = None) -> dict:
        """Validate a compiled repair object against this backend's relocation rules."""
        from . import mips32_implant
        return mips32_implant.validate_repair_object(
            object_path, byte_order=self.byte_order,
            little_endian=self.endianness == "little", mode=mode,
            original_target=original_target,
            separate_trampoline=separate_trampoline,
            max_code_bytes=(mips32_implant.MAX_CODE_BYTES
                            if max_code_bytes is None else max_code_bytes))

    def wrapper_source(self, source: str, **geometry) -> str:
        """Append this backend's controller trampoline to model wrapper C."""
        from .mips32_implant import wrapper_source
        return wrapper_source(source, byte_order=self.byte_order, **geometry)

    def relocate_implant(self, implant: bytearray, implant_vaddr: int, *,
                         external_targets: dict[int, int],
                         branches: list[dict], jumps: list[dict]) -> None:
        """Rebase implant-relative jumps and branches at the final address."""
        from .mips32_implant import relocate_implant
        relocate_implant(implant, implant_vaddr, byte_order=self.byte_order,
                         external_targets=external_targets,
                         branches=branches, jumps=jumps)

    def patch_original_callee_load(self, data: bytearray, wrapper_off: int,
                                   trampoline_size: int,
                                   expected_hex: str) -> tuple[int, int]:
        """Point the wrapper's original-callee load at the verified GOT slot.

        Returns ``(load_file_offset, original_got_offset)``.
        """
        from .mips32_implant import (original_callee_load_offset,
                                     patch_original_callee_load)
        original = original_callee_load_offset(
            expected_hex, byte_order=self.byte_order)
        offset = patch_original_callee_load(
            data, wrapper_off, trampoline_size, original,
            byte_order=self.byte_order)
        return offset, original

    def build_patch_trampoline(self, site: dict, operation: str,
                               implant_address: int, **kwargs) -> dict:
        """Emit a controller-proven structured patch gate for a site."""
        return build_patch_trampoline(site, operation, implant_address,
                                      byte_order=self.byte_order, **kwargs)

    def validate_wrapper_abi(self, tail: bytes, entry: int, repair: int, site: dict) -> None:
        """Verify both exits of a placed wrapper against the original call site."""
        from .wrapper_abi import check_mips_wrapper
        original = site.get("got_load_hex", site["bytes_hex"])
        check_mips_wrapper(tail, entry, repair, {**site, "bytes_hex": original},
                           self.byte_order)

    def validate_trampoline_code(self, code: bytes, implant_vaddr: int) -> None:
        """Prove injected machine code satisfies the trampoline contract."""
        validate_trampoline_code(code, implant_vaddr, byte_order=self.byte_order)

    def capability_report(self) -> dict:
        """Return the ELF and build characteristics of this backend."""
        return {
            "schema": ARCHITECTURE_CAPABILITY_SCHEMA,
            "architecture": self.name,
            "elf": {
                "machine": self.elf_machine,
                "class": self.elf_class,
                "endianness": self.endianness,
                "abi": self.abi,
            },
            "repair": {
                "call_sequences": [
                    self.call_sequence,
                    self.split_call_sequence,
                    self.direct_call_sequence,
                ],
                "redirect_encoder": True,
                "redirect_sequence": self.redirect_sequence,
                "split_redirect_sequence": self.split_redirect_sequence,
                "direct_redirect_sequence": self.direct_redirect_sequence,
                "implant_region": True,
                "leaf_function_abi": True,
            },
            "compiler": {
                "target": self.compiler_target,
                "flags": list(self.compiler_flags),
            },
            "unsupported": [],
        }

    def analyze_elf(self, path: Path) -> ElfAnalysis:
        """Open a file for analysis using the configured byte order."""
        return ElfAnalysis(path, byte_order=self.byte_order)

    def register_patch_site(self, analysis: ElfAnalysis, address: int) -> dict:
        """Return the site's validated description, raising ValueError for an invalid address."""
        return analysis.indirect_call_at(address)

    def encode_redirect(self, site: dict, implant_address: int) -> bytes:
        """Encode a redirect from a registered call-site record."""
        if site.get("call_shape") == "shared_got_jalr":
            # The split encoder validates the entire load-through-delay range.
            # Keep edit evidence local to the jalr and reconstruct that range here.
            site = {**site, "vaddr": site["got_load_vaddr"],
                    "bytes_hex": site["got_load_hex"] + site["gap_hex"] + site["bytes_hex"]}
        return encode_call_redirect(site, implant_address, byte_order=self.byte_order)

    def find_implant_region(self, analysis: ElfAnalysis, size: int) -> dict:
        """Return a padding record fitting size bytes, or raise ValueError if none fits."""
        return analysis.padding_region(size)

    def compile_repair(self, source: str, workdir: Path,
                       deadline: float | None = None) -> Path:
        # Compile execution remains in the arch compiler helper; the backend
        # owns its target and flags without importing the firmware implant stage.
        """Compile repair source for this architecture in the given work directory."""
        from .compiler import compile_c_object
        return compile_c_object(
            source, workdir,
            compiler_target=self.compiler_target,
            compiler_flags=self.compiler_flags,
            deadline=deadline)


class Mips32BigEndianBackend(Mips32Backend):
    """Architecture backend for big-endian MIPS32 files."""
    def __init__(self) -> None:
        facts = ARCHITECTURE_PLATFORMS[MIPS32BE]
        super().__init__(
            name=MIPS32BE,
            endianness=facts.endianness,
            compiler_target=facts.repair_compiler_target,
            compiler_flags=facts.repair_compiler_flags,
            byte_order=facts.byte_order)


class Mips32LittleEndianBackend(Mips32Backend):
    """Architecture backend for little-endian MIPS32 files."""
    def __init__(self) -> None:
        facts = ARCHITECTURE_PLATFORMS[MIPS32LE]
        super().__init__(
            name=MIPS32LE,
            endianness=facts.endianness,
            compiler_target=facts.repair_compiler_target,
            compiler_flags=facts.repair_compiler_flags,
            byte_order=facts.byte_order)


MIPS32BE_BACKEND = Mips32BigEndianBackend()
MIPS32LE_BACKEND = Mips32LittleEndianBackend()


class ElfAnalysis(ElfDataflowMixin):
    """Static view of one byte-order-specific ELF32 MIPS executable."""

    def __init__(self, path: Path, *, byte_order: str = ">"):
        self.path = Path(path)
        if byte_order not in {">", "<"}:
            raise ValueError("MIPS32 byte order must be '>' or '<'")
        self.byte_order = byte_order
        self.word_struct = struct.Struct(byte_order + "I")
        self.data = self.path.read_bytes()
        expected_ident = b"\x7fELF\x01" + (
            b"\x02" if byte_order == ">" else b"\x01")
        if self.data[:6] != expected_ident:
            raise ValueError("Target ELF32 byte order does not match backend")
        machine = self.data[19] if byte_order == ">" else self.data[18]
        if machine != 8:
            raise ValueError("Target must be MIPS (e_machine=8)")
        e_flags = self.word_struct.unpack(self.data[36:40])[0]
        if e_flags & EF_MIPS_MICROMIPS:
            raise ValueError("Target uses microMIPS; only MIPS32 o32 is supported")
        if e_flags & EF_MIPS_ABI_MASK != EF_MIPS_ABI_O32:
            raise ValueError("Target ABI is not o32; only MIPS32 o32 is supported")
        self.elf = ELFFile(open(self.path, "rb"))     # closed in close()
        self.sections = {s.name: s for s in self.elf.iter_sections()}
        # Prefer full symbols with values; fall back to dynamic symbols.
        self.symbols = {}
        self.symbol_records: list[dict] = []
        seen_symbols: set[tuple] = set()
        for section in self.elf.iter_sections():
            if section.header["sh_type"] in ("SHT_SYMTAB", "SHT_DYNSYM"):
                for symbol in section.iter_symbols():
                    if symbol.name and symbol["st_value"]:
                        self.symbols.setdefault(symbol.name, symbol["st_value"])
                        record = {
                            "name": symbol.name,
                            "value": symbol["st_value"],
                            "size": symbol["st_size"],
                            "type": symbol["st_info"]["type"],
                            "bind": symbol["st_info"]["bind"],
                        }
                        identity = tuple(record.values())
                        if identity not in seen_symbols:
                            seen_symbols.add(identity)
                            self.symbol_records.append(record)
        self.symbol_records.sort(key=lambda item: (item["value"], item["name"]))
        self._load_segments_cache: list[dict] | None = None
        self._elf_segments_cache: list | None = None
        self._indirect_calls_cache: dict[str, list[dict]] = {}
        self._dynsym_by_value_cache: dict[int, str] | None = None
        self._relocation_got_map_cache: dict[int, str] | None = None
        self._function_starts_cache: list[int] | None = None
        self._all_indirect_calls_cache: list[dict] | None = None
        self._branch_targets_cache: set[int] | None = None
        self._branch_sources_by_target_cache: dict[int, list[int]] | None = None
        self._gp_base_offset_references_cache: dict[int, list[dict]] | None = None
        self._gp_slot_base_values_cache: set[int] | None = None
        self._gp_relative_addends_cache: list[dict] | None = None

    def close(self):
        """Release the open ELF stream."""
        self.elf.stream.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    # -- segments ----------------------------------------------------------
    def _elf_segments(self) -> list:
        """Return pyelftools segment objects once per immutable ELF view."""
        if self._elf_segments_cache is None:
            self._elf_segments_cache = list(self.elf.iter_segments())
        return self._elf_segments_cache

    def load_segments(self) -> list[dict]:
        """All file-backed PT_LOAD mappings, without interpreting their use."""
        if self._load_segments_cache is not None:
            return self._load_segments_cache
        result = []
        for segment in self._elf_segments():
            header = segment.header
            if header["p_type"] == "PT_LOAD":
                result.append({"vaddr": header["p_vaddr"],
                               "filesz": header["p_filesz"],
                               "memsz": header["p_memsz"],
                               "offset": header["p_offset"],
                               "flags": header["p_flags"]})
        self._load_segments_cache = result
        return result

    def executable_segments(self) -> list[dict]:
        """PT_LOAD segments with execute permission."""
        return [segment for segment in self.load_segments()
                if segment["flags"] & 0x1]

    def _file_offset(self, vaddr: int) -> int | None:
        for segment in self.load_segments():
            base = segment["vaddr"]
            if base <= vaddr < base + segment["filesz"]:
                return segment["offset"] + (vaddr - base)
        return None

    def vaddr_to_offset(self, vaddr: int) -> int:
        """Return the file offset for a mapped virtual address or raise ValueError."""
        offset = self._file_offset(vaddr)
        if offset is None:
            raise ValueError(f"vaddr {vaddr:#x} not backed by file bytes")
        return offset

    def bytes_at(self, vaddr: int, size: int) -> bytes:
        """Read a range contained in one file-backed segment, raising ValueError otherwise."""
        if type(size) is not int or size < 0:
            raise ValueError("byte range size must be a non-negative integer")
        for segment in self.load_segments():
            if segment["vaddr"] <= vaddr and vaddr + size <= \
                    segment["vaddr"] + segment["filesz"]:
                offset = segment["offset"] + vaddr - segment["vaddr"]
                if offset + size <= len(self.data):
                    return self.data[offset:offset + size]
        raise ValueError("Requested range is not entirely file-backed in one LOAD segment")

    def read_word(self, vaddr: int) -> int | None:
        """Return the decoded word at a mapped address, or None if unavailable."""
        try:
            data = self.bytes_at(vaddr, 4)
        except ValueError:
            return None
        return self.word_struct.unpack(data)[0]

    def symbol(self, name: str) -> int | None:
        """Return metadata for the named symbol, or None if absent."""
        return self.symbols.get(name)

    def matching_symbols(self, contains: str = "") -> list[dict]:
        """Return symbols matching model-provided text in stable address order."""
        return [dict(record) for record in self.symbol_records
                if contains in record["name"]]

    def ascii_matches(self, text: str) -> list[int]:
        """Virtual addresses of exact ASCII text in file-backed LOAD segments."""
        needle = text.encode("ascii")
        matches: list[int] = []
        for segment in self.load_segments():
            start = segment["offset"]
            end = min(start + segment["filesz"], len(self.data))
            cursor = start
            while True:
                found = self.data.find(needle, cursor, end)
                if found < 0:
                    break
                matches.append(segment["vaddr"] + found - start)
                cursor = found + 1
        return matches

    def enclosing_ascii_string(self, address: int, *,
                               max_scan: int = 256) -> dict | None:
        """Return enclosing ASCII string bounds/preview for a mapped address."""
        if type(address) is not int or address <= 0:
            return None

        def _is_ascii(byte: int) -> bool:
            return 0x20 <= byte <= 0x7E or byte in (0x09, 0x0A, 0x0D)

        for segment in self.load_segments():
            seg_vaddr = segment["vaddr"]
            seg_offset = segment["offset"]
            seg_end = min(seg_offset + segment["filesz"], len(self.data))
            seg_limit_vaddr = seg_vaddr + max(0, seg_end - seg_offset)
            if not (seg_vaddr <= address < seg_limit_vaddr):
                continue
            found_offset = seg_offset + (address - seg_vaddr)
            if not _is_ascii(self.data[found_offset]):
                return None
            floor_offset = max(seg_offset, found_offset - max_scan)
            start_offset = found_offset
            while start_offset > floor_offset and _is_ascii(
                    self.data[start_offset - 1]):
                start_offset -= 1
            ceil_offset = min(seg_end, found_offset + max_scan)
            end_offset = found_offset
            while end_offset < ceil_offset and _is_ascii(
                    self.data[end_offset]):
                end_offset += 1
            string_start = seg_vaddr + (start_offset - seg_offset)
            preview = self.data[start_offset:end_offset][:96].decode(
                "ascii", errors="ignore")
            return {
                "string_start": string_start,
                "offset_in_string": found_offset - start_offset,
                "terminated_by_nul": (
                    end_offset < seg_end and self.data[end_offset] == 0),
                "preview": preview,
            }
        return None

    def relocations(self) -> list[dict]:
        """Return relocation entries for the loaded ELF."""
        result = []
        for section in self.elf.iter_sections():
            if isinstance(section, RelocationSection):
                for rel in section.iter_relocations():
                    result.append({"offset": rel["r_offset"],
                                   "type": rel["r_info_type"]})
        return result

    # -- $gp / GOT ---------------------------------------------------------
    def _gp_value(self) -> int:
        if "_gp" in self.symbols:
            return self.symbols["_gp"]
        # .reginfo ri_gp_value: authoritative for o32 executables.
        reginfo = self.sections.get(".reginfo")
        if reginfo is not None and reginfo["sh_size"] >= 24:
            offset = reginfo["sh_offset"] + 20
            value = self.word_struct.unpack(self.data[offset:offset + 4])[0]
            if value:
                return value
        if "_GLOBAL_OFFSET_TABLE_" in self.symbols:
            return self.symbols["_GLOBAL_OFFSET_TABLE_"]
        # o32 linker convention: _gp = .got start + 0x7ff0 (mid-GOT, so
        # %call16 offsets stay positive 16-bit). Derive from the .got or
        # DT_PLTGOT when no _gp symbol exists (lld-built binaries).
        got = self.sections.get(".got")
        if got is not None and got["sh_addr"]:
            return got["sh_addr"] + 0x7FF0
        got_addr = self._dynamic_got_tags().get("DT_PLTGOT")
        if got_addr:
            return got_addr + 0x7FF0
        raise ValueError("Cannot locate $gp base for GOT addressing")

    def _dynamic_got_tags(self) -> dict[str, int]:
        """Read bounded Elf32_Dyn entries without dereferencing string tags."""
        dynamic = [segment.header for segment in self._elf_segments()
                   if segment.header["p_type"] == "PT_DYNAMIC"]
        if len(dynamic) != 1:
            return {}
        header = dynamic[0]
        start, size = header["p_offset"], header["p_filesz"]
        if size % 8 or start + size > len(self.data):
            return {}
        tags = {}
        for offset in range(start, start + size, 8):
            tag, value = struct.unpack_from(self.byte_order + "II", self.data, offset)
            if tag == 0:
                return tags
            name = _GOT_TAGS.get(tag)
            if name and tags.setdefault(name, value) != value:
                return {}
        return {}  # Missing DT_NULL within the segment.

    def _table_offset(self, address: int, size: int) -> int:
        """Require a complete ELF32 table in one file-backed LOAD mapping."""
        if not address or size <= 0 or address + size > 1 << 32:
            raise ValueError("Invalid dynamic table range")
        offset = self.vaddr_to_offset(address)
        if offset + size <= len(self.data):
            for load in self.load_segments():
                delta = address - load["vaddr"]
                if (0 <= delta and delta + size <= min(load["filesz"], load["memsz"])
                        and load["offset"] + delta == offset):
                    return offset
        raise ValueError("Dynamic table leaves its file-backed LOAD")

    def _dynamic_got_map(self) -> dict[int, str]:
        """Resolve the contiguous global part of the primary MIPS o32 GOT."""
        tags = self._dynamic_got_tags()
        if len(tags) != len(_GOT_TAGS) or tags["DT_SYMENT"] != 16:
            return {}
        got = tags["DT_PLTGOT"]
        local = tags["DT_MIPS_LOCAL_GOTNO"]
        first = tags["DT_MIPS_GOTSYM"]
        count = tags["DT_MIPS_SYMTABNO"]
        strsz = tags["DT_STRSZ"]
        if first >= count or got % 4 or tags["DT_SYMTAB"] % 4:
            return {}
        try:
            self._table_offset(got, (local + count - first) * 4)
            symbols = self._table_offset(tags["DT_SYMTAB"], count * 16)
            strings = self._table_offset(tags["DT_STRTAB"], strsz)
        except ValueError:
            return {}
        result = {}
        for index in range(first, count):
            name_offset = self.word_struct.unpack_from(self.data, symbols + index * 16)[0]
            if not 0 < name_offset < strsz:
                continue
            start = strings + name_offset
            end = self.data.find(b"\0", start, strings + strsz)
            if end > start:
                slot = got + (local + index - first) * 4
                result[slot] = self.data[start:end].decode("utf-8", errors="replace")
        return result

    def _dynsym_by_value(self) -> dict[int, str]:
        if self._dynsym_by_value_cache is not None:
            return self._dynsym_by_value_cache
        mapping: dict[int, str] = {}
        for section in self.elf.iter_sections():
            # Both .dynsym and .symtab: lld-built executables keep locally
            # defined callees only in .symtab, while .MIPS.stubs-style
            # firmware stores the stub address in the
            # st_value of an UNDEF dynsym entry -- both must map.
            if section.header["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB"):
                for symbol in section.iter_symbols():
                    if symbol.name and symbol["st_value"]:
                        mapping.setdefault(symbol["st_value"], symbol.name)
        self._dynsym_by_value_cache = mapping
        return mapping

    def _relocation_got_map(self) -> dict[int, str]:
        if self._relocation_got_map_cache is not None:
            return self._relocation_got_map_cache
        got_map = self._dynamic_got_map()
        for section in self.elf.iter_sections():
            if isinstance(section, RelocationSection):
                table = self.elf.get_section(section.header["sh_link"])
                for rel in section.iter_relocations():
                    name = table.get_symbol(rel["r_info_sym"]).name
                    if name:
                        got_map[rel["r_offset"]] = name
        self._relocation_got_map_cache = got_map
        return got_map

    def direct_call_at(self, vaddr: int) -> dict:
        """Validate and describe one model-selected direct JAL site."""
        if type(vaddr) is not int or vaddr <= 0 or vaddr % 4:
            raise ValueError("patch site must be a positive 4-byte-aligned address")
        executable = self.executable_segments()
        home = next((segment for segment in executable
                     if segment["vaddr"] <= vaddr
                     and vaddr + 8 <= segment["vaddr"] + segment["filesz"]),
                    None)
        if home is None:
            raise ValueError(
                "direct JAL and its delay slot are not both file-backed "
                "executable instructions")
        original = self.bytes_at(vaddr, 8)
        jal, delay = struct.unpack(self.byte_order + "2I", original)
        if jal >> 26 != OPCODE_JAL:
            raise ValueError("patch site is not a direct JAL instruction")
        target = ((vaddr + 4) & 0xF0000000) | ((jal & 0x03FFFFFF) << 2)
        target_segment = next((segment for segment in executable
                               if segment["vaddr"] <= target
                               and target + 4 <= segment["vaddr"]
                               + segment["filesz"]), None)
        target_function = self.containing_function(target)
        if (target_segment is None or target_function is None
                or not target_function["start"] <= target < target_function["end"]):
            raise ValueError(
                "direct JAL target is not a recoverable executable function")
        if ((vaddr + 4) & 0xF0000000) != (target & 0xF0000000):
            raise ValueError(
                "direct JAL target is outside the source 256MiB region")
        callee = self._dynsym_by_value().get(target)
        return {
            "vaddr": vaddr,
            "site_hex": original[:4].hex(),
            "bytes_hex": original.hex(),
            "sequence": "direct_jal",
            "kind": "direct_jal",
            "redirectable": True,
            "redirect_vaddr": vaddr,
            "redirect_span": 4,
            "target": target,
            "target_hex": f"0x{target:08x}",
            "callee": callee,
            "delay_slot_hex": word_to_bytes(delay, self.byte_order).hex(),
            "replayed_gap_hex": "",
            "replayed_delay_hex": "",
            "preserved_delay_hex": word_to_bytes(delay, self.byte_order).hex(),
        }

    def indirect_calls(self, contains: str) -> list[dict]:
        """Resolved indirect calls matching model-provided text.

        This is a neutral index, not a vulnerability candidate scan: callers
        choose the text and receive matching resolved callees in address order.
        Branch-reached calls use the jalr address so each arm can be selected
        independently. Check redirectable before submitting an edit.
        """
        if self._all_indirect_calls_cache is None:
            self._all_indirect_calls_cache = self._scan_indirect_calls()
        return [site for site in self._all_indirect_calls_cache
                if contains in site["callee"]]

    def indirect_call_at(self, vaddr: int) -> dict:
        """Validate and describe one model-selected redirectable call site."""
        if type(vaddr) is not int or vaddr <= 0 or vaddr % 4:
            raise ValueError("patch site must be a positive 4-byte-aligned address")
        word = self.read_word(vaddr)
        if word is not None and word >> 26 == OPCODE_JAL:
            return self.direct_call_at(vaddr)
        is_load = word is not None and lw_gp_target(word) is not None
        calls = self.indirect_calls("") if is_load or word == encode_jalr(REG_T9) else []
        matching = next((item for item in calls if item["vaddr"] == vaddr), None)
        if matching and matching.get("redirect_blocker", {}).get("kind") == "ambiguous_got_callee":
            raise ValueError("different GOT callees reach the same jalr")
        if matching and matching.get("call_shape") == "shared_got_jalr":
            load = matching["got_load_vaddr"]
            lw = self.read_word(load)
            if (word != encode_jalr(REG_T9) or load >= vaddr or load % 4
                    or lw is None or lw_gp_target(lw) is None):
                raise ValueError("shared call has inconsistent GOT load or jalr")
            checked = self._shared_got_call(
                load, lw, vaddr, matching["callee"], matching["got_vaddr"],
                matching["got_value"], matching["shared_got_load"])
            if not checked["redirectable"]:
                raise ValueError("shared jalr has an unsafe delay slot or blocked redirect window")
            if checked != matching:
                raise ValueError("shared call has inconsistent JALR geometry or evidence")
            return checked
        if is_load:
            arms = [item["jalr_vaddr"] for item in calls if item.get("got_load_vaddr") == vaddr]
            if arms:
                addresses = ", ".join(f"{arm:#x}" for arm in arms)
                raise ValueError(
                    f"GOT load {vaddr:#x} is not a patch site. "
                    f"Submit each jalr_vaddr individually: {addresses}")
        home = [segment for segment in self.executable_segments()
                if segment["vaddr"] <= vaddr
                and vaddr + CALL_SEQUENCE_SPAN <=
                segment["vaddr"] + segment["filesz"]]
        if not home:
            raise ValueError("patch site is not a 16-byte file-backed executable range")
        original = self.bytes_at(vaddr, CALL_SEQUENCE_SPAN)
        lw, gap, jalr, delay = struct.unpack(self.byte_order + "4I", original)
        if (lw >> 26) != OPCODE_LW \
                or ((lw >> 21) & 0x1F) != REG_GP \
                or lw_gp_target(lw) is None:
            raise ValueError(
                "patch site must be the initial lw $t9,off($gp) instruction "
                "of the 16-byte sequence (use the function_calls entry vaddr; "
                "do not submit the jalr or delay slot)")
        if (matching is not None
                and matching.get("call_shape") == "lw_gp_move_t9_jalr"
                and matching.get("redirectable") is True):
            delay_word = self.read_word(matching["jalr_vaddr"] + 4)
            if delay_word is None or not is_safe_split_delay_word(delay_word):
                raise ValueError(
                    "split call delay slot is not safely preservable")
            record = dict(matching)
            record.update({
                "redirectable": True,
                "redirect_vaddr": matching["jalr_vaddr"],
                "redirect_span": 4,
                "replayed_gap_hex": "",
                "replayed_delay_hex": "",
                "preserved_delay_hex": word_to_bytes(
                    delay_word, self.byte_order).hex(),
            })
            return record
        if matching is not None and matching["sequence"] == "split_t9_jalr":
            jalr_vaddr = matching.get("jalr_vaddr")
            if (type(jalr_vaddr) is not int or jalr_vaddr <= vaddr
                    or jalr_vaddr % 4 or self.read_word(jalr_vaddr) != encode_jalr(REG_T9)
                    or matching.get("gap_instruction_count") != (jalr_vaddr - vaddr - 4) // 4):
                raise ValueError("split call has inconsistent JALR geometry")
            delay_word = self.read_word(jalr_vaddr + 4)
            if matching["gap_instruction_count"] in {0, 1}:
                # Zero gaps are lw/jalr.  One non-NOP gap is argument setup
                # before jalr; it stays in place and only jalr is redirected.
                blocker = self._check_one_word_redirect_blocker(
                    jalr_vaddr, vaddr)
                if blocker is not None:
                    raise ValueError(
                        "one-word call delay slot is a direct branch target")
                if delay_word is None or not is_safe_split_delay_word(
                        delay_word):
                    raise ValueError(
                        "split call delay slot is not safely preservable")
                record = dict(matching)
                record.update({
                    "redirectable": True,
                    "redirect_vaddr": jalr_vaddr,
                    "redirect_span": 4,
                    "replayed_gap_hex": "",
                    "replayed_delay_hex": "",
                    "preserved_delay_hex": word_to_bytes(
                        delay_word, self.byte_order).hex(),
                })
                return record
            if delay_word is None or not is_safe_split_delay_word(delay_word):
                raise ValueError(
                    "split call delay slot is not safely replayable by the "
                    "wrapper trampoline")
            blocker = self._split_redirect_blocker(jalr_vaddr)
            tail_words = [self.read_word(jalr_vaddr - 8),
                          self.read_word(jalr_vaddr - 4)]
            tail_safe = all(
                word is not None and is_safe_split_tail_word(word)
                for word in tail_words)
            if blocker is None and matching["gap_instruction_count"] >= 2 and tail_safe:
                record = dict(matching)
                record.update({
                    "redirectable": True,
                    "redirect_vaddr": jalr_vaddr - 8,
                    "redirect_span": SPLIT_REDIRECT_SPAN,
                    "replayed_gap_hex": b"".join(
                        word_to_bytes(word, self.byte_order)
                        for word in tail_words).hex(),
                    "replayed_delay_hex": (word_to_bytes(delay_word, self.byte_order).hex()
                                           if matching.get("position_independent") else ""),
                    "preserved_delay_hex": word_to_bytes(
                        delay_word, self.byte_order).hex(),
                })
                return record
            one_word_blocker = self._check_one_word_redirect_blocker(
                jalr_vaddr, vaddr)
            if one_word_blocker is None:
                record = dict(matching)
                record.update({
                    "redirectable": True,
                    "redirect_vaddr": jalr_vaddr,
                    "redirect_span": 4,
                    "replayed_gap_hex": "",
                    "replayed_delay_hex": "",
                    "preserved_delay_hex": word_to_bytes(
                        delay_word, self.byte_order).hex(),
                })
                return record
            if blocker is not None:
                raise ValueError(
                    "split call redirect window contains a direct branch "
                    "target; this sequence is evidence only")
            if matching["gap_instruction_count"] < 2:
                raise ValueError(
                    "split call has fewer than two replayable gap words")
            raise ValueError(
                "split call tail contains an unsafe control-flow or "
                "call-register write")
        if gap != NOP:
            raise ValueError("patch site has no nop between lw and jalr")
        if jalr != encode_jalr(REG_T9):
            raise ValueError("patch site does not contain canonical jalr $t9")

        gp = self._gp_value()
        got_vaddr = gp + sign_extend16(lw & 0xFFFF)
        callee = self._relocation_got_map().get(got_vaddr)
        slot_value = self.read_word(got_vaddr)
        if callee is None and slot_value is not None:
            callee = self._dynsym_by_value().get(slot_value)
        blocker = self._split_redirect_blocker(vaddr + 8)
        if blocker is not None:
            raise ValueError(
                "canonical call redirect window contains a direct branch "
                "target after its first word")
        position_independent = self.elf.header["e_type"] == "ET_DYN"
        if position_independent and not is_safe_split_delay_word(delay):
            raise ValueError("canonical PIC delay slot cannot be replayed safely")
        return {"vaddr": vaddr, "bytes_hex": original.hex(),
                "sequence": "canonical_16_byte",
                "redirectable": True,
                "redirect_vaddr": vaddr,
                "redirect_span": 8 if position_independent else CALL_SEQUENCE_SPAN,
                "got_vaddr": got_vaddr,
                "got_value": slot_value,
                "callee": callee,
                "delay_slot_hex": word_to_bytes(delay, self.byte_order).hex(),
                "position_independent": position_independent,
                "replayed_gap_hex": "",
                "replayed_delay_hex": (
                    word_to_bytes(delay, self.byte_order).hex()
                    if position_independent else ""),
                "preserved_delay_hex": word_to_bytes(
                    delay, self.byte_order).hex(),
                }

    def _shared_got_call(self, load: int, lw: int, jalr: int, callee: str,
                         got_vaddr: int, got_value: int | None, shared: bool) -> dict:
        """Describe one branch-reached call without redirecting its GOT load."""
        pic = self.elf.header["e_type"] == "ET_DYN"
        delay = self.read_word(jalr + 4)
        delay_hex = word_to_bytes(delay, self.byte_order).hex() if delay is not None else None
        site = {
            "vaddr": jalr, "got_load_vaddr": load, "shared_got_load": shared,
            "got_load_hex": word_to_bytes(lw, self.byte_order).hex(),
            "gap_hex": self.bytes_at(load + 4, jalr - load - 4).hex(),
            "callee": callee, "got_vaddr": got_vaddr, "got_value": got_value,
            "bytes_hex": self.bytes_at(jalr, 8 if delay is not None else 4).hex(),
            "delay_slot_hex": delay_hex, "sequence": "split_t9_jalr",
            "call_shape": "shared_got_jalr", "jalr_vaddr": jalr,
            "gap_instruction_count": (jalr - load - 4) // 4,
            "position_independent": pic, "redirectable": False,
        }
        if delay is None or not is_safe_split_delay_word(delay):
            return site
        blocker = self._check_one_word_redirect_blocker(jalr, load)
        if blocker is None:
            return {**site, "redirectable": True, "redirect_vaddr": jalr,
                    "redirect_span": 4, "replayed_gap_hex": "",
                    "replayed_delay_hex": "", "preserved_delay_hex": delay_hex}
        if jalr - 8 > load:
            tail = [self.read_word(jalr - 8), self.read_word(jalr - 4)]
            if (all(word is not None and is_safe_split_tail_word(word) for word in tail)
                    and self._split_redirect_blocker(jalr) is None):
                return {**site, "redirectable": True, "redirect_vaddr": jalr - 8,
                        "redirect_span": SPLIT_REDIRECT_SPAN,
                        "replayed_gap_hex": self.bytes_at(jalr - 8, 8).hex(),
                        "replayed_delay_hex": delay_hex if pic else "",
                        "preserved_delay_hex": delay_hex}
        return {**site, "redirect_blocker": blocker}

    def _scan_indirect_calls(self) -> list[dict]:
        """Index canonical and conservative split PLT call sequences."""
        try:
            gp = self._gp_value()
        except ValueError:
            return []
        reloc_map = self._relocation_got_map()
        value_map = self._dynsym_by_value()
        sites: dict[int, dict] = {}
        for segment in self.executable_segments():
            start = segment["vaddr"]
            end = segment["vaddr"] + segment["filesz"]
            for vaddr in range(start, end - 4, 4):
                lw = self.read_word(vaddr)
                lw_target = lw_gp_target(lw)
                if lw_target is None:
                    continue
                got_vaddr = gp + sign_extend16(lw & 0xFFFF)
                callee = reloc_map.get(got_vaddr)
                if callee is None:
                    slot_value = self.read_word(got_vaddr)
                    if slot_value is not None:
                        callee = value_map.get(slot_value)
                if callee is None:
                    continue
                got_value = self.read_word(got_vaddr)
                reached = find_reached_jalr_sites(self.read_word, vaddr, lw_target, start, end)
                if not reached:
                    continue
                # A wrapper cannot choose between different callees at a join.
                # Keep one deterministic record but prohibit redirecting it.
                for arm, _ in reached:
                    if arm in sites and sites[arm]["callee"] != callee:
                        sites[arm].update(redirectable=False,
                                          redirect_blocker={"kind": "ambiguous_got_callee"})
                jalr_vaddr, move_t9_from_load = reached[0]
                if len(reached) > 1 or not is_linear_call(
                        self.read_word, vaddr, lw_target, jalr_vaddr):
                    for arm, _ in reached:
                        if arm not in sites:
                            sites[arm] = self._shared_got_call(
                                vaddr, lw, arm, callee, got_vaddr, got_value, len(reached) > 1)
                    continue
                # Preserve the first reaching load and the legacy linear schema.
                if jalr_vaddr in sites:
                    continue
                gap_words = (jalr_vaddr - vaddr - 4) // 4
                if gap_words == 1:
                    original = self.bytes_at(vaddr, CALL_SEQUENCE_SPAN)
                    lw2, gap, jalr, delay = struct.unpack(
                        self.byte_order + "4I", original)
                    if is_lw_t9_from_gp(lw2) and gap == NOP \
                            and is_jalr_t9(jalr):
                        blocker = self._split_redirect_blocker(vaddr + 8)
                        sites[jalr_vaddr] = {
                            "vaddr": vaddr, "callee": callee,
                            "got_vaddr": got_vaddr,
                            "got_value": got_value,
                            "bytes_hex": original.hex(),
                            "delay_slot_hex": word_to_bytes(
                                delay, self.byte_order).hex(),
                            "sequence": "canonical_16_byte",
                            "redirectable": blocker is None,
                            **({"redirect_blocker": blocker}
                               if blocker is not None else {}),
                        }
                        continue
                if move_t9_from_load:
                    delay = self.read_word(jalr_vaddr + 4)
                    move_word = self.read_word(jalr_vaddr - 4)
                    redirectable = (delay is not None
                                    and is_safe_split_delay_word(delay)
                                    and move_word is not None
                                    and is_move_t9_from(move_word, lw_target))
                    redirect_blocker = (
                        self._check_one_word_redirect_blocker(jalr_vaddr, vaddr)
                        if redirectable else None)
                    redirectable = redirectable and redirect_blocker is None
                    sites[jalr_vaddr] = {
                        "vaddr": vaddr, "callee": callee,
                        "got_vaddr": got_vaddr,
                        "got_value": got_value,
                        "bytes_hex": self.bytes_at(
                            vaddr, jalr_vaddr + 8 - vaddr).hex(),
                        "delay_slot_hex": (word_to_bytes(
                            delay, self.byte_order).hex()
                                           if delay is not None else None),
                        "sequence": "split_t9_jalr",
                        "call_shape": "lw_gp_move_t9_jalr",
                        "position_independent": self.elf.header["e_type"] == "ET_DYN",
                        "loaded_register": lw_target,
                        "redirectable": redirectable,
                        "redirect_vaddr": jalr_vaddr,
                        "redirect_span": 4,
                        "replayed_gap_hex": "",
                        "replayed_delay_hex": "",
                        "preserved_delay_hex": (word_to_bytes(
                            delay, self.byte_order).hex()
                            if delay is not None else ""),
                        **({"redirect_blocker": redirect_blocker}
                           if redirect_blocker is not None else {}),
                        "gap_instruction_count": gap_words,
                        "jalr_vaddr": jalr_vaddr,
                    }
                    continue
                delay = self.read_word(jalr_vaddr + 4)
                delay_safe = delay is not None and is_safe_split_delay_word(delay)
                if gap_words in {0, 1}:
                    # A non-NOP one-word gap is argument setup before the
                    # call, not a replayable tail.  Preserve it in place and
                    # replace only jalr with a direct JAL to the wrapper.
                    tail_words = []
                    redirectable = delay_safe
                    redirect_blocker = (
                        self._check_one_word_redirect_blocker(jalr_vaddr, vaddr)
                        if redirectable else None)
                    redirect_vaddr = jalr_vaddr
                    redirect_span = 4
                else:
                    tail_words = [self.read_word(jalr_vaddr - 8),
                                  self.read_word(jalr_vaddr - 4)]
                    tail_safe = bool(tail_words) and all(
                        word is not None and is_safe_split_tail_word(word)
                        for word in tail_words)
                    split_blocker = (
                        self._split_redirect_blocker(jalr_vaddr)
                        if tail_safe else None)
                    if delay_safe and tail_safe and split_blocker is None:
                        redirectable = True
                        redirect_blocker = None
                        redirect_vaddr = jalr_vaddr - 8
                        redirect_span = SPLIT_REDIRECT_SPAN
                    else:
                        one_word_blocker = (
                            self._check_one_word_redirect_blocker(
                                jalr_vaddr, vaddr)
                            if delay_safe else None)
                        if delay_safe and one_word_blocker is None:
                            tail_words = []
                            redirectable = True
                            redirect_blocker = None
                            redirect_vaddr = jalr_vaddr
                            redirect_span = 4
                        else:
                            redirectable = False
                            redirect_blocker = split_blocker or one_word_blocker
                            redirect_vaddr = jalr_vaddr - 8
                            redirect_span = SPLIT_REDIRECT_SPAN
                redirectable = redirectable and delay_safe
                redirectable = redirectable and redirect_blocker is None
                sites[jalr_vaddr] = {
                    "vaddr": vaddr, "callee": callee,
                    "got_vaddr": got_vaddr,
                    "got_value": got_value,
                    "bytes_hex": self.bytes_at(
                        vaddr, jalr_vaddr + 8 - vaddr).hex(),
                    "delay_slot_hex": (word_to_bytes(
                        delay, self.byte_order).hex()
                                       if delay is not None else None),
                    "sequence": "split_t9_jalr",
                    "redirectable": redirectable,
                    **({"redirect_vaddr": redirect_vaddr,
                        "redirect_span": redirect_span,
                        "replayed_gap_hex": b"".join(
                            word_to_bytes(word, self.byte_order)
                            for word in tail_words).hex(),
                        "replayed_delay_hex": "",
                        "preserved_delay_hex": word_to_bytes(
                            delay, self.byte_order).hex()}
                       if redirectable else {}),
                    **({"redirect_blocker": redirect_blocker}
                       if redirect_blocker is not None else {}),
                    "gap_instruction_count": gap_words,
                    "jalr_vaddr": jalr_vaddr,
                    "position_independent": (
                        getattr(getattr(self, "elf", None), "header", None)
                        or {}).get("e_type") == "ET_DYN",
                }
        return sorted(sites.values(), key=lambda item: item["vaddr"])

    def _split_redirect_blocker(self, jalr_vaddr: int) -> dict | None:
        """Reject redirected windows that still receive a direct branch."""
        targets = self._branch_targets()
        for offset in (0, 4, -4):
            target = jalr_vaddr + offset
            if target in targets:
                return {
                    "kind": "branch_target_in_redirect_window",
                    "target": target,
                    "target_hex": f"0x{target:08x}",
                }
        return None

    def _check_one_word_redirect_blocker(
            self, jalr_vaddr: int, lw_vaddr: int | None = None) -> dict | None:
        """Invoke `_one_word_redirect_blocker`, tolerating 1-arg test mocks."""
        try:
            return self._one_word_redirect_blocker(jalr_vaddr, lw_vaddr)
        except TypeError:
            return self._one_word_redirect_blocker(jalr_vaddr)

    def _one_word_redirect_blocker(self, jalr_vaddr: int,
                                   lw_vaddr: int | None = None) -> dict | None:
        """Only the replaced word is protected; its delay slot is preserved.

        Branches whose sources all lie strictly inside `(lw_vaddr, jalr_vaddr)`
        already executed the preceding `lw $t9, off($gp)` before branching
        to `jalr_vaddr`, so a 1-word redirect at `jalr_vaddr` remains safe.
        """
        if jalr_vaddr in self._branch_targets():
            sources = self._branch_sources_by_target().get(jalr_vaddr, [])
            if (lw_vaddr is not None and sources
                    and all(lw_vaddr < src < jalr_vaddr for src in sources)):
                return None
            return {
                "kind": "branch_target_in_redirect_window",
                "target": jalr_vaddr,
                "target_hex": f"0x{jalr_vaddr:08x}",
            }
        return None

    def _branch_sources_by_target(self) -> dict[int, list[int]]:
        """Map branch/jump targets to all statically observed source addresses."""
        if self._branch_sources_by_target_cache is not None:
            return self._branch_sources_by_target_cache
        self._branch_targets()
        assert self._branch_sources_by_target_cache is not None
        return self._branch_sources_by_target_cache

    def _branch_targets(self) -> set[int]:
        if self._branch_targets_cache is not None:
            return self._branch_targets_cache
        targets: set[int] = set()
        sources_by_target: dict[int, list[int]] = {}
        for segment in self.executable_segments():
            start = segment["vaddr"]
            end = segment["vaddr"] + segment["filesz"]
            for vaddr in range(start, end - 3, 4):
                word = self.read_word(vaddr)
                if word is None:
                    continue
                opcode = word >> 26
                target = None
                if opcode in {0x02, 0x03}:
                    target = (((vaddr + 4) & 0xF0000000)
                              | ((word & 0x03FFFFFF) << 2))
                elif opcode == 1 or opcode in BRANCH_OPCODES:
                    offset = sign_extend16(word & 0xFFFF) << 2
                    target = (vaddr + 4 + offset) & 0xFFFFFFFF
                if target is not None:
                    targets.add(target)
                    sources_by_target.setdefault(target, []).append(vaddr)
        self._branch_targets_cache = targets
        self._branch_sources_by_target_cache = sources_by_target
        return targets

    def direct_callers(self, target: int) -> list[dict]:
        """Direct MIPS JAL sites targeting a model-provided address."""
        if type(target) is not int or target <= 0 or target % 4:
            raise ValueError("target must be a positive 4-byte-aligned address")
        callers = []
        for segment in self.executable_segments():
            start = segment["vaddr"]
            end = start + segment["filesz"]
            for site in range(start, end - 7, 4):
                word = self.read_word(site)
                if word is None or word >> 26 != 0x03:  # JAL
                    continue
                resolved = ((site + 4) & 0xF0000000) \
                    | ((word & 0x03FFFFFF) << 2)
                if resolved == target:
                    callers.append({
                        "vaddr": site, "target": target,
                        "bytes_hex": self.bytes_at(site, 8).hex(),
                    })
        return callers

    def _pic_gp_prologue(self, vaddr: int) -> tuple[int, int, int] | None:
        """Return ``(high, signed_low, addu_vaddr)`` for a PIC $gp setup."""
        first = self.read_word(vaddr)
        if first is None or (first >> 26) != OPCODE_LUI \
                or ((first >> 16) & 0x1F) != REG_GP:
            return None
        for low_vaddr in range(vaddr + 4, vaddr + 20, 4):
            low = self.read_word(low_vaddr)
            if low is None or (low >> 26) != OPCODE_ADDIU \
                    or ((low >> 21) & 0x1F) != REG_GP \
                    or ((low >> 16) & 0x1F) != REG_GP:
                continue
            for addu_vaddr in range(low_vaddr + 4, low_vaddr + 20, 4):
                addu = self.read_word(addu_vaddr)
                if addu is None or (addu >> 26) != OPCODE_SPECIAL \
                        or (addu & 0x3F) != FUNCT_ADDU \
                        or ((addu >> 21) & 0x1F) != REG_GP \
                        or ((addu >> 16) & 0x1F) != REG_T9 \
                        or ((addu >> 11) & 0x1F) != REG_GP:
                    continue
                return ((first & 0xFFFF) << 16, sign_extend16(low & 0xFFFF),
                        addu_vaddr)
            return None
        return None

    def _gp_base_offset_references(self) -> dict[int, list[dict]]:
        """Index MIPS PIC references formed as a GOT base plus an addend.

		Stripped PIC firmware frequently omits exact function/string words.
		Instead, code loads a base such as ``0x410000`` from a local-$gp slot
		and materializes ``base + addend``.  Each PIC prologue defines its own
		$gp from the incoming $t9 address, so using the ELF-wide _gp value
		would miss these references.
		"""
        if self._gp_base_offset_references_cache is not None:
            return self._gp_base_offset_references_cache
        result: dict[int, list[dict]] = {}
        base_values: set[int] = set()
        relative_addends: list[dict] = []
        pic_regions: list[tuple[int, int, int]] = []

        def writes_register(word: int, register: int) -> bool:
            opcode = word >> 26
            if opcode in {OPCODE_LUI, OPCODE_ORI, OPCODE_ADDIU,
                          OPCODE_LW}:
                return ((word >> 16) & 0x1F) == register
            if opcode == OPCODE_SPECIAL and (word & 0x3F) in {
                    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2A}:
                return ((word >> 11) & 0x1F) == register
            return False

        def control_flow(word: int) -> bool:
            opcode = word >> 26
            if opcode in {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                          0x10, 0x11, 0x12, 0x13, 0x1C}:
                return True
            return opcode == OPCODE_SPECIAL and (word & 0x3F) in {
                0x08, 0x09, 0x0C, 0x0D, 0x0F}

        for segment in self.executable_segments():
            start = segment["vaddr"]
            end = segment["vaddr"] + segment["filesz"]
            starts = sorted(self._function_start_candidates())
            for prologue_vaddr, first_word in self._iter_words(start, end):
                if (first_word >> 26) != OPCODE_LUI \
                        or ((first_word >> 16) & 0x1F) != REG_GP:
                    continue
                prologue = self._pic_gp_prologue(prologue_vaddr)
                if prologue is None:
                    continue
                high, low, addu_vaddr = prologue
                local_gp = (high + low + prologue_vaddr) & 0xFFFFFFFF
                start_index = bisect.bisect_right(starts, prologue_vaddr)
                region_end = (starts[start_index]
                              if start_index < len(starts) else end)
                pic_regions.append((prologue_vaddr, addu_vaddr, region_end))
                for lw_vaddr in range(addu_vaddr + 4, region_end - 3, 4):
                    lw = self.read_word(lw_vaddr)
                    slot_value = None
                    slot_vaddr = None
                    if lw is not None and (lw >> 26) == OPCODE_LW \
                            and ((lw >> 21) & 0x1F) == REG_GP:
                        slot_vaddr = (local_gp +
                                      sign_extend16(lw & 0xFFFF)) & 0xFFFFFFFF
                        slot_value = self.read_word(slot_vaddr)
                        if slot_value is not None:
                            # Second-level inference is only for page bases
                            # passed between PIC handlers.  Arbitrary GOT
                            # entries would turn every addiu into a weak
                            # reference and flood handler coverage.
                            if slot_value % 0x1000 == 0:
                                base_values.add(slot_value)
                    register = (lw >> 16) & 0x1F if lw is not None else 0
                    if register == 0:
                        continue
                    matched_offset = False
                    for offset_vaddr in range(
                            lw_vaddr + 4,
                            min(region_end,
                                lw_vaddr + 4 * (MAX_GP_BASE_OFFSET_DISTANCE + 1)),
                            4):
                        word = self.read_word(offset_vaddr)
                        if word is None or control_flow(word):
                            break
                        if writes_register(word, register):
                            if not ((word >> 26) == OPCODE_ADDIU
                                    and ((word >> 21) & 0x1F) == register
                                    and ((word >> 16) & 0x1F) == register):
                                break
                            addend = sign_extend16(word & 0xFFFF)
                            target = (slot_value + addend) & 0xFFFFFFFF \
                                if slot_value is not None else None
                            if target is not None:
                                matched_offset = True
                                result.setdefault(target, []).append({
                                    "kind": "gp_base_offset",
                                    "vaddr": lw_vaddr,
                                    "offset_vaddr": offset_vaddr,
                                    "prologue_vaddr": prologue_vaddr,
                                    "register": register,
                                    "gp_vaddr": slot_vaddr,
                                    "base_value": slot_value,
                                    "addend": addend,
                                    "bytes_hex": self.bytes_at(
                                        lw_vaddr,
                                        offset_vaddr + 4 - lw_vaddr).hex(),
                                })
                            break
                    if (not matched_offset and slot_value is not None
                            and slot_value % 0x1000 != 0
                            and slot_value != local_gp
                            and any(not (seg["flags"] & 0x1)
                                    and seg["vaddr"] <= slot_value < seg["vaddr"] + seg["filesz"]
                                    for seg in self.load_segments())):
                        result.setdefault(slot_value, []).append({
                            "kind": "gp_got_load",
                            "vaddr": lw_vaddr,
                            "offset_vaddr": lw_vaddr,
                            "prologue_vaddr": prologue_vaddr,
                            "register": register,
                            "gp_vaddr": slot_vaddr,
                            "base_value": slot_value,
                            "addend": 0,
                            "bytes_hex": self.bytes_at(lw_vaddr, 4).hex(),
                        })

            for prologue_vaddr, addu_vaddr, region_end in pic_regions:
                for address, word in self._iter_words(
                        addu_vaddr + 4, region_end):
                    if (word >> 26) != OPCODE_ADDIU \
                            or ((word >> 21) & 0x1F) == 0 \
                            or ((word >> 16) & 0x1F) == 0:
                        continue
                    relative_addends.append({
                        "vaddr": address,
                        "prologue_vaddr": prologue_vaddr,
                        "register": (word >> 16) & 0x1F,
                        "source_register": (word >> 21) & 0x1F,
                        "addend": sign_extend16(word & 0xFFFF),
                    })
        self._gp_base_offset_references_cache = result
        self._gp_slot_base_values_cache = base_values
        self._gp_relative_addends_cache = relative_addends
        return result

    def _gp_base_addend_references(self, address: int) -> list[dict]:
        """Resolve addresses formed from GP-observed bases plus local addends.

		Some PIC handlers receive a base pointer from their caller, preserve it
		in a saved register, and later add a page-relative offset.  The exact
		producer is not claimed here; the base must independently be a value
		loaded from some local-$gp slot.
		"""
        exact = self._gp_base_offset_references()
        exact_sites = {item.get("offset_vaddr")
                       for references in exact.values()
                       for item in references}
        bases = self._gp_slot_base_values_cache or set()
        references = []
        for item in self._gp_relative_addends_cache or []:
            base = (address - item["addend"]) & 0xFFFFFFFF
            if base not in bases or item["vaddr"] in exact_sites:
                continue
            references.append({
                "kind": "gp_base_addend",
                "vaddr": item["vaddr"],
                "offset_vaddr": item["vaddr"],
                "prologue_vaddr": item["prologue_vaddr"],
                "register": item["register"],
                "source_register": item["source_register"],
                "base_value": base,
                "addend": item["addend"],
                "base_provenance": "observed_local_gp_slot",
            })
        return references

    def data_references(self, address: int) -> list[dict]:
        """Find bounded static ways code can materialize an exact address.

        Firmware commonly builds a virtual address with ``lui`` plus either
        ``ori`` or ``addiu``.  Some firmware instead stores the address in a
        pointer table.  Stripped PIC code can also load a base from a local
        $gp slot and add a signed offset.  All are evidence references, not
        claims about how the value is used.
        """
        if type(address) is not int or address <= 0:
            raise ValueError("data reference target must be a positive address")
        references: list[dict] = []
        for segment in self.executable_segments():
            start = segment["vaddr"]
            end = start + segment["filesz"]
            words = [(vaddr, word) for vaddr, word in self._iter_words(start, end)
                     if (word >> 26) == OPCODE_LUI]
            for lui_vaddr, lui_word in words:
                register = (lui_word >> 16) & 0x1F
                high = lui_word & 0xFFFF
                cursor = lui_vaddr + 4
                for distance in range(1, MAX_LITERAL_PAIR_DISTANCE + 1):
                    low_word = self.read_word(cursor)
                    if low_word is None:
                        break
                    low_opcode = low_word >> 26
                    low_register = (low_word >> 16) & 0x1F
                    low_base = (low_word >> 21) & 0x1F
                    low_imm = low_word & 0xFFFF
                    if (low_opcode in (OPCODE_ORI, OPCODE_ADDIU)
                            and low_base == register
                            and low_register == register):
                        candidate = (high << 16) + (
                            low_imm if low_opcode == OPCODE_ORI
                            else sign_extend16(low_imm))
                        if candidate == address:
                            references.append({
                                "kind": "literal_pair",
                                "vaddr": lui_vaddr,
                                "materialization_vaddr": cursor,
                                "register": register,
                                "low_instruction": (
                                    "ori" if low_opcode == OPCODE_ORI
                                    else "addiu"),
                                "distance_instructions": distance,
                                "bytes_hex": self.bytes_at(lui_vaddr, 8).hex(),
                            })
                            break
                    cursor += 4

        references.extend(self._gp_base_offset_references().get(address, []))
        references.extend(self._gp_base_addend_references(address))

        needle = self.word_struct.pack(address)
        for segment in self.load_segments():
            file_start = segment["offset"]
            file_end = min(file_start + segment["filesz"], len(self.data))
            cursor = file_start
            while True:
                found = self.data.find(needle, cursor, file_end)
                if found < 0:
                    break
                if found % 4 == (segment["offset"] % 4):
                    references.append({
                        "kind": "word",
                        "vaddr": segment["vaddr"] + found - segment["offset"],
                        "segment_flags": segment["flags"],
                        "bytes_hex": needle.hex(),
                    })
                cursor = found + 1
        return sorted(references, key=lambda item: (
            item["kind"], item["vaddr"]))

    def data_table_context(self, address: int) -> dict:
        """Decode a bounded word window around one file-backed address.

        Firmware URL/form dispatch tables commonly mix data pointers and
        executable function pointers.  This reports the neutral word layout;
        it does not score entries or assign vulnerability semantics.
        """
        if type(address) is not int or address <= 0 or address % 4:
            raise ValueError("data table context requires a positive "
                             "4-byte-aligned address")
        homes = [segment for segment in self.load_segments()
                 if segment["vaddr"] <= address <
                 segment["vaddr"] + segment["filesz"]]
        if not homes:
            raise ValueError("data table context address is not file-backed")
        segment = homes[0]
        segment_start = segment["vaddr"]
        segment_end = segment["vaddr"] + segment["filesz"]
        start = max(segment_start, address - DATA_TABLE_CONTEXT_RADIUS * 4)
        end = min(segment_end, address + (DATA_TABLE_CONTEXT_RADIUS + 1) * 4)
        executable = self.executable_segments()

        def executable_home(value: int) -> dict | None:
            return next((item for item in executable
                         if item["vaddr"] <= value <
                         item["vaddr"] + item["filesz"]), None)

        words = []
        for vaddr in range(start, end, 4):
            value = self.read_word(vaddr)
            if value is None:
                continue
            item = {"vaddr": vaddr, "value": value}
            ascii_value = self._ascii_at(value)
            if ascii_value is not None:
                item["classification"] = "ascii_pointer"
                item["ascii"] = ascii_value
                words.append(item)
                continue
            execution_home = executable_home(value) \
                if value % 4 == 0 and value > 0 else None
            if execution_home is not None:
                item["classification"] = "executable_pointer"
                item["target_segment_flags"] = execution_home["flags"]
                function = self.containing_function(value)
                if function is not None:
                    item["function"] = function
                symbols = [record for record in self.symbol_records
                           if record["type"] == "STT_FUNC"
                           and record["value"] == value]
                if symbols:
                    item["symbol"] = symbols[0]["name"]
            else:
                if any(seg["vaddr"] <= value < seg["vaddr"] + seg["filesz"]
                       for seg in self.load_segments()):
                    item["classification"] = "data_pointer"
                else:
                    item["classification"] = "scalar"
            words.append(item)
        return {
            "address": address,
            "segment": {
                "vaddr": segment["vaddr"],
                "filesz": segment["filesz"],
                "flags": segment["flags"],
            },
            "start": start,
            "end": end,
            "words": words,
        }

    def containing_function(self, address: int) -> dict | None:
        """Return a bounded function interval containing an address.

        FUNC symbols are preferred.  Stripped firmware gets a conservative
        return-boundary estimate; the result explicitly marks that method so
        downstream evidence cannot pretend symbols existed.
        """
        if type(address) is not int or address <= 0 or address % 4:
            raise ValueError("function address must be a positive "
                             "4-byte-aligned address")
        homes = [record for record in self.symbol_records
                 if record["type"] == "STT_FUNC"
                 and (record["value"] == address
                      or (record["size"] and record["value"] <= address
                          < record["value"] + record["size"]))]
        homes = [record for record in homes
                 if record["size"] or self._next_symbol_address(record["value"])]
        if homes:
            record = max(homes, key=lambda item: item["value"])
            start = record["value"]
            end = (start + record["size"] if record["size"]
                   else self._next_symbol_address(start) or start + 4)
            return {"start": start, "end": max(end, address + 4),
                    "name": record["name"], "method": "symbol"}

        home = [segment for segment in self.executable_segments()
                if segment["vaddr"] <= address <
                segment["vaddr"] + segment["filesz"]]
        if not home:
            return None
        segment = home[0]
        segment_start = segment["vaddr"]
        segment_end = segment["vaddr"] + segment["filesz"]
        non_exec_alloc_sections = [
            sec.header for sec in self.sections.values()
            if (sec.header.get("sh_flags", 0) & 0x2)
            and not (sec.header.get("sh_flags", 0) & 0x4)
            and sec.header.get("sh_size", 0) > 0
        ]
        if any(hdr["sh_addr"] <= address < hdr["sh_addr"] + hdr["sh_size"]
               for hdr in non_exec_alloc_sections):
            return None
        exec_sections = [
            sec.header for sec in self.sections.values()
            if (sec.header.get("sh_flags", 0) & 0x4)
            and sec.header.get("sh_size", 0) > 0
        ]
        in_section = [
            hdr for hdr in exec_sections
            if hdr["sh_addr"] <= address < hdr["sh_addr"] + hdr["sh_size"]
        ]
        if in_section:
            sec_hdr = in_section[0]
            segment_start = max(segment_start, sec_hdr["sh_addr"])
            segment_end = min(
                segment_end, sec_hdr["sh_addr"] + sec_hdr["sh_size"])
        elif exec_sections or non_exec_alloc_sections:
            alloc_sections = exec_sections + non_exec_alloc_sections
            segment_start = max(
                [segment_start]
                + [hdr["sh_addr"] + hdr["sh_size"] for hdr in alloc_sections
                   if hdr["sh_addr"] + hdr["sh_size"] <= address])
            segment_end = min(
                [segment_end]
                + [hdr["sh_addr"] for hdr in alloc_sections
                   if hdr["sh_addr"] > address])
        starts = [candidate for candidate in self._function_start_candidates()
                  if segment_start <= candidate <= address]
        start = max(starts, default=segment_start)
        end = segment_end
        later_starts = [candidate for candidate in self._function_start_candidates()
                        if start < candidate < segment_end]
        if later_starts:
            end = min(end, min(later_starts))
        # A return boundary may narrow, but never broaden past an already
        # recovered function start.  Preserve forward local branches to cold
        # blocks within `[start, scan_end)` before closing at `jr $ra`.
        scan_end = min(end, segment_end)
        min_end = address + 4
        for candidate in range(start, scan_end - 4, 4):
            word = self.read_word(candidate)
            if word is not None and (word >> 26) in {0x01, 0x04, 0x05, 0x06, 0x07}:
                target = (candidate + 4 + (sign_extend16(word & 0xFFFF) << 2)) & 0xFFFFFFFF
                if start < target < scan_end:
                    min_end = max(min_end, target + 4)
            if self._is_return_end(candidate):
                if candidate >= address and candidate + 8 >= min_end:
                    end = min(end, candidate + 8)
                    break
                if candidate + 8 <= address and candidate + 8 >= min_end:
                    min_end = address + 4
        return {"start": start, "end": max(end, address + 4),
                "name": None,
                "method": ("start_candidate_heuristic" if starts else
                           "return_boundary_heuristic")}

    def function_calls(self, address: int) -> list[dict]:
        """List direct JAL and resolved indirect calls in a function."""
        function = self.containing_function(address)
        if function is None:
            return []
        start, end = function["start"], function["end"]
        calls: list[dict] = []
        value_names = self._dynsym_by_value()
        for site in range(start, end - 4, 4):
            word = self.read_word(site)
            if word is None or word >> 26 != OPCODE_JAL:
                continue
            target = ((site + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
            item = self.direct_call_at(site)
            item["callee"] = item.get("callee") or value_names.get(target)
            calls.append(item)
        for site in self.indirect_calls(""):
            if start <= site["vaddr"] < end:
                item = dict(site)
                item["kind"] = "indirect_jalr"
                if item.get("redirectable") is False:
                    item["patch_site_eligible"] = False
                    item["reason"] = (
                        "split lw/jalr tail is not safely replayable by the "
                        "redirect encoder")
                calls.append(item)
        return sorted(calls, key=lambda item: item["vaddr"])

    def _decoded_window(self, start: int, end: int) -> dict[int, tuple[str, str]]:
        """Decode one bounded file-backed instruction window with llvm-objdump."""
        environment = os.environ.copy()
        environment["DEBUGINFOD_URLS"] = ""
        result = subprocess.run(
            ["llvm-objdump", "-d", "--no-show-raw-insn",
             f"--start-address={start}", f"--stop-address={end}",
             str(self.path)],
            capture_output=True, text=True, timeout=15, env=environment)
        if result.returncode:
            raise ValueError("llvm-objdump inline window disassembly failed")
        decoded: dict[int, tuple[str, str]] = {}
        for line in result.stdout.splitlines():
            match = re.match(r"\s*([0-9a-fA-F]+):\s+(\S+)(?:\s+(.*))?$", line)
            if match:
                decoded[int(match.group(1), 16)] = (
                    match.group(2), match.group(3) or "")
        return decoded

    @staticmethod
    def _register_name(number: int) -> str:
        names = {
            0: "$zero", 1: "$at", 2: "$v0", 3: "$v1", 4: "$a0", 5: "$a1",
            6: "$a2", 7: "$a3", 8: "$t0", 9: "$t1", 10: "$t2", 11: "$t3",
            12: "$t4", 13: "$t5", 14: "$t6", 15: "$t7", 16: "$s0",
            17: "$s1", 18: "$s2", 19: "$s3", 20: "$s4", 21: "$s5",
            22: "$s6", 23: "$s7", 24: "$t8", 25: "$t9", 26: "$k0",
            27: "$k1", 28: "$gp", 29: "$sp", 30: "$fp", 31: "$ra",
        }
        return names.get(number, f"$r{number}")

    @staticmethod
    def _memory_operand(operands: str) -> tuple[str, str, int] | None:
        """Return ``(value_register, base_register, offset)`` for MIPS loads/stores."""
        match = re.fullmatch(
            r"(\$[a-z0-9]+),\s*(-?(?:0x[0-9a-fA-F]+|\d+))\((\$[a-z0-9]+)\)",
            operands.strip())
        if not match:
            return None
        value = int(match.group(2), 0)
        return match.group(1), match.group(3), value

    @staticmethod
    def _move_operand(operands: str) -> tuple[str, str] | None:
        match = re.fullmatch(r"(\$[a-z0-9]+),\s*(\$[a-z0-9]+)",
                             operands.strip())
        return (match.group(1), match.group(2)) if match else match

    @staticmethod
    def _alias_registers(operands: str) -> tuple[str, ...]:
        aliases = {
            "$v0": ("$2",), "$v1": ("$3",), "$a0": ("$4",), "$a1": ("$5",),
            "$a2": ("$6",), "$a3": ("$7",), "$t0": ("$8",), "$t1": ("$9",),
            "$t2": ("$10",), "$t3": ("$11",), "$t4": ("$12",),
            "$t5": ("$13",), "$t6": ("$14",), "$t7": ("$15",),
            "$s0": ("$16",), "$s1": ("$17",), "$s2": ("$18",),
            "$s3": ("$19",), "$s4": ("$20",), "$s5": ("$21",),
            "$s6": ("$22",), "$s7": ("$23",), "$t8": ("$24",),
            "$t9": ("$25",), "$gp": ("$28",), "$sp": ("$29",),
            "$fp": ("$30",), "$ra": ("$31",),
        }
        found: list[str] = []
        for match in re.findall(r"\$[a-zA-Z][a-zA-Z0-9]*|\$\d+", operands):
            found.append(match)
            found.extend(aliases.get(match, ()))
        return tuple(found)

    @classmethod
    def _canonical_register(cls, register: str) -> str:
        number = None
        if register.startswith("$") and register[1:].isdigit():
            number = int(register[1:])
        else:
            for canonical, value in enumerate(
                    "$zero,$at,$v0,$v1,$a0,$a1,$a2,$a3,$t0,$t1,$t2,$t3,"
                    "$t4,$t5,$t6,$t7,$s0,$s1,$s2,$s3,$s4,$s5,$s6,$s7,"
                    "$t8,$t9,$k0,$k1,$gp,$sp,$fp,$ra".split(",")):
                if register == value:
                    number = canonical
                    break
        if number is None or not 0 <= number <= 31:
            return register
        canonical_name = cls._register_name(number)
        return register if register == canonical_name else canonical_name

    @staticmethod
    def _branch_target(vaddr: int, word: int) -> int | None:
        opcode = word >> 26
        if opcode == 1 or opcode in BRANCH_OPCODES:
            offset = sign_extend16(word & 0xFFFF) << 2
            return (vaddr + 4 + offset) & 0xFFFFFFFF
        if opcode in {0x02, 0x03}:
            return ((vaddr + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
        return None
