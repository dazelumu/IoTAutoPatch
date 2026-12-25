"""ARM32/EABI5 little-endian ELF analysis and repair backend."""
from __future__ import annotations

import os
import struct
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from ..errors import RepairError
from .arm32_dataflow import Arm32DataflowMixin
from .arm32_encoding import (
    ARM_NOP,
    decode_branch_target,
    decode_data_proc,
    decode_ldr_str,
    decode_pc_relative_ldr,
    is_bl,
    is_blx_imm,
    is_blx_reg,
    is_bx_lr,
    is_pop_pc,
    is_push_lr,
    sign_extend,
)
from .compiler import CLANG, compile_c_object
from .names import ARCHITECTURE_CAPABILITY_SCHEMA, ARM32LE
from .platforms import ARCHITECTURE_PLATFORMS, ArchitecturePlatform

_R_ARM_JUMP_SLOT = 22


class Arm32LittleEndianBackend:
    """Capability and dispatch boundary for little-endian ARM32 EABI5."""

    name = ARM32LE
    elf_machine = "ARM"
    elf_class = "ELF32"
    endianness = "little"
    abi = "eabi5"
    byte_order = "<"
    compiler_target = ARCHITECTURE_PLATFORMS[ARM32LE].repair_compiler_target
    compiler_flags = ARCHITECTURE_PLATFORMS[ARM32LE].repair_compiler_flags
    call_sequence = "bl target (ARM state)"
    direct_redirect_sequence = "direct BL immediate target replacement"

    @property
    def platform(self) -> ArchitecturePlatform:
        """Emulator, toolchain and ELF identity facts for ``arm32le``."""
        return ARCHITECTURE_PLATFORMS[self.name]

    @property
    def qemu_user(self) -> str:
        """QEMU user-mode emulator executable for ARM32LE."""
        return self.platform.qemu_user

    def validate_repair_object(self, object_path: Path, *, mode: str = "leaf",
                               original_target: int | None = None,
                               max_code_bytes: int | None = None) -> dict:
        """Validate a compiled ARM32 repair object against relocation rules."""
        from . import arm32_implant
        return arm32_implant.validate_repair_object(
            object_path, mode=mode, original_target=original_target,
            max_code_bytes=(arm32_implant.MAX_CODE_BYTES
                            if max_code_bytes is None else max_code_bytes),
        )

    def wrapper_source(self, source: str, **geometry) -> str:
        """Append the PIC ARM32 AAPCS trampoline to model wrapper C."""
        from .arm32_implant import wrapper_source
        return wrapper_source(source, **geometry)

    def relocate_implant(self, implant: bytearray, implant_vaddr: int, *,
                         external_targets: dict[int, int],
                         branches: list[dict], jumps: list[dict]) -> None:
        """Rebase ARM32 PC-relative branches at final implant address."""
        from .arm32_implant import relocate_implant
        relocate_implant(
            implant, implant_vaddr, external_targets=external_targets,
            branches=branches, jumps=jumps,
        )

    def patch_original_callee_load(self, data: bytearray, wrapper_off: int,
                                   trampoline_size: int,
                                   expected_hex: str) -> tuple[int, int]:
        """ARM32 direct wrappers patch PC-relative ``B`` via ``build_patch_trampoline``."""
        del data, wrapper_off, trampoline_size, expected_hex
        return 0, 0

    def build_patch_trampoline(self, site: dict, operation: str,
                               implant_address: int, **kwargs) -> dict:
        """Emit a controller-proven ARM32 structured gate or wrapper trampoline."""
        from .arm32_implant import build_arm_trampoline
        return build_arm_trampoline(
            site, operation, implant_address,
            entry_offset=int(kwargs.get("entry_offset", 0)),
        )

    def validate_trampoline_code(self, code: bytes, implant_vaddr: int) -> None:
        """Prove injected ARM32 code is word-aligned and trap-free."""
        from .arm32_implant import validate_trampoline_code
        validate_trampoline_code(code, implant_vaddr)

    def capability_report(self) -> dict:
        """Describe ELF identity, call sequences and compiler config for ``arm32le``."""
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
                "call_sequences": [self.call_sequence],
                "redirect_encoder": True,
                "direct_redirect_sequence": self.direct_redirect_sequence,
                "implant_region": True,
                "leaf_function_abi": True,
            },
            "compiler": {
                "target": self.compiler_target,
                "flags": list(self.compiler_flags),
            },
            "unsupported": ["thumb-call-sites", "arm-be8", "hard-float-vfp-args"],
        }

    def analyze_elf(self, path: Path) -> Arm32ElfAnalysis:
        """Open a little-endian ARM32 ELF file for read-only analysis."""
        return Arm32ElfAnalysis(path)

    def register_patch_site(self, analysis: Arm32ElfAnalysis, address: int) -> dict:
        """Validate and describe one ARM-state ``bl`` patch site."""
        return analysis.indirect_call_at(address)

    def encode_redirect(self, site: dict, implant_address: int) -> bytes:
        """Encode 4-byte ARM ``bl implant_address`` for a ``direct_bl`` site."""
        from .arm32_encoding import encode_bl
        if not isinstance(site, dict) or site.get("sequence") != "direct_bl":
            raise ValueError("ARM32 redirect requires a direct_bl patch site")
        vaddr = site.get("redirect_vaddr", site.get("vaddr"))
        if not isinstance(vaddr, int):
            raise ValueError("patch site must contain redirect_vaddr")
        return encode_bl(vaddr, implant_address)

    def find_implant_region(self, analysis: Arm32ElfAnalysis, size: int) -> dict:
        """Locate an executable padding block large enough for ``size`` bytes."""
        return analysis.padding_region(size)

    def compile_repair(self, source: str, workdir: Path,
                       deadline: float | None = None) -> Path:
        """Compile freestanding ARMv5TE ARM-state repair C to an object file."""
        return compile_c_object(
            source, workdir,
            compiler_target=self.compiler_target,
            compiler_flags=self.compiler_flags,
            deadline=deadline,
            clang=CLANG,
        )


class Arm32ElfAnalysis(Arm32DataflowMixin):
    """Read-only ELF32 ARM EABI5 inspector with strip-safe literal/PLT support."""

    byte_order = "<"

    def __init__(self, path: Path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self._stream = self.path.open("rb")
        try:
            self.elf = ELFFile(self._stream)
        except Exception:
            self._stream.close()
            raise
        if (self.elf.elfclass != 32 or not self.elf.little_endian
                or self.elf.header["e_machine"] != "EM_ARM"):
            self._stream.close()
            raise RepairError(
                "unsupported_architecture",
                f"Expected little-endian ELF32 ARM target: {self.path}",
            )
        self.sections = {sec.name: sec.header for sec in self.elf.iter_sections()}
        self.symbols: dict[str, int] = {}
        self.symbol_records: list[dict] = []
        seen_symbols: set[tuple] = set()
        for sh_type in ("SHT_SYMTAB", "SHT_DYNSYM"):
            for section in self.elf.iter_sections():
                if section.header["sh_type"] != sh_type:
                    continue
                for symbol in section.iter_symbols():
                    if symbol.name and symbol["st_value"]:
                        val = int(symbol["st_value"])
                        self.symbols.setdefault(symbol.name, val)
                        record = {
                            "name": symbol.name,
                            "value": val,
                            "size": int(symbol["st_size"]),
                            "type": symbol["st_info"]["type"],
                            "bind": symbol["st_info"]["bind"],
                        }
                        identity = tuple(record.values())
                        if identity not in seen_symbols:
                            seen_symbols.add(identity)
                            self.symbol_records.append(record)
        self.symbol_records.sort(key=lambda item: (item["value"], item["name"]))
        self._plt_stub_map_cache: dict[int, str] | None = None
        self._dynsym_by_value_cache: dict[int, str] | None = None
        self._literal_pool_cache: set[int] | None = None
        self._thumb_ranges_cache: list[tuple[int, int]] | None = None
        self._all_bl_calls_cache: list[dict] | None = None
        self._func_starts_cache: list[int] | None = None

    def close(self) -> None:
        """Close the underlying ELF file stream."""
        if self._stream is not None and not self._stream.closed:
            self._stream.close()

    def __enter__(self) -> Arm32ElfAnalysis:
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def load_segments(self) -> list[dict]:
        """Return PT_LOAD segments matching MIPS analysis field names."""
        segments: list[dict] = []
        for idx, seg in enumerate(self.elf.iter_segments()):
            if seg.header["p_type"] != "PT_LOAD":
                continue
            segments.append({
                "index": idx,
                "offset": int(seg.header["p_offset"]),
                "vaddr": int(seg.header["p_vaddr"]),
                "paddr": int(seg.header["p_paddr"]),
                "filesz": int(seg.header["p_filesz"]),
                "memsz": int(seg.header["p_memsz"]),
                "flags": int(seg.header["p_flags"]),
                "align": int(seg.header["p_align"]),
            })
        return segments

    def executable_segments(self) -> list[dict]:
        """Return executable PT_LOAD segments (``PF_X``)."""
        return [seg for seg in self.load_segments() if seg["flags"] & 0x1]

    def vaddr_to_offset(self, vaddr: int) -> int | None:
        """Translate a virtual address to file offset when file-backed."""
        for seg in self.load_segments():
            start = seg["vaddr"]
            if start <= vaddr < start + seg["filesz"]:
                return seg["offset"] + (vaddr - start)
        return None

    def bytes_at(self, vaddr: int, size: int) -> bytes:
        """Read ``size`` file-backed bytes starting at ``vaddr``."""
        off = self.vaddr_to_offset(vaddr)
        if off is None:
            return b""
        return self.data[off:off + size]

    def read_word(self, vaddr: int) -> int | None:
        """Read one 32-bit little-endian word at ``vaddr``, or None."""
        raw = self.bytes_at(vaddr, 4)
        if len(raw) != 4:
            return None
        return struct.unpack("<I", raw)[0]

    def symbol(self, name: str) -> dict | None:
        """Find exact symbol record by name across ``.dynsym`` and ``.symtab``."""
        for sec in self.elf.iter_sections():
            if sec.header["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB"):
                for sym in sec.iter_symbols():
                    if sym.name == name:
                        return {
                            "name": sym.name,
                            "value": int(sym["st_value"]),
                            "size": int(sym["st_size"]),
                            "type": sym["st_info"]["type"],
                            "section": sym["st_shndx"],
                        }
        return None

    def matching_symbols(self, contains: str) -> list[dict]:
        """List symbol records whose name contains ``contains``."""
        found: list[dict] = []
        seen: set[tuple[str, int]] = set()
        for sec in self.elf.iter_sections():
            if sec.header["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB"):
                for sym in sec.iter_symbols():
                    if sym.name and contains in sym.name:
                        key = (sym.name, int(sym["st_value"]))
                        if key in seen:
                            continue
                        seen.add(key)
                        found.append({
                            "name": sym.name,
                            "value": int(sym["st_value"]),
                            "value_hex": f"0x{int(sym['st_value']):08x}",
                            "size": int(sym["st_size"]),
                            "type": sym["st_info"]["type"],
                        })
        return sorted(found, key=lambda item: (item["value"], item["name"]))

    def ascii_matches(self, text: str) -> list[int]:
        """Locate virtual addresses of ASCII occurrences across readable LOAD segments."""
        needle = text.encode("utf-8")
        hits: list[int] = []
        for seg in self.load_segments():
            if not seg["filesz"]:
                continue
            chunk = self.data[seg["offset"]:seg["offset"] + seg["filesz"]]
            pos = 0
            while True:
                idx = chunk.find(needle, pos)
                if idx < 0:
                    break
                hits.append(seg["vaddr"] + idx)
                pos = idx + 1
        return sorted(set(hits))

    def enclosing_ascii_string(self, address: int, *, max_scan: int = 256) -> dict | None:
        """Recover the NUL-delimited C string enclosing ``address``."""
        off = self.vaddr_to_offset(address)
        if off is None:
            return None
        seg = next((s for s in self.load_segments()
                    if s["offset"] <= off < s["offset"] + s["filesz"]), None)
        if seg is None:
            return None
        seg_start = seg["offset"]
        seg_end = seg["offset"] + seg["filesz"]
        left = off
        while left > max(seg_start, off - max_scan) and self.data[left - 1] != 0:
            left -= 1
        right = off
        while right < min(seg_end, off + max_scan) and self.data[right] != 0:
            right += 1
        raw = self.data[left:right]
        if not raw or any(b < 0x20 or b >= 0x7F for b in raw):
            return None
        start_vaddr = seg["vaddr"] + (left - seg["offset"])
        return {
            "start": start_vaddr,
            "start_hex": f"0x{start_vaddr:08x}",
            "text": raw.decode("ascii", errors="ignore"),
            "aligned": start_vaddr % 4 == 0,
        }

    def relocations(self, contains: str = "") -> list[dict]:
        """List dynamic/static relocations matching ``contains``."""
        items: list[dict] = []
        for sec in self.elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            symtab = self.elf.get_section(sec.header["sh_link"])
            for rel in sec.iter_relocations():
                name = symtab.get_symbol(rel["r_info_sym"]).name
                if contains and contains not in name:
                    continue
                items.append({
                    "section": sec.name,
                    "offset": int(rel["r_offset"]),
                    "offset_hex": f"0x{int(rel['r_offset']):08x}",
                    "type": int(rel["r_info_type"]),
                    "name": name,
                })
        return items

    def _rel_plt_got_map(self) -> dict[int, str]:
        mapping: dict[int, str] = {}
        for sec in self.elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            if sec.name not in (".rel.plt", ".rela.plt", ".rel.dyn", ".rela.dyn"):
                continue
            symtab = self.elf.get_section(sec.header["sh_link"])
            for rel in sec.iter_relocations():
                name = symtab.get_symbol(rel["r_info_sym"]).name
                if not name:
                    continue
                if sec.name in (".rel.plt", ".rela.plt") \
                        or int(rel["r_info_type"]) == _R_ARM_JUMP_SLOT:
                    mapping[int(rel["r_offset"])] = name
        return mapping

    def _plt_stub_map(self) -> dict[int, str]:
        """Map ARM PLT stub entry virtual addresses to external symbol names."""
        if self._plt_stub_map_cache is not None:
            return self._plt_stub_map_cache
        plt = self.sections.get(".plt")
        if plt is None or not plt["sh_size"]:
            self._plt_stub_map_cache = {}
            return self._plt_stub_map_cache
        got_map = self._rel_plt_got_map()
        mapping: dict[int, str] = {}
        start = int(plt["sh_addr"])
        end = start + int(plt["sh_size"])
        cursor = start
        while cursor + 12 <= end:
            w0 = self.read_word(cursor)
            w1 = self.read_word(cursor + 4)
            w2 = self.read_word(cursor + 8)
            if w0 is not None and w1 is not None and w2 is not None:
                # 12-byte stub: add ip, pc, #i0; add ip, ip, #i1; ldr pc, [ip, #i2]!
                d0 = decode_data_proc(w0)
                d1 = decode_data_proc(w1)
                l2 = decode_ldr_str(w2)
                if (d0 and d0["op"] == "add" and d0["rd"] == 12 and d0["rn"] == 15
                        and d0["imm"] is not None
                        and d1 and d1["op"] == "add" and d1["rd"] == 12 and d1["rn"] == 12
                        and d1["imm"] is not None
                        and l2 and l2["load"] and l2["rd"] == 15 and l2["rn"] == 12
                        and l2["offset"] is not None):
                    slot = (cursor + 8 + d0["imm"] + d1["imm"] + l2["offset"]) & 0xFFFFFFFF
                    if slot in got_map:
                        mapping[cursor] = got_map[slot]
                        cursor += 12
                        continue
                # 16-byte stub: ldr ip, [pc, #4]; add ip, pc, ip; ldr pc, [ip]; .word off
                if cursor + 16 <= end and w0 == 0xE59FC004 and w1 == 0xE08FC00C \
                        and w2 == 0xE59CF000:
                    w3 = self.read_word(cursor + 12)
                    if w3 is not None:
                        slot = (cursor + 12 + sign_extend(w3, 32)) & 0xFFFFFFFF
                        if slot in got_map:
                            mapping[cursor] = got_map[slot]
                            cursor += 16
                            continue
            cursor += 4
        self._plt_stub_map_cache = mapping
        return mapping

    def _dynsym_by_value(self) -> dict[int, str]:
        if self._dynsym_by_value_cache is not None:
            return self._dynsym_by_value_cache
        mapping: dict[int, str] = {}
        for sec in self.elf.iter_sections():
            if sec.header["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB"):
                for sym in sec.iter_symbols():
                    val = int(sym["st_value"])
                    if sym.name and val and not sym.name.startswith("$"):
                        mapping.setdefault(val & ~1, sym.name)
        self._dynsym_by_value_cache = mapping
        return mapping

    def _thumb_ranges(self) -> list[tuple[int, int]]:
        if self._thumb_ranges_cache is not None:
            return self._thumb_ranges_cache
        ranges: list[tuple[int, int]] = []
        for sec in self.elf.iter_sections():
            if sec.header["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB"):
                for sym in sec.iter_symbols():
                    val = int(sym["st_value"])
                    size = int(sym["st_size"])
                    if sym["st_info"]["type"] == "STT_FUNC" and (val & 1) and size > 0:
                        ranges.append((val & ~1, (val & ~1) + size))
        self._thumb_ranges_cache = ranges
        return ranges

    def _is_thumb_addr(self, vaddr: int) -> bool:
        return bool(vaddr & 1) or any(s <= vaddr < e for s, e in self._thumb_ranges())

    def _code_scan_bounds(self) -> tuple[int, int]:
        text = self.sections.get(".text")
        if text is not None and text["sh_size"]:
            return int(text["sh_addr"]), int(text["sh_addr"]) + int(text["sh_size"])
        exec_segs = self.executable_segments()
        if not exec_segs:
            return 0, 0
        return exec_segs[0]["vaddr"], exec_segs[0]["vaddr"] + exec_segs[0]["filesz"]

    def _literal_pool_vaddrs(self) -> set[int]:
        """Collect virtual addresses targeted as inline literal pool words."""
        if self._literal_pool_cache is not None:
            return self._literal_pool_cache
        pool: set[int] = set()
        # Honor ARM ELF mapping symbols ($d .. next $a/$t) when present.
        markers: list[tuple[int, str]] = []
        symtab = self.elf.get_section_by_name(".symtab")
        if symtab is not None:
            for sym in symtab.iter_symbols():
                if sym.name in ("$a", "$d", "$t") or sym.name.startswith(("$a.", "$d.", "$t.")):
                    markers.append((int(sym["st_value"]), sym.name[:2]))
        if markers:
            markers.sort()
            text_start, text_end = self._code_scan_bounds()
            for idx, (addr, kind) in enumerate(markers):
                if kind != "$d" or not (text_start <= addr < text_end):
                    continue
                stop = markers[idx + 1][0] if idx + 1 < len(markers) else text_end
                for p in range(addr, min(stop, text_end), 4):
                    pool.add(p)
        for seg in self.executable_segments():
            start, end = seg["vaddr"], seg["vaddr"] + seg["filesz"]
            for addr in range(start, end - 3, 4):
                if addr in pool:
                    continue
                word = self.read_word(addr)
                if word is None:
                    continue
                pc_ldr = decode_pc_relative_ldr(word, addr)
                if pc_ldr is not None:
                    lit = pc_ldr[1]
                    if start <= lit < end:
                        pool.add(lit)
        self._literal_pool_cache = pool
        return pool

    def _scan_bl_calls(self) -> list[dict]:
        if self._all_bl_calls_cache is not None:
            return self._all_bl_calls_cache
        plt_map = self._plt_stub_map()
        dynsym = self._dynsym_by_value()
        pool = self._literal_pool_vaddrs()
        pos_indep = self.elf.header["e_type"] == "ET_DYN"
        plt_hdr = self.sections.get(".plt")
        plt_range = (
            (int(plt_hdr["sh_addr"]), int(plt_hdr["sh_addr"]) + int(plt_hdr["sh_size"]))
            if plt_hdr is not None else (-1, -1)
        )
        sites: list[dict] = []
        text_hdr = self.sections.get(".text")
        ranges = (
            [(int(text_hdr["sh_addr"]), int(text_hdr["sh_addr"]) + int(text_hdr["sh_size"]))]
            if text_hdr is not None and text_hdr["sh_size"]
            else [(s["vaddr"], s["vaddr"] + s["filesz"]) for s in self.executable_segments()]
        )
        for start, end in ranges:
            for addr in range(start, end - 3, 4):
                if addr in pool or plt_range[0] <= addr < plt_range[1]:
                    continue
                if self._is_thumb_addr(addr):
                    continue
                word = self.read_word(addr)
                if word is None or not is_bl(word):
                    continue
                target = decode_branch_target(word, addr)
                if target is None or self.vaddr_to_offset(target) is None:
                    continue
                callee = plt_map.get(target) or dynsym.get(target)
                if callee is None:
                    continue
                raw = self.bytes_at(addr, 4)
                sites.append({
                    "vaddr": addr,
                    "vaddr_hex": f"0x{addr:08x}",
                    "site_hex": raw.hex(),
                    "bytes_hex": raw.hex(),
                    "sequence": "direct_bl",
                    "kind": "direct_bl",
                    "redirectable": True,
                    "redirect_vaddr": addr,
                    "redirect_span": 4,
                    "target": target,
                    "target_hex": f"0x{target:08x}",
                    "callee": callee,
                    "position_independent": pos_indep,
                    "replayed_gap_hex": "",
                    "replayed_delay_hex": "",
                    "preserved_delay_hex": "",
                })
        self._all_bl_calls_cache = sites
        return sites

    def direct_call_at(self, vaddr: int) -> dict:
        """Validate and describe one ARM-state ``bl`` patch site."""
        if type(vaddr) is not int or vaddr <= 0 or vaddr % 4:
            raise ValueError("patch site must be a positive 4-byte-aligned address")
        if self._is_thumb_addr(vaddr) or vaddr in self._literal_pool_vaddrs():
            raise ValueError("ARM32 phase 1 does not support Thumb or literal-pool addresses")
        word = self.read_word(vaddr)
        if word is None:
            raise ValueError("patch site is not file-backed executable code")
        if is_blx_imm(word) or is_blx_reg(word) is not None:
            raise ValueError("BLX instructions require Thumb or indirect support (phase 2)")
        if not is_bl(word):
            raise ValueError("patch site is not an ARM BL instruction")
        target = decode_branch_target(word, vaddr)
        if target is None or self.vaddr_to_offset(target) is None:
            raise ValueError("direct BL target is not inside a file-backed segment")
        if target & 1:
            raise ValueError("Thumb callee targets are unsupported in arm32le phase 1")
        callee = self._plt_stub_map().get(target) or self._dynsym_by_value().get(target)
        raw = self.bytes_at(vaddr, 4)
        return {
            "vaddr": vaddr,
            "vaddr_hex": f"0x{vaddr:08x}",
            "site_hex": raw.hex(),
            "bytes_hex": raw.hex(),
            "sequence": "direct_bl",
            "kind": "direct_bl",
            "redirectable": True,
            "redirect_vaddr": vaddr,
            "redirect_span": 4,
            "target": target,
            "target_hex": f"0x{target:08x}",
            "callee": callee,
            "position_independent": self.elf.header["e_type"] == "ET_DYN",
            "replayed_gap_hex": "",
            "replayed_delay_hex": "",
            "preserved_delay_hex": "",
        }

    def indirect_calls(self, contains: str) -> list[dict]:
        """List resolved ARM32 PLT/symbol ``bl`` call sites matching ``contains``."""
        return [s for s in self._scan_bl_calls() if contains in (s.get("callee") or "")]

    def indirect_call_at(self, vaddr: int) -> dict:
        """Validate and return description for patch site at ``vaddr``."""
        return self.direct_call_at(vaddr)

    def direct_callers(self, target: int) -> list[dict]:
        """List all ARM ``bl`` call sites targeting ``target``."""
        hits: list[dict] = []
        pool = self._literal_pool_vaddrs()
        for seg in self.executable_segments():
            for addr in range(seg["vaddr"], seg["vaddr"] + seg["filesz"] - 3, 4):
                if addr in pool or self._is_thumb_addr(addr):
                    continue
                word = self.read_word(addr)
                if word is not None and is_bl(word) and decode_branch_target(word, addr) == target:
                    hits.append({"vaddr": addr, "vaddr_hex": f"0x{addr:08x}", "target": target})
        return hits

    def data_references(self, address: int) -> list[dict]:
        """Recover PC-relative literal pool, PIC ``add pc``, and 2-step ``GOTOFF`` references."""
        if type(address) is not int or address <= 0:
            raise ValueError("data reference target must be a positive address")
        refs: list[dict] = []
        seen: set[int] = set()
        pool = self._literal_pool_vaddrs()
        got_hdr = self.sections.get(".got")
        got_base = int(got_hdr["sh_addr"]) if got_hdr is not None and got_hdr["sh_addr"] else None
        text_hdr = self.sections.get(".text")
        ranges = (
            [(int(text_hdr["sh_addr"]), int(text_hdr["sh_addr"]) + int(text_hdr["sh_size"]))]
            if text_hdr is not None and text_hdr["sh_size"]
            else [(s["vaddr"], s["vaddr"] + s["filesz"]) for s in self.executable_segments()]
        )
        for start, end in ranges:
            pic_bases: dict[int, int] = {}
            for addr in range(start, end - 3, 4):
                if addr in pool:
                    continue
                word = self.read_word(addr)
                if word is None:
                    continue
                if is_push_lr(word):
                    pic_bases.clear()
                    continue
                if is_bl(word) or is_blx_imm(word):
                    for clobber_reg in (0, 1, 2, 3, 12):
                        pic_bases.pop(clobber_reg, None)
                    continue
                pc_ldr = decode_pc_relative_ldr(word, addr)
                if pc_ldr is None:
                    continue
                rd, lit_vaddr = pc_ldr
                val = self.read_word(lit_vaddr)
                if val is None:
                    continue
                if val == address and addr not in seen:
                    seen.add(addr)
                    refs.append({
                        "vaddr": addr, "vaddr_hex": f"0x{addr:08x}",
                        "kind": "pc_literal_load", "register": rd, "target": address,
                    })
                    continue
                signed_val = sign_extend(val, 32)
                for cursor in range(addr + 4, min(end - 3, addr + 32), 4):
                    if cursor in pool:
                        continue
                    nxt = self.read_word(cursor)
                    if nxt is None:
                        break
                    dp = decode_data_proc(nxt)
                    if not dp or dp["op"] != "add":
                        continue
                    if (dp["rn"] == 15 and dp["rm"] == rd) or (dp["rn"] == rd and dp["rm"] == 15):
                        computed = (cursor + 8 + signed_val) & 0xFFFFFFFF
                        pic_bases[dp["rd"]] = computed
                        if computed == address and cursor not in seen:
                            seen.add(cursor)
                            refs.append({
                                "vaddr": cursor, "vaddr_hex": f"0x{cursor:08x}",
                                "ldr_vaddr": addr, "kind": "pic_pc_add",
                                "register": dp["rd"], "target": address,
                            })
                        break
                    if (dp["rn"] in pic_bases and dp["rm"] == rd) or (dp["rm"] in pic_bases and dp["rn"] == rd):
                        base_reg = dp["rn"] if dp["rm"] == rd else dp["rm"]
                        computed = (pic_bases[base_reg] + signed_val) & 0xFFFFFFFF
                        if computed == address and cursor not in seen:
                            seen.add(cursor)
                            refs.append({
                                "vaddr": cursor, "vaddr_hex": f"0x{cursor:08x}",
                                "ldr_vaddr": addr, "kind": "pic_gotoff_add",
                                "register": dp["rd"], "base_register": base_reg,
                                "target": address,
                            })
                        break
                    if (
                        got_base is not None
                        and dp["rn"] != 15
                        and dp["rm"] != 15
                        and (dp["rn"] == rd or dp["rm"] == rd)
                        and ((got_base + signed_val) & 0xFFFFFFFF) == address
                        and cursor not in seen
                    ):
                        seen.add(cursor)
                        refs.append({
                            "vaddr": cursor, "vaddr_hex": f"0x{cursor:08x}",
                            "ldr_vaddr": addr, "kind": "pic_gotoff_add",
                            "register": dp["rd"], "target": address,
                        })
                        break
        return refs

    def _ascii_at(self, vaddr: int) -> str | None:
        """Read a bounded printable ASCII C-string at ``vaddr``, or None."""
        raw = self.bytes_at(vaddr, 64)
        if not raw:
            return None
        end = raw.find(b"\x00")
        if end < 0:
            return None
        text = raw[:end]
        if not text or not all(32 <= b < 127 for b in text):
            return None
        return text.decode("ascii")

    def data_table_context(self, address: int) -> dict:
        """Decode a bounded word window around one file-backed address."""
        if type(address) is not int or address <= 0 or address % 4:
            raise ValueError(
                "data table context requires a positive 4-byte-aligned address")
        homes = [segment for segment in self.load_segments()
                 if segment["vaddr"] <= address <
                 segment["vaddr"] + segment["filesz"]]
        if not homes:
            raise ValueError("data table context address is not file-backed")
        segment = homes[0]
        segment_start = segment["vaddr"]
        segment_end = segment["vaddr"] + segment["filesz"]
        start = max(segment_start, address - 16 * 4)
        end = min(segment_end, address + 17 * 4)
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
            execution_home = (
                executable_home(value) if value % 4 == 0 and value > 0 else None)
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
            elif any(seg["vaddr"] <= value < seg["vaddr"] + seg["filesz"]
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

    def _function_start_candidates(self) -> list[int]:
        if self._func_starts_cache is not None:
            return self._func_starts_cache
        starts: set[int] = set()
        for sec in self.elf.iter_sections():
            if sec.header["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB"):
                for sym in sec.iter_symbols():
                    if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]:
                        starts.add(int(sym["st_value"]) & ~1)
        pool = self._literal_pool_vaddrs()
        text = self.sections.get(".text")
        if text is not None and text["sh_size"]:
            s, e = int(text["sh_addr"]), int(text["sh_addr"]) + int(text["sh_size"])
            for addr in range(s, e - 3, 4):
                if addr in pool or self._is_thumb_addr(addr):
                    continue
                word = self.read_word(addr)
                if word is not None and is_push_lr(word):
                    starts.add(addr)
        self._func_starts_cache = sorted(starts)
        return self._func_starts_cache

    def containing_function(self, address: int) -> dict | None:
        """Recover enclosing ARM function boundaries around ``address``."""
        if self._is_thumb_addr(address):
            return None
        exec_segs = self.executable_segments()
        seg = next((s for s in exec_segs
                    if s["vaddr"] <= address < s["vaddr"] + s["filesz"]), None)
        if seg is None:
            return None
        seg_start, seg_end = seg["vaddr"], seg["vaddr"] + seg["filesz"]
        text = self.sections.get(".text")
        if text is not None and text["sh_addr"] <= address < text["sh_addr"] + text["sh_size"]:
            seg_start = max(seg_start, int(text["sh_addr"]))
            seg_end = min(seg_end, int(text["sh_addr"]) + int(text["sh_size"]))
        candidates = self._function_start_candidates()
        starts = [c for c in candidates if seg_start <= c <= address]
        start = max(starts, default=seg_start)
        later = [c for c in candidates if start < c < seg_end]
        end = min(later, default=seg_end)
        pool = self._literal_pool_vaddrs()
        min_end = address + 4
        for cur in range(start, min(end, seg_end) - 3, 4):
            if cur in pool:
                continue
            word = self.read_word(cur)
            if word is None or word == ARM_NOP:
                continue
            target = decode_branch_target(word, cur)
            if target is not None and not is_bl(word) and not is_blx_imm(word):
                if start < target < end:
                    min_end = max(min_end, target + 4)
            if (is_pop_pc(word) or is_bx_lr(word)) and cur >= address and cur + 4 >= min_end:
                end = min(end, cur + 4)
                break
        sym_name = self._dynsym_by_value().get(start)
        return {
            "start": start,
            "end": max(end, address + 4),
            "name": sym_name,
            "method": "start_candidate_heuristic" if starts else "return_boundary_heuristic",
        }

    def function_calls(self, address: int) -> list[dict]:
        """List all ARM-state ``bl`` calls inside the function enclosing ``address``."""
        func = self.containing_function(address)
        if func is None:
            return []
        start, end = func["start"], func["end"]
        pool = self._literal_pool_vaddrs()
        calls: list[dict] = []
        for site in range(start, end - 3, 4):
            if site in pool or self._is_thumb_addr(site):
                continue
            word = self.read_word(site)
            if word is not None and is_bl(word):
                try:
                    calls.append(self.direct_call_at(site))
                except ValueError:
                    continue
        return sorted(calls, key=lambda item: item["vaddr"])

    def disassemble(self, address: int, count: int = 32) -> list[dict]:
        """Disassemble ``count`` ARM instructions starting at ``address`` using llvm-objdump."""
        end = address + count * 4
        env = os.environ.copy()
        env["DEBUGINFOD_URLS"] = ""
        proc = subprocess.run(
            ["llvm-objdump", "-d", "--triple=armv5te", "--no-show-raw-insn",
             f"--start-address={address}", f"--stop-address={end}", str(self.path)],
            capture_output=True, text=True, timeout=15, env=env, check=False,
        )
        if proc.returncode != 0:
            raise ValueError(f"llvm-objdump disassembly failed: {proc.stderr[:200]}")
        out: list[dict] = []
        for line in proc.stdout.splitlines():
            parts = line.strip().split(":", 1)
            if len(parts) == 2:
                try:
                    addr = int(parts[0], 16)
                except ValueError:
                    continue
                out.append({"vaddr": addr, "vaddr_hex": f"0x{addr:08x}",
                            "text": parts[1].strip()})
        return out


ARM32LE_BACKEND = Arm32LittleEndianBackend()
