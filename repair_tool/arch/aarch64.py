"""AArch64 little-endian (ELF64 / AAPCS64) analysis and repair backend."""
from __future__ import annotations

import os
import struct
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from ..errors import RepairError
from .aarch64_encoding import (
    A64_NOP,
    REGISTER_NAMES,
    decode_add_sub_imm,
    decode_adrp,
    decode_branch_target,
    decode_cond_branch_target,
    decode_ldr_str_uimm,
    decode_mov_reg,
    decode_movz_movk_movn,
    decode_sp_adjust,
    decode_sp_buffer_ref,
    decode_stp_ldp,
    encode_bl,
    is_bl,
    is_br,
    is_ret,
)
from .compiler import CLANG, compile_c_object
from .ir_dataflow import AARCH64_AAPCS64_ABI, MicroOp, ir_analyze_call_arguments, ir_analyze_frame_buffers
from .names import AARCH64LE, ARCHITECTURE_CAPABILITY_SCHEMA
from .platforms import ARCHITECTURE_PLATFORMS, ArchitecturePlatform

_R_AARCH64_JUMP_SLOT = 1026


class AArch64LittleEndianBackend:
    """Capability and dispatch boundary for little-endian AArch64 ELF64 targets."""

    name = AARCH64LE
    elf_machine = "AArch64"
    elf_class = "ELF64"
    endianness = "little"
    abi = "aapcs64"
    byte_order = "<"
    compiler_target = ARCHITECTURE_PLATFORMS[AARCH64LE].repair_compiler_target
    compiler_flags = ARCHITECTURE_PLATFORMS[AARCH64LE].repair_compiler_flags
    call_sequence = "bl target (A64)"
    direct_redirect_sequence = "direct BL immediate target replacement"

    @property
    def platform(self) -> ArchitecturePlatform:
        """Emulator, toolchain and ELF identity facts for ``aarch64le``."""
        return ARCHITECTURE_PLATFORMS[self.name]

    @property
    def qemu_user(self) -> str:
        """QEMU user-mode emulator executable for AArch64LE."""
        return self.platform.qemu_user

    def validate_repair_object(
        self,
        object_path: Path,
        *,
        mode: str = "leaf",
        original_target: int | None = None,
        max_code_bytes: int | None = None,
    ) -> dict:
        """Validate a compiled AArch64 repair object against relocation rules."""
        from . import aarch64_implant

        return aarch64_implant.validate_repair_object(
            object_path,
            mode=mode,
            original_target=original_target,
            max_code_bytes=aarch64_implant.MAX_CODE_BYTES if max_code_bytes is None else max_code_bytes,
        )

    def wrapper_source(self, source: str, **geometry) -> str:
        """Append AAPCS64 trampoline around model wrapper C."""
        from .aarch64_implant import wrapper_source

        return wrapper_source(source, **geometry)

    def relocate_implant(
        self,
        implant: bytearray,
        implant_vaddr: int,
        *,
        external_targets: dict[int, int],
        branches: list[dict],
        jumps: list[dict],
    ) -> None:
        """Rebase AArch64 PC-relative branches at final implant address."""
        from .aarch64_implant import relocate_implant

        relocate_implant(
            implant, implant_vaddr, external_targets=external_targets, branches=branches, jumps=jumps
        )

    def patch_original_callee_load(
        self, data: bytearray, wrapper_off: int, trampoline_size: int, expected_hex: str
    ) -> tuple[int, int]:
        """AArch64 direct wrappers bind target branches in ``build_patch_trampoline``."""
        del data, wrapper_off, trampoline_size, expected_hex
        return 0, 0

    def build_patch_trampoline(
        self, site: dict, operation: str, implant_address: int, **kwargs
    ) -> dict:
        """Emit a controller-proven AArch64 structured gate or wrapper trampoline."""
        from .aarch64_implant import build_aarch64_trampoline

        return build_aarch64_trampoline(
            site, operation, implant_address, entry_offset=int(kwargs.get("entry_offset", 0))
        )

    def validate_trampoline_code(self, code: bytes, implant_vaddr: int) -> None:
        """Prove injected AArch64 machine code is word-aligned and trap-free."""
        from .aarch64_implant import validate_trampoline_code

        validate_trampoline_code(code, implant_vaddr)

    def capability_report(self) -> dict:
        """Describe ELF identity, call sequences and compiler config for ``aarch64le``."""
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
            "unsupported": ["big-endian-aarch64"],
        }

    def analyze_elf(self, path: Path) -> AArch64ElfAnalysis:
        """Open a little-endian AArch64 ELF64 file for read-only analysis."""
        return AArch64ElfAnalysis(path)

    def register_patch_site(self, analysis: AArch64ElfAnalysis, address: int) -> dict:
        """Validate and describe one AArch64 ``bl`` patch site."""
        return analysis.indirect_call_at(address)

    def encode_redirect(self, site: dict, implant_address: int) -> bytes:
        """Encode 4-byte A64 ``bl implant_address`` for a ``direct_bl`` site."""
        if not isinstance(site, dict) or site.get("sequence") != "direct_bl":
            raise ValueError("AArch64 redirect requires a direct_bl patch site")
        vaddr = site.get("redirect_vaddr", site.get("vaddr"))
        if not isinstance(vaddr, int):
            raise ValueError("patch site must contain redirect_vaddr")
        return encode_bl(vaddr, implant_address)

    def find_implant_region(self, analysis: AArch64ElfAnalysis, size: int) -> dict:
        """Locate an executable padding block large enough for ``size`` bytes."""
        return analysis.padding_region(size)

    def compile_repair(self, source: str, workdir: Path, deadline: float | None = None) -> Path:
        """Compile freestanding AArch64 repair C to an ELF64 object file."""
        return compile_c_object(
            source,
            workdir,
            compiler_target=self.compiler_target,
            compiler_flags=self.compiler_flags,
            deadline=deadline,
            clang=CLANG,
        )


class AArch64ElfAnalysis:
    """Read-only ELF64 AArch64 inspector backed by MicroIR dataflow analysis."""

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
        if (
            self.elf.elfclass != 64
            or not self.elf.little_endian
            or self.elf.header["e_machine"] != "EM_AARCH64"
        ):
            self._stream.close()
            raise RepairError(
                "unsupported_architecture",
                f"Expected little-endian ELF64 AArch64 target: {self.path}",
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
        self._all_bl_calls_cache: list[dict] | None = None
        self._func_starts_cache: list[int] | None = None

    def close(self) -> None:
        """Close the underlying ELF file stream."""
        if self._stream is not None and not self._stream.closed:
            self._stream.close()

    def __enter__(self) -> AArch64ElfAnalysis:
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def load_segments(self) -> list[dict]:
        """Return PT_LOAD segments with uniform platform-neutral field names."""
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
        """Translate a virtual address to a file offset when file-backed."""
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
        """Read one 32-bit little-endian A64 instruction word at ``vaddr``, or None."""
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
                            "value_hex": f"0x{int(sym['st_value']):x}",
                            "size": int(sym["st_size"]),
                            "type": sym["st_info"]["type"],
                        })
        return found

    def _rel_plt_got_map(self) -> dict[int, str]:
        mapping: dict[int, str] = {}
        for sec in self.elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            if sec.name not in (".rela.plt", ".rel.plt", ".rela.dyn", ".rel.dyn"):
                continue
            symtab = self.elf.get_section(sec.header["sh_link"])
            for rel in sec.iter_relocations():
                name = symtab.get_symbol(rel["r_info_sym"]).name
                if not name:
                    continue
                if sec.name in (".rela.plt", ".rel.plt") or int(rel["r_info_type"]) == _R_AARCH64_JUMP_SLOT:
                    mapping[int(rel["r_offset"])] = name
        return mapping

    def _plt_stub_map(self) -> dict[int, str]:
        """Map AArch64 16-byte PLT stubs (ADRP x16; LDR x17; ADD x16; BR x17) to symbol names."""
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
        while cursor + 16 <= end:
            w0 = self.read_word(cursor)
            w1 = self.read_word(cursor + 4)
            w3 = self.read_word(cursor + 12)
            if w0 is not None and w1 is not None and w3 is not None:
                adrp = decode_adrp(w0, cursor)
                ldr = decode_ldr_str_uimm(w1)
                br_reg = is_br(w3)
                if (
                    adrp is not None
                    and adrp["op"] == "adrp"
                    and adrp["rd"] == 16
                    and ldr is not None
                    and ldr["load"]
                    and ldr["rn"] == 16
                    and ldr["rt"] == 17
                    and br_reg == 17
                ):
                    slot = adrp["target"] + ldr["offset"]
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
                        mapping.setdefault(val, sym.name)
        self._dynsym_by_value_cache = mapping
        return mapping

    def _function_start_candidates(self) -> list[int]:
        if self._func_starts_cache is not None:
            return self._func_starts_cache
        starts: set[int] = set()
        for sec in self.elf.iter_sections():
            if sec.header["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB"):
                for sym in sec.iter_symbols():
                    if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]:
                        starts.add(int(sym["st_value"]))
        text = self.sections.get(".text")
        if text is not None and text["sh_size"]:
            s, e = int(text["sh_addr"]), int(text["sh_addr"]) + int(text["sh_size"])
            for addr in range(s, e - 3, 4):
                w = self.read_word(addr)
                if w is None:
                    continue
                pair = decode_stp_ldp(w)
                if pair is not None and not pair["load"] and pair["mode"] == "pre" and pair["rn"] == 31 and (
                    pair["rt"] == 29 or pair["rt2"] == 30
                ):
                    starts.add(addr)
                elif decode_sp_adjust(w) is not None and (addr - 4 < s or is_ret(self.read_word(addr - 4) or 0)):
                    starts.add(addr)
        self._func_starts_cache = sorted(starts)
        return self._func_starts_cache

    def containing_function(self, address: int) -> dict | None:
        """Recover enclosing AArch64 function boundaries around ``address``."""
        exec_segs = self.executable_segments()
        seg = next((s for s in exec_segs if s["vaddr"] <= address < s["vaddr"] + s["filesz"]), None)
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
        min_end = address + 4
        for cur in range(start, min(end, seg_end) - 3, 4):
            word = self.read_word(cur)
            if word is None or word == A64_NOP:
                continue
            target = decode_cond_branch_target(word, cur) or (
                decode_branch_target(word, cur) if not is_bl(word) else None
            )
            if target is not None and start < target < end:
                min_end = max(min_end, target + 4)
            if is_ret(word) and cur >= address and cur + 4 >= min_end:
                end = min(end, cur + 4)
                break
        sym_name = self._dynsym_by_value().get(start)
        return {
            "start": start,
            "end": max(end, address + 4),
            "name": sym_name,
            "method": "start_candidate_heuristic" if starts else "return_boundary_heuristic",
        }

    def direct_call_at(self, vaddr: int) -> dict:
        """Validate and describe one AArch64 ``bl`` patch site."""
        if type(vaddr) is not int or vaddr <= 0 or vaddr % 4:
            raise ValueError("patch site must be a positive 4-byte-aligned address")
        word = self.read_word(vaddr)
        if word is None:
            raise ValueError("patch site is not file-backed executable code")
        if not is_bl(word):
            raise ValueError("patch site is not an AArch64 BL instruction")
        target = decode_branch_target(word, vaddr)
        if target is None or self.vaddr_to_offset(target) is None:
            raise ValueError("direct BL target is not inside a file-backed segment")
        callee = self._plt_stub_map().get(target) or self._dynsym_by_value().get(target)
        raw = self.bytes_at(vaddr, 4)
        return {
            "vaddr": vaddr,
            "vaddr_hex": f"0x{vaddr:x}",
            "site_hex": raw.hex(),
            "bytes_hex": raw.hex(),
            "sequence": "direct_bl",
            "kind": "direct_bl",
            "redirectable": True,
            "redirect_vaddr": vaddr,
            "redirect_span": 4,
            "target": target,
            "target_hex": f"0x{target:x}",
            "callee": callee,
            "position_independent": self.elf.header["e_type"] == "ET_DYN",
            "replayed_gap_hex": "",
            "replayed_delay_hex": "",
            "preserved_delay_hex": "",
        }

    def indirect_calls(self, contains: str = "") -> list[dict]:
        """List resolved AArch64 PLT/symbol ``bl`` call sites matching ``contains``."""
        if self._all_bl_calls_cache is None:
            plt_map = self._plt_stub_map()
            dynsym = self._dynsym_by_value()
            pos_indep = self.elf.header["e_type"] == "ET_DYN"
            text_hdr = self.sections.get(".text")
            ranges = (
                [(int(text_hdr["sh_addr"]), int(text_hdr["sh_addr"]) + int(text_hdr["sh_size"]))]
                if text_hdr is not None and text_hdr["sh_size"]
                else [(s["vaddr"], s["vaddr"] + s["filesz"]) for s in self.executable_segments()]
            )
            sites: list[dict] = []
            for start, end in ranges:
                for addr in range(start, end - 3, 4):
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
                        "vaddr_hex": f"0x{addr:x}",
                        "site_hex": raw.hex(),
                        "bytes_hex": raw.hex(),
                        "sequence": "direct_bl",
                        "kind": "direct_bl",
                        "redirectable": True,
                        "redirect_vaddr": addr,
                        "redirect_span": 4,
                        "target": target,
                        "target_hex": f"0x{target:x}",
                        "callee": callee,
                        "position_independent": pos_indep,
                        "replayed_gap_hex": "",
                        "replayed_delay_hex": "",
                        "preserved_delay_hex": "",
                    })
            self._all_bl_calls_cache = sites
        return [s for s in self._all_bl_calls_cache if contains in (s.get("callee") or "")]

    def indirect_call_at(self, vaddr: int) -> dict:
        """Validate and return description for patch site at ``vaddr``."""
        return self.direct_call_at(vaddr)

    def function_calls(self, address: int) -> list[dict]:
        """List all AArch64 ``bl`` calls inside the function enclosing ``address``."""
        func = self.containing_function(address)
        if func is None:
            return []
        calls: list[dict] = []
        for site in range(func["start"], func["end"] - 3, 4):
            word = self.read_word(site)
            if word is not None and is_bl(word):
                try:
                    calls.append(self.direct_call_at(site))
                except ValueError:
                    continue
        return sorted(calls, key=lambda item: item["vaddr"])

    def _c_string_at(self, vaddr: int, *, max_len: int = 256) -> str | None:
        raw = self.bytes_at(vaddr, max_len) if self.vaddr_to_offset(vaddr) is not None else b""
        if not raw:
            return None
        nul = raw.find(b"\x00")
        if nul <= 0:
            return None
        sample = raw[:nul]
        if any(b < 0x20 or b > 0x7E for b in sample):
            return None
        return sample.decode("ascii")

    def _lift_function_ops(self, start: int, end: int) -> list[MicroOp]:
        ops: list[MicroOp] = []
        adrp_pages: dict[int, int] = {}
        mov_acc: dict[int, int] = {}
        plt_map = self._plt_stub_map()
        dynsym = self._dynsym_by_value()
        for addr in range(start, end - 3, 4):
            word = self.read_word(addr)
            if word is None:
                continue
            sp_adj = decode_sp_adjust(word)
            if sp_adj is not None:
                ops.append(MicroOp(addr, "sp_adjust", dst="sp", base="sp", imm=sp_adj))
                continue
            buf_ref = decode_sp_buffer_ref(word)
            if buf_ref is not None:
                rd, off = buf_ref
                ops.append(MicroOp(addr, "frame_addr", dst=REGISTER_NAMES[rd], base="sp", imm=off))
                continue
            adrp = decode_adrp(word, addr)
            if adrp is not None:
                rd = adrp["rd"]
                if adrp["op"] == "adrp":
                    adrp_pages[rd] = adrp["target"]
                else:
                    s = self._c_string_at(adrp["target"])
                    ops.append(MicroOp(addr, "const_val", dst=REGISTER_NAMES[rd], imm=adrp["target"], resolved_str=s))
                continue
            add_sub = decode_add_sub_imm(word)
            if add_sub is not None and add_sub["op"] == "add" and add_sub["rn"] == add_sub["rd"] and add_sub["rn"] in adrp_pages:
                target_addr = adrp_pages[add_sub["rn"]] + add_sub["imm"]
                s = self._c_string_at(target_addr)
                ops.append(MicroOp(addr, "const_val", dst=REGISTER_NAMES[add_sub["rd"]], imm=target_addr, resolved_str=s))
                continue
            mv_imm = decode_movz_movk_movn(word)
            if mv_imm is not None:
                rd = mv_imm["rd"]
                if mv_imm["op"] == "movk":
                    cur = mov_acc.get(rd, 0) & ~(0xFFFF << mv_imm["shift"])
                    val = cur | (mv_imm["imm16"] << mv_imm["shift"])
                else:
                    val = mv_imm["value"]
                mov_acc[rd] = val
                ops.append(MicroOp(addr, "const_val", dst=REGISTER_NAMES[rd], imm=val, resolved_str=self._c_string_at(val)))
                continue
            mv_reg = decode_mov_reg(word)
            if mv_reg is not None:
                ops.append(MicroOp(addr, "reg_mov", dst=REGISTER_NAMES[mv_reg["rd"]], src=REGISTER_NAMES[mv_reg["rm"]]))
                continue
            mem = decode_ldr_str_uimm(word)
            if mem is not None and mem["rn"] == 31:
                op_name = "mem_load" if mem["load"] else "mem_store"
                ops.append(MicroOp(addr, op_name, dst=REGISTER_NAMES[mem["rt"]], src=REGISTER_NAMES[mem["rt"]], base="sp", imm=mem["offset"]))
                continue
            if is_bl(word):
                target = decode_branch_target(word, addr)
                callee = (plt_map.get(target) or dynsym.get(target)) if target is not None else None
                ops.append(MicroOp(addr, "call_site", callee=callee, imm=target))
        return ops

    def stack_buffers(self, address: int) -> dict:
        """Recover local stack frame size and stack buffer slots via MicroIR."""
        func = self.containing_function(address)
        if func is None:
            return {"function": None, "frame_bytes": None, "buffers": [], "sp_offsets": []}
        ops = self._lift_function_ops(func["start"], func["end"])
        ir = ir_analyze_frame_buffers(ops, AARCH64_AAPCS64_ABI)
        return {
            "function": func,
            "frame_bytes": ir["frame_bytes"],
            "sp_offsets": ir["sp_offsets"],
            "buffers": ir["buffers"],
            "abi": ir["abi"],
        }

    def call_arguments(self, site: int, *, _include_callee_buffers: bool = True) -> dict:
        """Recover bounded static AAPCS64 argument origins at one AArch64 call site."""
        del _include_callee_buffers
        record = self.indirect_call_at(site)
        func = self.containing_function(site)
        start = int(func["start"]) if func else site
        ops = self._lift_function_ops(start, site + 4)
        ir = ir_analyze_call_arguments(ops, AARCH64_AAPCS64_ABI, site_vaddr=site, func_start=start)
        arguments: list[dict] = []
        for idx in range(6):
            arg_info = dict(ir["registers"].get(idx, {"kind": "unknown"}))
            arg_info["register"] = REGISTER_NAMES[idx]
            arguments.append({"stack_offset": None, "name": f"arg{idx}", **arg_info})
        return {
            "site": site,
            "site_hex": f"0x{site:x}",
            "call_vaddr": record.get("redirect_vaddr", site),
            "call_vaddr_hex": f"0x{record.get('redirect_vaddr', site):x}",
            "callee": record.get("callee"),
            "sequence": record.get("sequence", "direct_bl"),
            "function": func,
            "arguments": arguments,
            "frame_bytes": ir["frame_bytes"],
            "analysis": "micro_ir_forward_slice",
        }

    def data_references(self, address: int) -> list[dict]:
        """Recover ADRP+ADD / ADR / ADRP+LDR references targeting ``address``."""
        if type(address) is not int or address <= 0:
            raise ValueError("data reference target must be a positive address")
        refs: list[dict] = []
        seen: set[int] = set()
        text_hdr = self.sections.get(".text")
        ranges = (
            [(int(text_hdr["sh_addr"]), int(text_hdr["sh_addr"]) + int(text_hdr["sh_size"]))]
            if text_hdr is not None and text_hdr["sh_size"]
            else [(s["vaddr"], s["vaddr"] + s["filesz"]) for s in self.executable_segments()]
        )
        for start, end in ranges:
            adrp_pages: dict[int, int] = {}
            for addr in range(start, end - 3, 4):
                word = self.read_word(addr)
                if word is None:
                    continue
                adrp = decode_adrp(word, addr)
                if adrp is not None:
                    if adrp["op"] == "adrp":
                        adrp_pages[adrp["rd"]] = adrp["target"]
                    elif adrp["target"] == address and addr not in seen:
                        seen.add(addr)
                        refs.append({"vaddr": addr, "vaddr_hex": f"0x{addr:x}", "target": address, "kind": "adr"})
                    continue
                add_sub = decode_add_sub_imm(word)
                if add_sub is not None and add_sub["op"] == "add" and add_sub["rn"] in adrp_pages:
                    if adrp_pages[add_sub["rn"]] + add_sub["imm"] == address and addr not in seen:
                        seen.add(addr)
                        refs.append({"vaddr": addr, "vaddr_hex": f"0x{addr:x}", "target": address, "kind": "adrp_add"})
        return refs

    def redirect_words(
        self, site_vaddr: int, target_vaddr: int, *, position_independent: bool = False
    ) -> bytes:
        """Encode 4-byte PC-relative ``bl target_vaddr`` at ``site_vaddr``."""
        del position_independent
        site = self.indirect_call_at(site_vaddr)
        return encode_bl(int(site["redirect_vaddr"]), target_vaddr)

    def redirect_region(self, site_vaddr: int) -> dict:
        """Return exact 4-byte window replaced at ``site_vaddr``."""
        site = self.indirect_call_at(site_vaddr)
        return {
            "site": site_vaddr,
            "vaddr": site["redirect_vaddr"],
            "span": site["redirect_span"],
            "original_hex": self.bytes_at(site["redirect_vaddr"], site["redirect_span"]).hex(),
        }

    def padding_region(self, min_size: int) -> dict:
        """Return first executable alignment padding block with at least ``min_size`` bytes."""
        for region in self.executable_padding_regions():
            if min_size <= region["capacity"]:
                return region
        raise ValueError(f"No executable padding region >= {min_size} bytes")

    def executable_padding_regions(self, *, alignment: int = 8, page: int = 0x1000) -> list[dict]:
        """Safe aligned padding after executable LOAD segments without section overlap."""
        if alignment <= 0 or alignment & (alignment - 1):
            raise ValueError("alignment must be a positive power of two")
        loads = self.load_segments()
        executable = sorted(self.executable_segments(), key=lambda item: item["vaddr"])
        section_ranges: list[tuple[int, int]] = []
        for section in self.elf.iter_sections():
            header = section.header
            if header["sh_type"] == "SHT_NOBITS" or not header["sh_size"]:
                continue
            start = int(header["sh_offset"])
            section_ranges.append((start, start + int(header["sh_size"])))
        shoff = int(self.elf.header["e_shoff"])
        shsize = int(self.elf.header["e_shentsize"]) * int(self.elf.header["e_shnum"])
        if shoff and shsize:
            section_ranges.append((shoff, shoff + shsize))

        regions: list[dict] = []
        for segment_index, segment in enumerate(executable):
            if segment["memsz"] != segment["filesz"]:
                continue
            data_end = segment["offset"] + segment["filesz"]
            memory_end = segment["vaddr"] + segment["memsz"]
            file_limit = min(len(self.data), ((data_end + page - 1) // page) * page)
            memory_limit = segment["vaddr"] + (file_limit - segment["offset"])
            for other in loads:
                if other["offset"] == segment["offset"] and other["vaddr"] == segment["vaddr"]:
                    continue
                start = other["offset"]
                end = start + other["filesz"]
                if end > data_end:
                    file_limit = min(file_limit, data_end if start <= data_end else start)
                vstart = other["vaddr"]
                vend = vstart + other["memsz"]
                if vend > memory_end:
                    memory_limit = min(memory_limit, memory_end if vstart <= memory_end else vstart)
            for start, end in section_ranges:
                if end > data_end:
                    file_limit = min(file_limit, data_end if start <= data_end else start)
            padding = (-memory_end) & (alignment - 1)
            start_vaddr = memory_end + padding
            start_offset = data_end + padding
            mapped_file_limit = segment["vaddr"] + file_limit - segment["offset"]
            limit_vaddr = min(memory_limit, mapped_file_limit)
            capacity = min(file_limit - start_offset, limit_vaddr - start_vaddr)
            if capacity > 0:
                regions.append({
                    "vaddr": start_vaddr,
                    "offset": start_offset,
                    "capacity": capacity,
                    "limit_vaddr": start_vaddr + capacity,
                    "segment_index": segment_index,
                })
        return regions

    def disassemble(self, address: int, count: int = 32) -> list[dict]:
        """Disassemble ``count`` A64 instructions starting at ``address`` via llvm-objdump."""
        end = address + count * 4
        env = os.environ.copy()
        env["DEBUGINFOD_URLS"] = ""
        proc = subprocess.run(
            [
                "llvm-objdump",
                "-d",
                "--triple=aarch64",
                "--no-show-raw-insn",
                f"--start-address={address}",
                f"--stop-address={end}",
                str(self.path),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            env=env,
            check=False,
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
                out.append({"vaddr": addr, "vaddr_hex": f"0x{addr:x}", "text": parts[1].strip()})
        return out


AARCH64LE_BACKEND = AArch64LittleEndianBackend()
