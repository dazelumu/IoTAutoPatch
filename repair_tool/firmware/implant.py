"""Implant stage: cross-compile the proposed repair C, validate the object
file, and generate the patched candidate binary.

Pipeline per edit:
  1. compile with the registered MIPS32 backend's target/endianness flags
  2. object validation: exactly repair_entry (leaf) or repair_entry plus
     controller-generated repair_trampoline (wrapper), with no undefined symbols
  3. locate an executable PT_LOAD padding region; place the function bytes
  4. extend p_filesz/p_memsz of that segment (explicit, no implicit shifts)
  5. replace the call site's redirect window with lui/ori/jalr redirecting
     $t9 at the implant (original delay slot preserved)
The result is a candidate binary plus a machine-checkable patch record.
"""
from __future__ import annotations

import shutil
import struct
import subprocess
import hashlib
import time
from pathlib import Path

from ..arch.compiler import CLANG, compile_c_object
from ..arch.registry import (ARCHITECTURE_BACKENDS, AnalysisView as ElfAnalysis,
                             architecture_backend, backend_for_target_bytes)
from ..config import RepairError
from ..storage import sha

# -O0 keeps every branch PC-relative: clang emits absolute jumps for
# long-range branches at -O1+, which cannot be transplanted to an arbitrary
# implant address. -ffreestanding removes any libc assumptions; each
# backend contributes its own target, ABI and small-data flags.
DEFAULT_BACKEND = architecture_backend("mips32be")
COMPILE_FLAGS = [f"--target={DEFAULT_BACKEND.compiler_target}",
                 *DEFAULT_BACKEND.compiler_flags,
                 "-O0", "-fomit-frame-pointer", "-fno-pic",
                 "-fno-builtin", "-ffreestanding", "-c"]
CONTROLLER_OBSERVER_COMPILE_FLAGS = [
    *COMPILE_FLAGS[:-1], "-O1", COMPILE_FLAGS[-1],
]
MAX_CODE_BYTES = 2048
PT_NULL = 0
PT_LOAD = 1
APPEND_SEGMENT_ALIGNMENT = 0x10000


def compile_repair_object(source: str, workdir: Path,
                          deadline: float | None = None, *,
                          flags: list[str] | None = None,
                          architecture: str = "mips32be",
                          position_independent: bool = False) -> Path:
    """Cross-compile repair C for a registered architecture backend."""
    backend = architecture_backend(architecture)
    return compile_c_object(
        source, workdir,
        compiler_target=backend.compiler_target,
        compiler_flags=backend.compiler_flags,
        deadline=deadline,
        flags=flags,
        position_independent=position_independent,
        clang=CLANG,
    )


def validate_repair_object(object_path: Path, *, mode: str = "leaf",
                           original_target: int | None = None,
                           architecture: str = "mips32be") -> dict:
    """Validate a model object (leaf) or controller wrapper object.

    Leaf mode keeps the historical contract: exactly `repair_entry`, no
    undefined symbols, and only own-.text jumps the backend can rebase.
    Wrapper mode allows the controller-generated `repair_trampoline`, but
    still permits no undefined symbols or other external dependencies.  The
    instruction-level relocation rules belong to the architecture backend.
    """
    return architecture_backend(architecture).validate_repair_object(
        object_path, mode=mode, original_target=original_target,
        max_code_bytes=MAX_CODE_BYTES)


def _backend_for_byte_order(byte_order: str):
    for backend in ARCHITECTURE_BACKENDS.values():
        if backend.byte_order == byte_order:
            return backend
    raise RepairError("repair_invalid", f"No backend for byte order {byte_order!r}")


def _wrapper_source(source: str, replayed_gap_hex: str = "",
                    replayed_delay_hex: str = "",
                    sequence: str = "",
                    original_target: int | None = None,
                    byte_order: str = ">",
                    position_independent: bool = False,
                    redirect_vaddr: int | None = None,
                    return_vaddr: int | None = None) -> str:
    # Legacy positional entry kept for existing callers and tests; the build
    # path calls ``backend.wrapper_source`` with the target's own backend.
    return _backend_for_byte_order(byte_order).wrapper_source(
        source, replayed_gap_hex=replayed_gap_hex,
        replayed_delay_hex=replayed_delay_hex, sequence=sequence,
        original_target=original_target,
        position_independent=position_independent,
        redirect_vaddr=redirect_vaddr, return_vaddr=return_vaddr)


def _unused_pt_null_index(analysis: ElfAnalysis) -> int | None:
    """Return a wholly unused PT_NULL slot usable for an appended LOAD."""
    phoff = int(analysis.elf.header["e_phoff"])
    phentsize = int(analysis.elf.header["e_phentsize"])
    is_elf64 = getattr(analysis.elf, "elfclass", 32) == 64
    min_size = 56 if is_elf64 else 32
    if not phoff or phentsize < min_size:
        return None
    for index, segment in enumerate(analysis.elf.iter_segments()):
        if segment.header["p_type"] != "PT_NULL":
            continue
        start = phoff + index * phentsize + 4
        if is_elf64:
            flags, p_off, vaddr, paddr, filesz, memsz, align = struct.unpack(
                analysis.byte_order + "I6Q", analysis.data[start:start + 52]
            )
            fields = (flags, p_off, vaddr, paddr, filesz, memsz)
        else:
            field_order = analysis.byte_order + "6I"
            fields = struct.unpack(field_order, analysis.data[start:start + 24])
            align = struct.unpack(
                analysis.byte_order + "I",
                analysis.data[start + 24:start + 28])[0]
        if any(fields) or not (0 < align <= APPEND_SEGMENT_ALIGNMENT):
            continue
        return index
    return None


def _plan_dynamic_tail_placement(analysis: ElfAnalysis,
                                 placements: list[dict]) -> bool:
    """Place a DSO implant in the first RX LOAD's low virtual-address gap.

    The appended bytes keep the first LOAD's offset/vaddr identity.  This is
    close enough to the original call sites for PC-relative branches and
    avoids an absolute J/JAL to a statically chosen DSO address.
    """
    if analysis.elf.header["e_type"] != "ET_DYN":
        return False
    executable = analysis.executable_segments()
    if not executable:
        return False
    first = min(executable, key=lambda item: item["offset"])
    file_offset = (len(analysis.data) + 15) & ~15
    total_size = sum(place["size"] for place in placements)
    vaddr = first["vaddr"] + file_offset - first["offset"]
    end = vaddr + total_size
    later = [segment for segment in analysis.load_segments()
             if segment["vaddr"] > first["vaddr"]]
    if later and end > min(item["vaddr"] for item in later):
        return False
    segment_index = next(
        index for index, segment in enumerate(executable)
        if segment["offset"] == first["offset"]
        and segment["vaddr"] == first["vaddr"])
    cursor_offset = file_offset
    cursor_vaddr = vaddr
    for place in placements:
        place["file_off"] = cursor_offset
        place["vaddr"] = cursor_vaddr
        place["segment_index"] = segment_index
        place["placement_strategy"] = "dynamic_first_load_tail"
        cursor_offset = (cursor_offset + place["size"] + 15) & ~15
        cursor_vaddr = (cursor_vaddr + place["size"] + 15) & ~15
    return True


def _plan_appended_placement(analysis: ElfAnalysis,
                             placements: list[dict]) -> tuple[int, int, int, int]:
    """Plan one RX LOAD after all mappings and metadata.

    A wholly-zero PT_NULL slot is converted in place.  A dynamic MIPS ELF
    without PT_PHDR instead reuses PT_REGINFO for the appended LOAD: uClibc
    reads the original header table from the first LOAD before mapping later
    LOADs, so moving e_phoff into an unmapped appended page faults.  Static
    ET_EXEC images keep the older table-relocation fallback.
    """
    is_elf64 = getattr(analysis.elf, "elfclass", 32) == 64
    max_vaddr = (1 << 64) - 1 if is_elf64 else 0xFFFFFFFF
    index = _unused_pt_null_index(analysis)
    phentsize = int(analysis.elf.header["e_phentsize"])
    phnum = int(analysis.elf.header["e_phnum"])
    is_dynamic = analysis.elf.header["e_type"] == "ET_DYN"
    if index is None:
        has_phdr = any(segment.header["p_type"] == "PT_PHDR"
                       for segment in analysis.elf.iter_segments())
        if is_dynamic:
            if has_phdr:
                return -1, 0, 0, 0
            index = next((
                segment_index for segment_index, segment
                in enumerate(analysis.elf.iter_segments())
                if segment.header["p_type"] == 0x70000000  # PT_REGINFO
            ), -1)
            if index < 0:
                return -1, 0, 0, 0
            file_offset = (len(analysis.data) + 7) & ~7
            phdr_size = 0
        else:
            has_interp = any(segment.header["p_type"] == "PT_INTERP"
                             for segment in analysis.elf.iter_segments())
            gnu_stack_index = next((
                segment_index for segment_index, segment
                in enumerate(analysis.elf.iter_segments())
                if segment.header["p_type"] in ("PT_GNU_STACK", 0x6474e551)
            ), -1) if has_interp else -1
            if gnu_stack_index >= 0:
                index = gnu_stack_index
                file_offset = (len(analysis.data) + APPEND_SEGMENT_ALIGNMENT - 1) \
                    & ~(APPEND_SEGMENT_ALIGNMENT - 1)
                phdr_size = 0
            else:
                # Static ELF images are not loaded by the uClibc DSO loader and
                # may lack both PT_NULL and PT_REGINFO.  Preserve the historical
                # appended-header-table capability for those targets.
                index = phnum
                loads = analysis.load_segments()
                if not loads:
                    return -1, 0, 0, 0
                first_load = min(loads, key=lambda item: item["offset"])
                mapped_end = max(
                    (segment["vaddr"] + segment["memsz"] for segment in loads),
                    default=0,
                )
                minimum_offset = max(
                    len(analysis.data),
                    first_load["offset"] + (mapped_end - first_load["vaddr"]) + 1,
                )
                file_offset = (minimum_offset + APPEND_SEGMENT_ALIGNMENT - 1) \
                    & ~(APPEND_SEGMENT_ALIGNMENT - 1)
                vaddr = first_load["vaddr"] + (file_offset - first_load["offset"])
                if file_offset % APPEND_SEGMENT_ALIGNMENT != \
                        vaddr % APPEND_SEGMENT_ALIGNMENT:
                    vaddr = ((max(mapped_end + 1, vaddr)
                              + APPEND_SEGMENT_ALIGNMENT - 1)
                             & ~(APPEND_SEGMENT_ALIGNMENT - 1))
                if vaddr <= mapped_end or file_offset % APPEND_SEGMENT_ALIGNMENT != \
                        vaddr % APPEND_SEGMENT_ALIGNMENT or vaddr > max_vaddr:
                    return -1, 0, 0, vaddr
                mapped_end = vaddr - 1
                phdr_size = (index + 1) * phentsize
    else:
        file_offset = (len(analysis.data) + 7) & ~7
        phdr_size = 0

    mapped_end = max(
        (segment["vaddr"] + segment["memsz"]
         for segment in analysis.load_segments()),
        default=0,
    )
    phase = file_offset % APPEND_SEGMENT_ALIGNMENT
    # The appended RX segment must not share a 64 KiB page with any existing
    # mapping: the loader maps each LOAD page-aligned and would otherwise
    # apply RX over a RW data page (or vice versa) and crash on the first
    # data access.  Start from the page after the last mapped page.
    mapped_page_end = (max(mapped_end - 1, 0)
                       // APPEND_SEGMENT_ALIGNMENT + 1) * APPEND_SEGMENT_ALIGNMENT
    vaddr = ((max(mapped_end - phase, 0)
              + APPEND_SEGMENT_ALIGNMENT - 1)
             // APPEND_SEGMENT_ALIGNMENT) * APPEND_SEGMENT_ALIGNMENT + phase
    if vaddr < mapped_page_end + phase:
        vaddr = mapped_page_end + phase
    if vaddr <= mapped_end:
        vaddr += APPEND_SEGMENT_ALIGNMENT
    if vaddr > max_vaddr:
        return -1, 0, 0, vaddr

    cursor_offset = file_offset
    cursor_vaddr = vaddr
    if phdr_size:
        cursor_offset = (cursor_offset + phdr_size + 7) & ~7
        cursor_vaddr = (cursor_vaddr + phdr_size + 7) & ~7
    for placement in placements:
        if placement.get("placement_strategy") != "appended_pt_load":
            continue
        placement["file_off"] = cursor_offset
        placement["vaddr"] = cursor_vaddr
        placement["segment_index"] = -1
        placement["segment_vaddr"] = vaddr
        cursor_offset += placement["size"]
        cursor_offset = (cursor_offset + 7) & ~7
        cursor_vaddr += placement["size"]
        cursor_vaddr = (cursor_vaddr + 7) & ~7
    return index, file_offset, cursor_vaddr - vaddr, vaddr


def _write_appended_load_phdr(data: bytearray, analysis: ElfAnalysis,
                              index: int, offset: int, vaddr: int,
                              size: int) -> None:
    """Add an appended RX LOAD in place or via a static relocated table."""
    phoff = int(analysis.elf.header["e_phoff"])
    phentsize = int(analysis.elf.header["e_phentsize"])
    phnum = int(analysis.elf.header["e_phnum"])
    entry = phoff + index * phentsize
    if index >= phnum:
        # Static fallback: copy the existing table, retain its PT_PHDR, and
        # append one RX LOAD.  Dynamic DSOs never take this branch.
        data[offset:offset + phnum * phentsize] = analysis.data[
            phoff:phoff + phnum * phentsize]
        phdr_index = next((
            segment_index for segment_index, segment
            in enumerate(analysis.elf.iter_segments())
            if segment.header["p_type"] == "PT_PHDR"
        ), -1)
        if phdr_index >= 0:
            if getattr(analysis.elf, "elfclass", 32) == 64:
                struct.pack_into(
                    analysis.byte_order + "IIQQQQQQ", data,
                    offset + phdr_index * phentsize,
                    6, 4, offset, vaddr, vaddr,
                    (index + 1) * phentsize, (index + 1) * phentsize,
                    8,
                )
            else:
                struct.pack_into(
                    analysis.byte_order + "8I", data,
                    offset + phdr_index * phentsize,
                    6, offset, vaddr, vaddr,
                    (index + 1) * phentsize, (index + 1) * phentsize,
                    4, 4,
                )
        entry = offset + index * phentsize
        if getattr(analysis.elf, "elfclass", 32) == 64:
            struct.pack_into(analysis.byte_order + "Q", data, 32, offset)
            struct.pack_into(analysis.byte_order + "H", data, 56, index + 1)
        else:
            struct.pack_into(
                analysis.byte_order + "I", data, 28, offset)
            struct.pack_into(analysis.byte_order + "H", data, 44, index + 1)
    if getattr(analysis.elf, "elfclass", 32) == 64:
        struct.pack_into(
            analysis.byte_order + "IIQQQQQQ", data, entry,
            PT_LOAD, 0x5, offset, vaddr, vaddr, size, size,
            APPEND_SEGMENT_ALIGNMENT,
        )
    else:
        struct.pack_into(
            analysis.byte_order + "8I", data, entry,
            PT_LOAD, offset, vaddr, vaddr, size, size, 0x5,
            APPEND_SEGMENT_ALIGNMENT,
        )


def _post_call_vaddr(site_info: dict | None, region: dict) -> int:
    """Compute the first instruction vaddr executed after a call sequence returns."""
    if isinstance(site_info, dict):
        ret_vaddr = site_info.get("return_vaddr")
        if isinstance(ret_vaddr, int) and ret_vaddr > 0:
            return ret_vaddr
        seq = site_info.get("sequence")
        if seq == "split_t9_jalr" and isinstance(site_info.get("jalr_vaddr"), int):
            return int(site_info["jalr_vaddr"]) + 8
        if seq == "direct_jal" and isinstance(site_info.get("vaddr"), int):
            return int(site_info["vaddr"]) + 8
    return int(region["vaddr"]) + int(region["span"])


def build_candidate(target: Path, edits: list[dict], out_dir: Path, *,
                    code_hex_by_site: dict[int, str] | None = None,
                    deadline: float | None = None) -> dict:
    """Produce the patched candidate binary from validated edits.

    Multi-edit correctness: each edit's compiled code goes into its OWN
    padding region and each call site redirects to ITS implant -- edits are
    never silently merged. Placement is sequential: implant i+1 starts after
    implant i within the same padding block, moving to the next block when
    the current one is exhausted. code_hex_by_site lets tests inject the
    compiled code without invoking clang."""
    if not edits:
        raise RepairError("repair_invalid", "No edits to implant")
    out_dir.mkdir(parents=True, exist_ok=True)
    target_bytes = Path(target).read_bytes()
    backend = backend_for_target_bytes(target_bytes)
    architecture = backend.name
    with backend.analyze_elf(target) as analysis:
        # Verify each edit still matches the target bytes (stale proposal guard).
        original_span_by_site: dict[int, dict] = {}
        for edit in edits:
            original_span = analysis.indirect_call_at(edit["site"])
            original_span_by_site[int(edit["site"])] = original_span
            expected_span = len(edit["expected_hex"]) // 2
            actual = analysis.bytes_at(edit["site"], expected_span)
            if actual.hex() != edit["expected_hex"]:
                raise RepairError("repair_invalid",
                                  f"Site {edit['site']:#x} bytes changed since evidence; "
                                  "proposal is stale")
        codes: list[bytes] = []
        jump_tables: list[list[dict]] = []
        branch_tables: list[list[dict]] = []
        external_target_tables: list[dict[int, int]] = []
        entry_offsets: list[int] = []
        repair_entry_offsets: list[int] = []
        artifacts: list[dict] = []
        for edit_index, edit in enumerate(edits, start=1):
            mode = edit.get("mode", "leaf")
            if code_hex_by_site is not None:
                code = bytes.fromhex(code_hex_by_site[edit["site"]])
                codes.append(code)
                jump_tables.append([])
                branch_tables.append([])
                external_target_tables.append({})
                entry_offsets.append(0)
                repair_entry_offsets.append(0)
                original_site = analysis.indirect_call_at(edit["site"])
                artifacts.append({
                    "site": edit["site"], "source": None, "object": None,
                    "mode": mode,
                    "original_callee": original_site.get("callee"),
                    "original_got_vaddr": original_site.get("got_vaddr"),
                    "replayed_gap_hex": original_site.get("replayed_gap_hex", ""),
                    "replayed_delay_hex": "",
                    "preserved_delay_hex": original_site.get(
                        "preserved_delay_hex", ""),
                    "source_sha256": hashlib.sha256(
                        edit["source"].encode("utf-8")).hexdigest(),
                    "object_sha256": None,
                    "code_sha256": hashlib.sha256(code).hexdigest(),
                    "sha256": hashlib.sha256(code).hexdigest(),
                })
            elif isinstance(edit.get("effect"), dict):
                effect = edit["effect"]
                if (edit.get("mode") != "wrapper"
                        or effect.get("kind") not in {
                            "bounded_normalization", "capacity_guard",
                            "bounded_copy", "allocation_expansion",
                            "return_normalization",
                            "diagnostic_return_capacity"}):
                    raise RepairError("repair_invalid",
                                      "Unsupported structured patch effect")
                if (edit.get("source") is not None
                        and effect.get("kind") != "diagnostic_return_capacity"):
                    raise RepairError(
                        "repair_invalid",
                        "Structured patch effects must not contain C source")
                site = original_span
                if (site.get("position_independent")
                        or site.get("sequence") not in {
                            "direct_jal", "direct_bl", "split_t9_jalr",
                            "canonical_16_byte"}):
                    raise RepairError(
                        "repair_invalid",
                        "structured patch effects require a non-PIC direct JAL, "
                        "safe split JALR, or canonical site")
                # A placeholder length is sufficient for placement; the final
                # gate is re-emitted below at its actual address and proof.
                operation = {
                    "bounded_normalization": "bounded_normalization_gate",
                    "capacity_guard": "capacity_guard_gate",
                    "bounded_copy": "bounded_copy_gate",
                    "allocation_expansion": "allocation_expander_gate",
                    "return_normalization": "return_normalization_gate",
                    "diagnostic_return_capacity": "return_capacity_gate",
                }[effect["kind"]]
                workdir = (out_dir if len(edits) == 1 else
                           out_dir / f"edit-{edit_index:03d}")
                if effect["kind"] == "diagnostic_return_capacity":
                    if not isinstance(edit.get("source"), str) or not edit["source"]:
                        raise RepairError(
                            "repair_invalid",
                            "Return capacity probe observer source is missing")
                    observer_path = compile_repair_object(
                        edit["source"], workdir, deadline=deadline,
                        flags=[f"--target={backend.compiler_target}",
                               *backend.compiler_flags, "-O1", "-c"],
                        architecture=architecture)
                    observer = validate_repair_object(
                        observer_path, mode="leaf", architecture=architecture)
                    observer_code = bytes.fromhex(observer["code_hex"])
                    placeholder = backend.build_patch_trampoline(
                        site, operation, 0x1000,
                        entry_offset=len(observer_code), intent=effect)
                    code = observer_code + bytes.fromhex(placeholder["code_hex"])
                else:
                    placeholder = backend.build_patch_trampoline(
                        site, operation, 0x1000,
                        entry_offset=4, intent=effect)
                    code = b"\0\0\0\0" + bytes.fromhex(placeholder["code_hex"])
                codes.append(code)
                jump_tables.append([])
                branch_tables.append([])
                external_target_tables.append({})
                entry_offsets.append(
                    len(observer_code)
                    if effect["kind"] == "diagnostic_return_capacity" else 4)
                repair_entry_offsets.append(0)
                artifacts.append({
                    "site": edit["site"],
                    "source": (str((workdir / "repair.c").relative_to(out_dir))
                               if effect["kind"] == "diagnostic_return_capacity"
                               else None),
                    "object": (str(observer_path.relative_to(out_dir))
                               if effect["kind"] == "diagnostic_return_capacity"
                               else None),
                    "mode": "wrapper",
                    "effect": dict(effect),
                    "original_callee": site.get("callee"),
                    "original_target": site.get("target"),
                    "original_target_hex": site.get("target_hex"),
                    "source_sha256": (
                        sha(workdir / "repair.c")
                        if effect["kind"] == "diagnostic_return_capacity"
                        else None),
                    "object_sha256": (
                        sha(observer_path)
                        if effect["kind"] == "diagnostic_return_capacity"
                        else None),
                    "code_sha256": hashlib.sha256(code).hexdigest(),
                    "sha256": hashlib.sha256(code).hexdigest(),
                })
            else:
                # Preserve every edit's source/object pair.  A single-edit
                # build keeps the historical top-level paths for compatibility.
                workdir = (out_dir if len(edits) == 1 else
                           out_dir / f"edit-{edit_index:03d}")
                source = edit["source"]
                if mode == "wrapper":
                    original_target = (
                        original_span.get("target")
                        if original_span.get("sequence") in {
                            "direct_jal", "direct_bl"}
                        else None)
                    direct_jal_wrapper = original_target is not None
                    if not direct_jal_wrapper:
                        source = backend.wrapper_source(
                            source,
                            replayed_gap_hex=original_span.get("replayed_gap_hex", ""),
                            replayed_delay_hex=original_span.get(
                                "preserved_delay_hex",
                                original_span.get("replayed_delay_hex", "")),
                            sequence=original_span.get("sequence", ""),
                            position_independent=(
                                analysis.elf.header["e_type"] == "ET_DYN"),
                            redirect_vaddr=original_span.get(
                                "redirect_vaddr"),
                            return_vaddr=(
                                original_span.get("jalr_vaddr", 0) + 4
                                if original_span.get("jalr_vaddr") is not None
                                else int(edit["site"]) + 12))
                else:
                    direct_jal_wrapper = False
                    original_target = None
                original_site = original_span
                if direct_jal_wrapper:
                    object_path = compile_repair_object(
                        source, workdir, deadline=deadline,
                        architecture=architecture)
                    verdict = validate_repair_object(
                        object_path, mode="leaf", architecture=architecture)
                else:
                    object_path = compile_repair_object(source, workdir,
                                                       deadline=deadline,
                                                       architecture=architecture,
                                                       position_independent=(
                                                           analysis.elf.header[
                                                               "e_type"] == "ET_DYN"))
                    verdict = validate_repair_object(
                        object_path, mode=mode,
                        architecture=architecture,
                        original_target=original_target if mode == "wrapper"
                        else None)
                codes.append(bytes.fromhex(verdict["code_hex"]))
                jump_tables.append(verdict["jumps"])
                branch_tables.append(verdict.get("branches", []))
                external_target_tables.append(
                    verdict.get("external_targets", {}))
                entry_offsets.append(
                    verdict.get("trampoline_offset", 0)
                    if mode == "wrapper" else 0)
                repair_entry_offsets.append(int(verdict.get("entry_offset", 0)))
                code = codes[-1]
                artifacts.append({
                    "site": edit["site"],
                    "mode": mode,
                    "source": str((workdir / "repair.c").relative_to(out_dir)),
                    "object": str(object_path.relative_to(out_dir)),
                    "source_sha256": sha(workdir / "repair.c"),
                    "object_sha256": sha(object_path),
                    "code_sha256": hashlib.sha256(code).hexdigest(),
                    "sha256": sha(object_path),
                })
            if len(code) > MAX_CODE_BYTES or len(code) % 4:
                raise RepairError("repair_invalid", "Implant code invalid size")
            if not code:
                raise RepairError("repair_invalid", "Implant code is empty")
        injected_sites = {
            int(edit["site"])
            for edit in edits
            if code_hex_by_site is not None
            and int(edit["site"]) in code_hex_by_site
        }
        # Architecture-generated code is part of each edit before placement;
        # otherwise a direct-JAL wrapper planned from padding-only bytes can
        # grow past the selected padding block.
        patch_ir_by_site: dict[int, dict] = {}
        for index, (edit, code, entry_offset) in enumerate(
                zip(edits, codes, entry_offsets)):
            effect = edit.get("effect")
            if isinstance(effect, dict):
                site = original_span_by_site.get(int(edit["site"]))
                operation = {
                    "bounded_normalization": "bounded_normalization_gate",
                    "capacity_guard": "capacity_guard_gate",
                    "bounded_copy": "bounded_copy_gate",
                    "allocation_expansion": "allocation_expander_gate",
                    "return_normalization": "return_normalization_gate",
                    "diagnostic_return_capacity": "return_capacity_gate",
                }[effect["kind"]]
                try:
                    gate = backend.build_patch_trampoline(
                        site, operation, 0x1000,
                        entry_offset=entry_offset, intent=effect)
                except ValueError as exc:
                    raise RepairError("repair_invalid", str(exc)) from exc
                expected_size = entry_offset + len(gate["code_hex"]) // 2
                if expected_size != len(code):
                    raise RepairError(
                        "repair_invalid",
                        "Structured gate size changed before placement")
                patch_ir_by_site[int(edit["site"])] = gate
                continue
            if edit.get("mode", "leaf") != "wrapper" or entry_offset:
                continue
            site = original_span_by_site.get(int(edit["site"]))
            if not isinstance(site, dict) or site.get("sequence") not in {
                    "direct_jal", "direct_bl"}:
                continue
            gate = backend.build_patch_trampoline(
                    site, "wrapper_gate", 0x1000, entry_offset=len(code))
            entry_offset = len(code)
            code += bytes.fromhex(gate["code_hex"])
            codes[index] = code
            entry_offsets[index] = entry_offset
            patch_ir_by_site[int(edit["site"])] = gate

        # Sequential placement: cursor walks the padding blocks in vaddr
        # order; every edit gets its own region (no shared implants).
        segments = sorted(analysis.executable_segments(), key=lambda s: s["vaddr"])
        blocks = analysis.executable_padding_regions(alignment=8)
        placements: list[dict] = []   # per-edit {vaddr, segment_index, file_off}
        cursor = {"block": None, "end": 0, "limit": 0, "next_index": 0}
        for code, entry_offset in zip(codes, entry_offsets):
            placed = False
            block = cursor["block"]
            if block is not None:
                # Try to continue in the current block, 8-byte aligned.
                start = (cursor["end"] + 7) & ~7
                if start + len(code) <= cursor["limit"]:
                    placements.append({"vaddr": start,
                                       "segment_index": block,
                                       "file_off": segments[block]["offset"] + (start - segments[block]["vaddr"])})
                    cursor["end"] = start + len(code)
                    placed = True
            if not placed:
                # Advance to the next block that can host this code.
                while cursor["next_index"] < len(blocks):
                    block_info = blocks[cursor["next_index"]]
                    index = block_info["segment_index"]
                    capacity = block_info["capacity"]
                    start = block_info["vaddr"]
                    if len(code) <= capacity:
                        placements.append({"vaddr": start, "segment_index": index,
                                           "file_off": block_info["offset"]})
                        cursor = {"block": index, "end": start + len(code),
                                  "limit": block_info["limit_vaddr"],
                                  "next_index": cursor["next_index"] + 1}
                        placed = True
                        break
                    cursor["next_index"] += 1
            if not placed:
                placements.append({
                    "size": len(code),
                    "placement_strategy": "appended_pt_load",
                })
                cursor = {"block": None, "end": 0, "limit": 0,
                          "next_index": cursor["next_index"]}
        appended_index = -1
        dynamic_tail = False
        if any(place.get("placement_strategy") == "appended_pt_load"
               for place in placements):
            dynamic_tail = _plan_dynamic_tail_placement(analysis, placements)
        if not dynamic_tail and any(
                place.get("placement_strategy") == "appended_pt_load"
                for place in placements):
            appended_index, append_offset, append_size, append_vaddr = \
                _plan_appended_placement(analysis, placements)
            if appended_index < 0 or append_size <= 0:
                raise RepairError("repair_invalid",
                                  "No executable padding for all implants")
        # Re-emit direct-JAL gates at their final addresses.  The preliminary
        # emission above only fixes the placement size; its placeholder address
        # must never reach the candidate.
        for index, (edit, code, place, entry_offset) in enumerate(zip(
                edits, codes, placements, entry_offsets)):
            site = original_span_by_site.get(int(edit["site"]))
            if isinstance(edit.get("effect"), dict):
                effect = edit["effect"]
                operation = {
                    "bounded_normalization": "bounded_normalization_gate",
                    "capacity_guard": "capacity_guard_gate",
                    "bounded_copy": "bounded_copy_gate",
                    "allocation_expansion": "allocation_expander_gate",
                    "return_normalization": "return_normalization_gate",
                    "diagnostic_return_capacity": "return_capacity_gate",
                }[effect["kind"]]
                try:
                    gate = backend.build_patch_trampoline(
                        site, operation, int(place["vaddr"]),
                        entry_offset=entry_offset, intent=effect)
                except ValueError as exc:
                    raise RepairError("repair_invalid", str(exc)) from exc
                gate_code = bytes.fromhex(gate["code_hex"])
                if len(gate_code) != len(code) - entry_offset:
                    raise RepairError(
                        "repair_invalid",
                        "Structured gate size changed after placement")
                codes[index] = code[:entry_offset] + gate_code
                patch_ir_by_site[int(edit["site"])] = gate
                continue
            if (edit.get("mode", "leaf") != "wrapper"
                    or not isinstance(site, dict)
                    or site.get("sequence") not in {"direct_jal", "direct_bl"}):
                continue
            gate = backend.build_patch_trampoline(
                site, "wrapper_gate", int(place["vaddr"]),
                entry_offset=entry_offset)
            gate_code = bytes.fromhex(gate["code_hex"])
            if len(gate_code) != len(code) - entry_offset:
                raise RepairError(
                    "repair_invalid",
                    "Direct-JAL wrapper gate size changed after placement")
            codes[index] = code[:entry_offset] + gate_code
            patch_ir_by_site[int(edit["site"])] = gate
        gate_records = patch_ir_by_site
        data = bytearray(analysis.data)
        if dynamic_tail:
            required_end = max(
                place["file_off"] + len(code)
                for place, code in zip(placements, codes)
                if place.get("placement_strategy") == "dynamic_first_load_tail"
            )
            if len(data) < required_end:
                data.extend(b"\0" * (required_end - len(data)))
        if appended_index >= 0:
            appended_placement = next(
                place for place in placements
                if place.get("placement_strategy") == "appended_pt_load")
            required_end = append_offset + append_size
            if len(data) < required_end:
                data.extend(b"\0" * (required_end - len(data)))
            _write_appended_load_phdr(
                data, analysis, appended_index, append_offset,
                appended_placement.get("segment_vaddr",
                                       appended_placement["vaddr"]),
                append_size,
            )
        implants = []
        # 1. Write each implant and rebase its intra-section jumps.
        for edit, code, place, jumps, externals, entry_offset, repair_entry_offset, branches in zip(
                edits, codes, placements, jump_tables,
                external_target_tables, entry_offsets, repair_entry_offsets, branch_tables):
            file_off, implant_vaddr = place["file_off"], place["vaddr"]
            region = analysis.redirect_region(edit["site"])
            branches_for_edit = branches
            if file_off + len(code) > len(data):
                raise RepairError("repair_invalid",
                                  "Implant would exceed file bounds")
            implant = bytearray(code)
            if int(edit["site"]) in injected_sites:
                # Test/diagnostic machine-code injection bypasses the object
                # validator, so require the same architectural proof here at
                # the final placement address. Model-compiled leaf code remains
                # governed by validate_repair_object instead; arbitrary model
                # temporaries are valid there.
                backend.validate_trampoline_code(bytes(implant), implant_vaddr)
            if isinstance(edit.get("effect"), dict):
                # Structured gates were already re-emitted at their final
                # implant address above; only compiler relocations remain.
                pass
            backend.relocate_implant(
                implant, implant_vaddr, external_targets=externals,
                branches=branches_for_edit, jumps=jumps)
            data[file_off:file_off + len(code)] = implant
            implants.append({"site": edit["site"], "vaddr": implant_vaddr,
                             "entry_vaddr": implant_vaddr + entry_offset,
                             "repair_entry_vaddr": implant_vaddr + repair_entry_offset,
                             "redirect_vaddr": region["vaddr"],
                             "redirect_span": region["span"],
                             "post_call_vaddr": _post_call_vaddr(
                                 original_span_by_site.get(int(edit["site"])),
                                 region,
                             ),
                             "size": len(code), "hex": bytes(implant).hex(),
                             "rebased_jumps": len(jumps),
                             "mode": edit.get("mode", "leaf"),
                             **({"effect": dict(edit["effect"])}
                                if isinstance(edit.get("effect"), dict) else {}),
                             **({"patch_ir": gate_records[int(edit["site"])]}
                                if int(edit["site"]) in gate_records else {}),
                             **({"direct_wrapper_external_targets": [
                                 [off, target] for off, target in
                                 sorted(externals.items())]}
                                if externals else {})})
        # 2. Extend each touched segment header (file + mem) to cover its
        #    implants.
        touched: dict[int, int] = {}
        for place, code in zip(placements, codes):
            if place.get("placement_strategy") == "appended_pt_load":
                continue
            seg_vaddr = segments[place["segment_index"]]["vaddr"]
            end = place["vaddr"] + len(code)
            touched[seg_vaddr] = max(touched.get(seg_vaddr, end), end)
        for seg_vaddr, max_end in touched.items():
            matching = [s for s in segments if s["vaddr"] == seg_vaddr]
            if len(matching) != 1:
                raise RepairError(
                    "repair_invalid",
                    "Executable padding resolved to an ambiguous ELF segment")
            seg = matching[0]
            extend_by = max_end - (seg["vaddr"] + seg["filesz"])
            if extend_by > 0:
                patch_phdr(data, analysis, seg, filesz_delta=extend_by,
                           memsz_delta=extend_by)
        # 3. Patch wrapper original-callee load offsets after placement.
        implants_by_site = {item["site"]: item for item in implants}
        for edit, place, entry_offset in zip(edits, placements, entry_offsets):
            injected_edit = int(edit["site"]) in injected_sites
            if isinstance(edit.get("effect"), dict):
                # Patch IR already carries and proved the verified original
                # target; it has no compiler-generated GOT load to rewrite.
                continue
            if edit.get("mode", "leaf") != "wrapper" or injected_edit:
                continue
            original_site = analysis.indirect_call_at(edit["site"])
            if original_site.get("sequence") in {"direct_jal", "direct_bl"}:
                implant = implants_by_site.get(edit["site"])
                if implant is not None:
                    implant.update({
                        "entry_offset": entry_offset,
                        "trampoline_offset": entry_offset,
                        "architecture_generated_trampoline": True,
                        "original_direct_target": original_site["target"],
                        "original_direct_target_hex": original_site[
                            "target_hex"],
                        "original_call_kind": original_site["sequence"],
                    })
                continue
            wrapper_off = place["file_off"] + entry_offset
            implant_size = len(implants_by_site[edit["site"]]["hex"]) // 2
            trampoline_size = implant_size - entry_offset
            if trampoline_size <= 0:
                raise RepairError("repair_invalid",
                                  "Wrapper trampoline is empty")
            lw_word_off, original_lw_offset = backend.patch_original_callee_load(
                data, wrapper_off, trampoline_size, edit["expected_hex"])
            implant = implants_by_site.get(edit["site"])
            if implant is not None:
                implant.update({
                    "entry_offset": entry_offset,
                    "trampoline_offset": entry_offset,
                    "original_callee_got_offset": original_lw_offset,
                    "original_callee_load_hex": bytes(
                        data[lw_word_off:lw_word_off + 4]).hex(),
                    "pre_original_callee_patch_hex": implant["hex"],
                    "final_hex": bytes(
                        data[place["file_off"]:
                             place["file_off"] + implant["size"]]).hex(),
                })
                implant["hex"] = implant["final_hex"]
        # 3. Redirect each call site to ITS OWN implant (edit i -> implant i).
        for edit, place, entry_offset in zip(edits, placements, entry_offsets):
            region = analysis.redirect_region(edit["site"])
            redirect = analysis.redirect_words(
                edit["site"], place["vaddr"] + entry_offset,
                position_independent=(
                    analysis.elf.header["e_type"] == "ET_DYN"))
            site_off = analysis.vaddr_to_offset(region["vaddr"])
            if len(redirect) != region["span"]:
                raise RepairError(
                    "repair_invalid",
                    f"Redirect size {len(redirect)} does not match "
                    f"window span {region['span']}")
            data[site_off:site_off + region["span"]] = redirect
        candidate = out_dir / "candidate"
        candidate.write_bytes(bytes(data))
        # qemu (and real firmware loaders) require the exec bit on the image;
        # qemu-mips silently exits 1 without it.
        candidate.chmod(0o755)
        record = {
            "target_sha256": hashlib.sha256(target_bytes).hexdigest(),
            "candidate_sha256": sha(candidate),
            "implants": implants,
            "trampoline_contract_version": 2 if any(
                edit.get("mode", "leaf") == "wrapper"
                and original_span_by_site.get(edit["site"], {}).get(
                    "sequence") in {"direct_jal", "direct_bl"}
                for edit in edits) else 1,
            "artifacts": artifacts,
            "edits": [{"site": e["site"], "expected_hex": e["expected_hex"],
                       "mode": e.get("mode", "leaf"),
                       "redirect_vaddr": analysis.redirect_region(e["site"])["vaddr"],
                       "redirect_span": analysis.redirect_region(e["site"])["span"],
                       "replayed_gap_hex": analysis.indirect_call_at(e["site"]).get(
                           "replayed_gap_hex", ""),
                        "replayed_delay_hex": "",
                        "preserved_delay_hex": analysis.indirect_call_at(
                            e["site"]).get("preserved_delay_hex", ""),
                       "redirect_hex": analysis.redirect_words(
                           e["site"], place["vaddr"] + entry_offset,
                           position_independent=(
                               analysis.elf.header["e_type"] == "ET_DYN")).hex(),
                       "implant_vaddr": place["vaddr"],
                        "entry_vaddr": place["vaddr"] + entry_offset,
                        "placement_strategy": place.get(
                            "placement_strategy", "executable_padding")}
                      for e, place, entry_offset in zip(edits, placements, entry_offsets)],
            "placements": [
                {"vaddr": place["vaddr"],
                 "file_off": place["file_off"]}
                for place in placements
            ],
            **({"appended_pt_load": {
                "phdr_index": appended_index,
                "file_offset": append_offset,
                "vaddr": append_vaddr,
                "implant_vaddr": next(
                    place["vaddr"] for place in placements
                    if place.get("placement_strategy") == "appended_pt_load"),
                "descriptor_reused": appended_index < int(
                    analysis.elf.header["e_phnum"]),
                "phdr_table_relocated": appended_index >= int(
                    analysis.elf.header["e_phnum"]),
                "filesz": append_size,
                "memsz": append_size,
                "alignment": APPEND_SEGMENT_ALIGNMENT,
            }} if appended_index >= 0 else {}),
            **({
                "wrapper_original_callees": [
                    {
                        "site": edit["site"],
                        **{key: value for key, value in
                           implants_by_site[edit["site"]].items()
                           if key in {"original_callee_got_offset",
                                      "original_callee_load_hex",
                                      "original_direct_target",
                                      "original_direct_target_hex",
                                      "original_call_kind"}},
                    }
                    for edit in edits
                    if edit.get("mode", "leaf") == "wrapper"
                    and edit["site"] in implants_by_site
                ],
            } if any(edit.get("mode", "leaf") == "wrapper" for edit in edits)
            else {}),
        }
        return {"candidate": candidate, "record": record}


def patch_phdr(data: bytearray, analysis: ElfAnalysis, segment: dict, *,
               filesz_delta: int, memsz_delta: int) -> None:
    """Extend one PT_LOAD header in place (ELF32 or ELF64)."""
    phoff = analysis.elf.header["e_phoff"]
    phentsize = analysis.elf.header["e_phentsize"]
    index = 0
    for current in analysis.elf.iter_segments():
        if current.header["p_type"] == "PT_LOAD" \
                and current.header["p_vaddr"] == segment["vaddr"]:
            break
        index += 1
    entry = phoff + index * phentsize
    if getattr(analysis.elf, "elfclass", 32) == 64:
        filesz_off = entry + 32
        memsz_off = entry + 40
        fmt = analysis.byte_order + "Q"
        val_size = 8
    else:
        filesz_off = entry + 16
        memsz_off = entry + 20
        fmt = analysis.byte_order + "I"
        val_size = 4
    filesz = struct.unpack(fmt, data[filesz_off:filesz_off + val_size])[0]
    memsz = struct.unpack(fmt, data[memsz_off:memsz_off + val_size])[0]
    struct.pack_into(fmt, data, filesz_off, filesz + filesz_delta)
    struct.pack_into(fmt, data, memsz_off, memsz + memsz_delta)
