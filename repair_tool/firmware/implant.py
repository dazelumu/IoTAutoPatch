"""Implant stage: cross-compile the proposed repair C, validate the object
file, and generate the patched candidate binary.

Pipeline per edit:
  1. compile with the target backend's architecture and ABI flags
  2. object validation: exactly repair_entry (leaf) or repair_entry plus
     controller-generated repair_trampoline (wrapper), with no undefined symbols
  3. locate an executable PT_LOAD padding region; place the function bytes
  4. extend p_filesz/p_memsz of that segment (explicit, no implicit shifts)
  5. redirect the validated call window to the implant entry
The result is a candidate binary plus a machine-checkable patch record.
"""
from __future__ import annotations

import shutil
import struct
import subprocess
import hashlib
import time
from collections import Counter
from collections.abc import Mapping
from typing import Any
from itertools import pairwise
from pathlib import Path

from ..arch.compiler import CLANG, compile_c_object
from ..arch.names import MIPS32BE, MIPS32LE
from ..arch.registry import (ARCHITECTURE_BACKENDS, ArchitectureBackend, AnalysisView as ElfAnalysis,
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
MAX_CODE_BYTES = 4096
PT_NULL = 0
PT_LOAD = 1
APPEND_SEGMENT_ALIGNMENT = 0x10000


def compile_repair_object(source: str, workdir: Path,
                          deadline: float | None = None, *,
                          flags: list[str] | None = None,
                          architecture: str = "mips32be",
                          position_independent: bool = False,
                          target_e_flags: int | None = None) -> Path:
    """Cross-compile repair C for a registered architecture backend."""
    backend = architecture_backend(architecture)
    return compile_c_object(
        source, workdir,
        compiler_target=backend.compiler_target,
        compiler_flags=backend.compiler_flags_for_elf(target_e_flags),
        deadline=deadline,
        flags=flags,
        position_independent=position_independent,
        clang=CLANG,
    )


def validate_repair_object(object_path: Path, *, mode: str = "leaf",
                           original_target: int | None = None,
                           architecture: str = "mips32be",
                           allow_witness_trace: bool = False) -> dict:
    """Validate a model object (leaf) or controller wrapper object.

    Leaf mode keeps the historical contract: exactly `repair_entry`, no
    undefined symbols, and only own-.text jumps the backend can rebase.
    Wrapper mode allows the controller-generated `repair_trampoline`, but
    still permits no undefined symbols or other external dependencies.  The
    instruction-level relocation rules belong to the architecture backend.
    """
    return architecture_backend(architecture).validate_repair_object(
        object_path, mode=mode, original_target=original_target,
        max_code_bytes=8192 if allow_witness_trace is True else MAX_CODE_BYTES,
        allow_witness_trace=allow_witness_trace)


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


def _unused_pt_null_index(analysis: ElfAnalysis, kinds: list[str | int]) -> int | None:
    """Return a wholly unused PT_NULL slot usable for an appended LOAD."""
    phoff = int(analysis.elf.header["e_phoff"])
    phentsize = int(analysis.elf.header["e_phentsize"])
    if not phoff or phentsize < 32:
        return None
    for index, kind in enumerate(kinds):
        if kind not in ("PT_NULL", PT_NULL):
            continue
        start = phoff + index * phentsize + 4
        field_order = analysis.byte_order + "6I"
        fields = struct.unpack(field_order, analysis.data[start:start + 24])
        align = struct.unpack(
            analysis.byte_order + "I",
            analysis.data[start + 24:start + 28])[0]
        if any(fields) or align > APPEND_SEGMENT_ALIGNMENT:
            continue
        return index
    return None


def _is_dynamic(analysis: ElfAnalysis, kinds: list[str | int]) -> bool:
    """Fixed-address executables can also depend on the runtime loader."""
    return analysis.elf.header["e_type"] == "ET_DYN" or any(
        kind in ("PT_DYNAMIC", "PT_INTERP", 2, 3) for kind in kinds
    )


def _plan_dynamic_tail_placement(analysis: ElfAnalysis,
                                 placements: list[dict]) -> bool:
    """Place a dynamically linked implant in the first RX LOAD's low virtual-address gap.

    The appended bytes keep the first LOAD's offset/vaddr identity.  This is
    close enough to the original call sites for PC-relative branches and
    avoids an absolute J/JAL to a statically chosen DSO address.
    """
    kinds = [s.header["p_type"] for s in analysis.elf.iter_segments()]
    if not _is_dynamic(analysis, kinds):
        return False
    pending = [place for place in placements
               if place.get("placement_strategy") == "appended_pt_load"]
    executable = sorted(analysis.executable_segments(), key=lambda s: s["vaddr"])
    if not pending or not executable:
        return False
    first = min(executable, key=lambda item: item["offset"])
    if first["memsz"] != first["filesz"]:
        return False
    segment_index = executable.index(first)
    limit = min((segment["vaddr"] for segment in analysis.load_segments()
                 if segment["vaddr"] > first["vaddr"]), default=1 << 32)
    # Plan without mutating the inputs. On failure the appended LOAD still
    # needs every pending placement, including any that individually fit.
    cursor = first["vaddr"] + len(analysis.data) - first["offset"]
    addresses = []
    for place in pending:
        start = (cursor + 15) & ~15
        cursor = start + place["size"]
        if cursor > limit:
            return False
        addresses.append(start)
    for place, start in zip(pending, addresses):
        place.update(file_off=first["offset"] + start - first["vaddr"],
                     vaddr=start, segment_index=segment_index,
                     placement_strategy="dynamic_first_load_tail")
    return True


def _plan_appended_placement(analysis: ElfAnalysis,
                             placements: list[dict]) -> tuple[int, int, int, int]:
    """Plan one RX LOAD after all mappings and metadata.

    Keep the original table mapped for the dynamic loader. Only static
    executables without a reusable slot may relocate the table.
    """
    loads = analysis.load_segments()
    if not loads:
        return -1, 0, 0, 0
    mapped_end = max(segment["vaddr"] + segment["memsz"] for segment in loads)
    kinds = [s.header["p_type"] for s in analysis.elf.iter_segments()]
    index = _unused_pt_null_index(analysis, kinds)
    replaced = "PT_NULL"
    if index is None:
        dynamic = _is_dynamic(analysis, kinds)
        # Processor-specific type 0x70000000 is never disposable on ARM.
        if (dynamic and analysis.elf.header["e_machine"] == "EM_MIPS"
                and "PT_PHDR" not in kinds and 6 not in kinds):
            index = next((i for i, kind in enumerate(kinds)
                          if kind in (0x70000000, "PT_MIPS_REGINFO", "PT_REGINFO")), None)
            replaced = "PT_REGINFO"
        if index is None:
            index = next((i for i, kind in enumerate(kinds)
                          if kind in ("PT_NOTE", 4)), None)
            replaced = "PT_NOTE"
        if index is None and dynamic:
            return -1, 0, 0, 0

    if index is None:
        index = int(analysis.elf.header["e_phnum"])
        replaced = None
        first_load = min(loads, key=lambda item: item["offset"])
        minimum_offset = max(
            len(analysis.data),
            first_load["offset"] + (mapped_end - first_load["vaddr"]) + 1,
        )
        file_offset = (minimum_offset + APPEND_SEGMENT_ALIGNMENT - 1) \
            & ~(APPEND_SEGMENT_ALIGNMENT - 1)
        vaddr = first_load["vaddr"] + (file_offset - first_load["offset"])
        if vaddr <= mapped_end or file_offset % APPEND_SEGMENT_ALIGNMENT != \
                vaddr % APPEND_SEGMENT_ALIGNMENT or vaddr > 0xFFFFFFFF:
            return -1, 0, 0, vaddr
        phdr_size = (index + 1) * int(analysis.elf.header["e_phentsize"])
    else:
        file_offset = (len(analysis.data) + 7) & ~7
        phdr_size = 0

    phase = file_offset % APPEND_SEGMENT_ALIGNMENT
    # The appended RX segment must not share a 64 KiB page with any existing
    # mapping: the loader maps each LOAD page-aligned and would otherwise
    # apply RX over a RW data page (or vice versa) and crash on the first
    # data access.  Start from the page after the last mapped page.
    mapped_page_end = (mapped_end + APPEND_SEGMENT_ALIGNMENT - 1) & ~(APPEND_SEGMENT_ALIGNMENT - 1)
    vaddr = mapped_page_end + phase
    if vaddr <= mapped_end:
        vaddr += APPEND_SEGMENT_ALIGNMENT
    if vaddr > 0xFFFFFFFF:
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
        placement["replaced_phdr_type"] = replaced
        cursor_offset += placement["size"]
        cursor_offset = (cursor_offset + 7) & ~7
        cursor_vaddr += placement["size"]
        cursor_vaddr = (cursor_vaddr + 7) & ~7
    if cursor_vaddr > 1 << 32 or cursor_offset > 1 << 32:
        return -1, 0, 0, vaddr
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
        data[offset:offset + phnum * phentsize] = data[
            phoff:phoff + phnum * phentsize]
        phdr_index = next((
            segment_index for segment_index, segment
            in enumerate(analysis.elf.iter_segments())
            if segment.header["p_type"] == "PT_PHDR"
        ), -1)
        if phdr_index >= 0:
            struct.pack_into(
                analysis.byte_order + "8I", data,
                offset + phdr_index * phentsize,
                6, offset, vaddr, vaddr,
                (index + 1) * phentsize, (index + 1) * phentsize,
                4, 4,
            )
        entry = offset + index * phentsize
        struct.pack_into(
            analysis.byte_order + "I", data, 28, offset)
        struct.pack_into(analysis.byte_order + "H", data, 44, index + 1)
    struct.pack_into(
        analysis.byte_order + "8I", data, entry,
        PT_LOAD, offset, vaddr, vaddr, size, size, 0x5,
        APPEND_SEGMENT_ALIGNMENT,
    )


def _validated_spans(analysis: ElfAnalysis, edits: list[dict]) -> dict[int, dict]:
    """Resolve each site once and reject stale or conflicting edits before compilation."""
    counts = Counter(edit["site"] for edit in edits)
    duplicates = [site for site, count in counts.items() if count > 1]
    if duplicates:
        raise RepairError("repair_invalid", f"Duplicate edit site {min(duplicates):#x}")
    spans = {}
    for edit in edits:
        site = edit["site"]
        try:
            span = analysis.indirect_call_at(site)
            offset = analysis.vaddr_to_offset(span["redirect_vaddr"])
            actual = analysis.bytes_at(site, len(edit["expected_hex"]) // 2)
        except ValueError as exc:
            raise RepairError("repair_invalid", str(exc)) from exc
        size = span["redirect_span"]
        if offset is None or size <= 0 or offset + size > len(analysis.data):
            raise RepairError("repair_invalid", "Invalid redirect window")
        if actual.hex() != edit["expected_hex"]:
            raise RepairError("repair_invalid",
                              f"Site {site:#x} bytes changed since evidence; "
                              "proposal is stale")
        spans[site] = {**span, "redirect_offset": offset}

    # Disjoint virtual mappings can still alias the same file bytes.
    for key in ("redirect_vaddr", "redirect_offset"):
        ordered = sorted(spans, key=lambda site: (spans[site][key], site))
        for left, right in pairwise(ordered):
            if spans[left][key] + spans[left]["redirect_span"] > spans[right][key]:
                raise RepairError(
                    "repair_invalid",
                    f"Overlapping redirect windows at {left:#x} and {right:#x}")
    return spans


def _expand_wrapper(backend: ArchitectureBackend, analysis: ElfAnalysis, site: int,
                    span: Mapping[str, Any], source: str) -> str:
    return backend.wrapper_source(
        source, replayed_gap_hex=span.get("replayed_gap_hex", ""),
        replayed_delay_hex=span.get("replayed_delay_hex", ""), sequence=span.get("sequence", ""),
        position_independent=analysis.elf.header["e_type"] == "ET_DYN",
        redirect_vaddr=span.get("redirect_vaddr"), return_vaddr=site + len(span["bytes_hex"]) // 2)


def legacy_wrapper_source(target: Path, site: int, source: str) -> str:
    """Reconstruct the translation unit hashed by pre-input-digest wrapper builds."""
    backend = backend_for_target_bytes(target.read_bytes())
    with backend.analyze_elf(target) as analysis:
        span = analysis.indirect_call_at(site)
        if span.get("sequence") in ("direct_jal", "direct_bl"):
            return source
        return _expand_wrapper(backend, analysis, site, span, source)


def build_candidate(target: Path, edits: list[dict], out_dir: Path, *,
                    code_hex_by_site: dict[int, str] | None = None,
                    deadline: float | None = None,
                    allow_witness_trace: bool = False) -> dict:
    """Produce the patched candidate binary from validated edits.

    Multi-edit correctness: each edit's compiled code goes into its OWN
    padding region and each call site redirects to ITS implant -- edits are
    never silently merged. Placement is sequential: implant i+1 starts after
    implant i within the same padding block, moving to the next block when
    the current one is exhausted. code_hex_by_site lets tests inject the
    compiled code without invoking clang."""
    if not edits:
        raise RepairError("repair_invalid", "No edits to implant")
    if allow_witness_trace is True and (code_hex_by_site is not None or
                                       any("effect" in edit for edit in edits)):
        raise RepairError("repair_invalid", "Execution witnesses require C edits")
    max_code_bytes = 8192 if allow_witness_trace is True else MAX_CODE_BYTES
    out_dir.mkdir(parents=True, exist_ok=True)
    target_bytes = Path(target).read_bytes()
    backend = backend_for_target_bytes(target_bytes)
    architecture = backend.name
    with backend.analyze_elf(target) as analysis:
        original_span_by_site = _validated_spans(analysis, edits)
        codes: list[bytes] = []
        jump_tables: list[list[dict]] = []
        branch_tables: list[list[dict]] = []
        external_target_tables: list[dict[int, int]] = []
        entry_offsets: list[int] = []
        artifacts: list[dict] = []
        for edit_index, edit in enumerate(edits, start=1):
            original_span = original_span_by_site[edit["site"]]
            mode = edit.get("mode", "leaf")
            if (mode == "leaf" and architecture in (MIPS32BE, MIPS32LE)
                    and (original_span.get("replayed_gap_hex")
                         or (analysis.elf.header["e_type"] == "ET_DYN"
                             and original_span.get("sequence") == "canonical_16_byte"))):
                raise RepairError(
                    "repair_invalid", "Leaf mode cannot drop replayed instructions at split "
                    "or PIC redirect site; use wrapper mode")
            if code_hex_by_site is not None:
                code = bytes.fromhex(code_hex_by_site[edit["site"]])
                source_digest = hashlib.sha256(edit["source"].encode("utf-8")).hexdigest()
                codes.append(code)
                jump_tables.append([])
                branch_tables.append([])
                external_target_tables.append({})
                entry_offsets.append(0)
                artifacts.append({
                    "site": edit["site"], "source": None, "object": None,
                    "mode": mode,
                    "original_callee": original_span.get("callee"),
                    "original_got_vaddr": original_span.get("got_vaddr"),
                    "replayed_gap_hex": original_span.get("replayed_gap_hex", ""),
                    "replayed_delay_hex": "",
                    "preserved_delay_hex": original_span.get(
                        "preserved_delay_hex", ""),
                    "source_sha256": source_digest,
                    "input_source_sha256": source_digest,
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
                    target_e_flags = analysis.elf.header["e_flags"]
                    observer_path = compile_repair_object(
                        edit["source"], workdir, deadline=deadline,
                        flags=[f"--target={backend.compiler_target}",
                               *backend.compiler_flags_for_elf(target_e_flags), "-O1", "-c"],
                        architecture=architecture,
                        target_e_flags=target_e_flags)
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
                raw_source = edit["source"]
                source = raw_source
                if mode == "wrapper":
                    original_target = (
                        original_span.get("target")
                        if original_span.get("sequence") in {
                            "direct_jal", "direct_bl"}
                        else None)
                    direct_jal_wrapper = original_target is not None
                    if not direct_jal_wrapper:
                        source = _expand_wrapper(backend, analysis, edit["site"], original_span, source)
                else:
                    direct_jal_wrapper = False
                    original_target = None
                # Prefer PIC for standalone traces. Embedded trampolines must
                # retain the target's relocation model for their internal call.
                target_e_flags = analysis.elf.header["e_flags"]
                if direct_jal_wrapper:
                    object_path = compile_repair_object(
                        source, workdir, deadline=deadline, architecture=architecture,
                        position_independent=allow_witness_trace is True,
                        target_e_flags=target_e_flags)
                    verdict = validate_repair_object(
                        object_path, mode="leaf", architecture=architecture,
                        allow_witness_trace=allow_witness_trace)
                else:
                    object_path = compile_repair_object(
                        source, workdir, deadline=deadline, architecture=architecture,
                        position_independent=(analysis.elf.header["e_type"] == "ET_DYN"
                                              or (mode == "leaf" and allow_witness_trace is True)),
                        target_e_flags=target_e_flags)
                    verdict = validate_repair_object(
                        object_path, mode=mode, architecture=architecture,
                        allow_witness_trace=allow_witness_trace,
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
                code = codes[-1]
                artifacts.append({
                    "site": edit["site"],
                    "mode": mode,
                    "source": str((workdir / "repair.c").relative_to(out_dir)),
                    "object": str(object_path.relative_to(out_dir)),
                    "source_sha256": sha(workdir / "repair.c"),
                    "input_source_sha256": hashlib.sha256(raw_source.encode("utf-8")).hexdigest(),
                    "object_sha256": sha(object_path),
                    "code_sha256": hashlib.sha256(code).hexdigest(),
                    "sha256": sha(object_path),
                })
            if len(code) > max_code_bytes or len(code) % 4:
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
                site = original_span_by_site[edit["site"]]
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
            site = original_span_by_site[edit["site"]]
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
        first_append = next((place for place in placements
                             if place.get("placement_strategy") == "appended_pt_load"), None)
        dynamic_tail = first_append is not None and _plan_dynamic_tail_placement(analysis, placements)
        if first_append is not None and not dynamic_tail:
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
            site = original_span_by_site[edit["site"]]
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
            required_end = append_offset + append_size
            if len(data) < required_end:
                data.extend(b"\0" * (required_end - len(data)))
        implants = []
        # 1. Write each implant and rebase its intra-section jumps.
        for edit, code, place, jumps, externals, entry_offset, branches in zip(
                edits, codes, placements, jump_tables,
                external_target_tables, entry_offsets, branch_tables):
            file_off, implant_vaddr = place["file_off"], place["vaddr"]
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
        # A relocated table must include extensions to existing LOADs.
        if appended_index >= 0:
            _write_appended_load_phdr(data, analysis, appended_index,
                                      append_offset, append_vaddr, append_size)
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
            original_span = original_span_by_site[edit["site"]]
            if original_span.get("sequence") in {"direct_jal", "direct_bl"}:
                implant = implants_by_site.get(edit["site"])
                if implant is not None:
                    implant.update({
                        "entry_offset": entry_offset,
                        "trampoline_offset": entry_offset,
                        "architecture_generated_trampoline": True,
                        "original_direct_target": original_span["target"],
                        "original_direct_target_hex": original_span[
                            "target_hex"],
                        "original_call_kind": original_span["sequence"],
                    })
                continue
            wrapper_off = place["file_off"] + entry_offset
            implant_size = len(implants_by_site[edit["site"]]["hex"]) // 2
            trampoline_size = implant_size - entry_offset
            if trampoline_size <= 0:
                raise RepairError("repair_invalid",
                                  "Wrapper trampoline is empty")
            lw_word_off, original_lw_offset = backend.patch_original_callee_load(
                data, wrapper_off, trampoline_size,
                original_span.get("got_load_hex", edit["expected_hex"]))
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
        # Encode and record each redirect exactly once from the validated site.
        edit_records = []
        for edit, place, entry_offset in zip(edits, placements, entry_offsets):
            span = original_span_by_site[edit["site"]]
            offset, size = span["redirect_offset"], span["redirect_span"]
            entry = place["vaddr"] + entry_offset
            try:
                redirect = backend.encode_redirect(span, entry)
            except ValueError as exc:
                raise RepairError("repair_invalid", str(exc)) from exc
            if len(redirect) != size:
                raise RepairError("repair_invalid", "Redirect size does not match window")
            data[offset:offset + size] = redirect
            edit_records.append({
                "site": edit["site"], "expected_hex": edit["expected_hex"],
                "mode": edit.get("mode", "leaf"),
                "redirect_vaddr": span["redirect_vaddr"], "redirect_span": size,
                "replayed_gap_hex": span.get("replayed_gap_hex", ""),
                "replayed_delay_hex": span.get("replayed_delay_hex", ""),
                "preserved_delay_hex": span.get("preserved_delay_hex", ""),
                "redirect_hex": redirect.hex(),
                "implant_vaddr": place["vaddr"], "entry_vaddr": entry,
                "placement_strategy": place.get("placement_strategy", "executable_padding"),
            })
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
                and original_span_by_site[edit["site"]].get(
                    "sequence") in {"direct_jal", "direct_bl"}
                for edit in edits) else 1,
            "artifacts": artifacts,
            "edits": edit_records,
            "placements": [
                {"vaddr": place["vaddr"],
                 "file_off": place["file_off"]}
                for place in placements
            ],
            **({"appended_pt_load": {
                "phdr_index": appended_index,
                "file_offset": append_offset,
                "vaddr": append_vaddr,
                "implant_vaddr": first_append["vaddr"],
                "replaced_phdr_type": first_append["replaced_phdr_type"],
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
    """Extend one PT_LOAD header in place. Program headers live right after
    the ELF header; each entry is 32 bytes (ELF32). The patched values must
    stay within the containing page block (checked by the caller's bounds)."""
    phoff = analysis.elf.header["e_phoff"]
    phentsize = analysis.elf.header["e_phentsize"]
    index = 0
    for current in analysis.elf.iter_segments():
        if current.header["p_type"] == "PT_LOAD" \
                and current.header["p_vaddr"] == segment["vaddr"]:
            break
        index += 1
    entry = phoff + index * phentsize
    # ELF32 Phdr layout: p_type(4) p_offset(4) p_vaddr(4) p_paddr(4)
    #                    p_filesz(4) p_memsz(4) p_flags(4) p_align(4)
    filesz_off = entry + 16
    memsz_off = entry + 20
    word_order = analysis.byte_order + "I"
    filesz = struct.unpack(word_order, data[filesz_off:filesz_off + 4])[0]
    memsz = struct.unpack(word_order, data[memsz_off:memsz_off + 4])[0]
    struct.pack_into(word_order, data, filesz_off, filesz + filesz_delta)
    struct.pack_into(word_order, data, memsz_off, memsz + memsz_delta)
