"""Bounded edits to an original ELF and optional placement of one shared RX helper."""
from __future__ import annotations

import hashlib
import re
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from ..arch.general_elf_arch import compile_general_helper, detect_general_elf_arch
from ..arch.registry import backend_for_target_bytes
from .elf_structural_audit import audit_elf_pair
from .source_preservation import source_violations

# Machine, ELF class, opcode, PC bias, immediate width (0 for MIPS pseudo-direct).
_BRANCHES = {
    "mips_jal": (8, 32, 3 << 26, 4, 0),
    "mips_j": (8, 32, 2 << 26, 4, 0),
    "arm_bl": (40, 32, 0xEB000000, 8, 24),
    "arm_b": (40, 32, 0xEA000000, 8, 24),
    "aarch64_bl": (183, 64, 0x94000000, 0, 26),
    "aarch64_b": (183, 64, 0x14000000, 0, 26),
}
_THUMB = {"thumb_bl": 0xD000, "thumb_b": 0x9000, "thumb_blx": 0xC000}
_X86 = {"x86_64_call": 0xE8, "x86_64_jmp": 0xE9}
BRANCH_NAMES = (*_BRANCHES, *_THUMB, *_X86)
_RX = 5
_LOAD = 1


@dataclass(frozen=True)
class _Segment:
    kind: int
    flags: int
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    align: int

    @property
    def end(self):
        return self.offset + self.filesz


class _Layout:
    """Read only the geometry needed for planning. Check 3 audits both full images."""

    def __init__(self, data):
        self.data = data
        if (len(data) < 16 or data[:4] != b"\x7fELF" or data[4] not in (1, 2)
                or data[5] not in (1, 2)):
            raise ValueError("Invalid ELF identification")
        self.bits = data[4] * 32
        self.endian = "<" if data[5] == 1 else ">"
        self.word = "I" if self.bits == 32 else "Q"
        header = struct.Struct(self.endian + "16sHHI" + self.word * 3 + "I6H")
        self.phdr = struct.Struct(self.endian + ("8I" if self.bits == 32 else "II6Q"))
        if len(data) < header.size:
            raise ValueError("Truncated ELF header")
        (_, kind, self.machine, _, _, self.phoff, self.shoff, self.e_flags, self.ehsize, stride,
         count, self.shstride, self.shcount, _) = header.unpack_from(data)
        self.table = self.phoff, self.phoff + count * stride
        if (self.ehsize != header.size or stride != self.phdr.size or self.table[1] > len(data)
                or self.phoff < header.size or self.shoff + self.shstride * self.shcount > len(data)
                or self.shcount and self.shstride != (40 if self.bits == 32 else 64)):
            raise ValueError("Invalid ELF table bounds")
        self.entries = []
        for fields in self.phdr.iter_unpack(memoryview(data)[self.phoff:self.table[1]]):
            if self.bits == 32:
                fields = (fields[0], fields[6], *fields[1:6], fields[7])
            p = _Segment(*fields)
            if p.kind == _LOAD and (p.end > len(data) or p.filesz > p.memsz
                                    or p.vaddr + p.memsz > 1 << self.bits):
                raise ValueError("Invalid PT_LOAD extent")
            self.entries.append(p)
        self.dynamic = kind == 3 or any(p.kind in (2, 3) for p in self.entries)

    def file_offset(self, site, size):
        offsets = [p.offset + site - p.vaddr for p in self.entries if p.kind == _LOAD
                   and p.vaddr <= site and site + size <= p.vaddr + p.filesz]
        if len(offsets) != 1 or offsets[0] + size > len(self.data):
            raise ValueError(f"Invalid file-backed PT_LOAD edit at {site:#x}")
        return offsets[0]


def _decode(value, name, limit=256):
    if (not isinstance(value, str) or not 2 <= len(value) <= limit * 2
            or len(value) % 2 or not re.fullmatch("[a-fA-F0-9]+", value)):
        raise ValueError(f"Invalid {name}, expected 1..{limit} bytes of hex")
    return bytes.fromhex(value)


def _thumb_branch(kind, site, target):
    exchange = kind == "thumb_blx"
    if site & 1 or target & (3 if exchange else 1):
        raise ValueError(f"Misaligned {kind} branch site or helper")
    pc = site + 4
    delta = target - (pc & ~3 if exchange else pc)
    if not -(1 << 24) <= delta < 1 << 24:
        raise ValueError(f"{kind} branch out of range")
    # S:I1:I2:imm10:imm11:0. BLX uses imm10L:00 for the low 12 bits.
    sign = (delta >> 24) & 1
    j1 = 1 ^ sign ^ ((delta >> 23) & 1)
    j2 = 1 ^ sign ^ ((delta >> 22) & 1)
    first = 0xF000 | (sign << 10) | ((delta >> 12) & 0x3ff)
    second = _THUMB[kind] | (j1 << 13) | (j2 << 11) | ((delta >> 1) & 0x7ff)
    return struct.pack("<HH", first, second)


def _branch(image, kind, site, target):
    if kind not in ("mips_jal", "mips_j") and image.endian != "<":
        raise ValueError(f"{kind} requires a little-endian ELF architecture")
    if kind in _THUMB or kind in _X86:
        expected = (40, 32) if kind in _THUMB else (62, 64)
        if (image.machine, image.bits) != expected:
            raise ValueError(f"{kind} does not match ELF architecture")
        if kind in _THUMB:
            return _thumb_branch(kind, site, target)
        delta = target - (site + 5)
        if not -(1 << 31) <= delta < 1 << 31:
            raise ValueError(f"{kind} branch out of range")
        return struct.pack("<Bi", _X86[kind], delta)
    machine, bits, opcode, bias, width = _BRANCHES[kind]
    if (image.machine, image.bits) != (machine, bits):
        raise ValueError(f"{kind} does not match ELF architecture")
    if (site | target) & 3:
        raise ValueError("Branch and helper must be word aligned")
    pc = site + bias
    if not width:
        if (target ^ pc) & 0xF0000000:
            raise ValueError("MIPS branch outside the 256 MiB region")
        field = (target >> 2) & 0x03FFFFFF
    else:
        words = (target - pc) >> 2
        limit = 1 << (width - 1)
        if not -limit <= words < limit:
            raise ValueError(f"{kind} branch out of range")
        field = words & ((1 << width) - 1)
    return struct.pack(image.endian + "I", opcode | field)


def _protected(image):
    yield 0, image.ehsize, "ELF header"
    yield *image.table, "program header table"
    kinds = {2: "PT_DYNAMIC", 3: "PT_INTERP", 6: "PT_PHDR", 0x70000001: "PT_ARM_EXIDX"}
    if image.machine == 40:
        kinds[0x70000000] = "PT_ARM_ARCHEXT"
    for p in image.entries:
        if p.kind in kinds and p.filesz:
            yield p.offset, p.end, kinds[p.kind]


def _check_edits(image, edits, has_helper):
    if (not isinstance(edits, Sequence) or isinstance(edits, (str, bytes, bytearray))
            or not 1 <= len(edits) <= 32):
        raise ValueError("byte_edits must contain 1..32 edits")
    reserved = list(_protected(image))
    rows = []
    for edit in edits:
        if not isinstance(edit, Mapping):
            raise ValueError("Expected an edit object")
        site, reason = edit.get("vaddr"), edit.get("reason", "")
        if type(site) is not int or site <= 0 or not isinstance(reason, str):
            raise ValueError("Expected a positive integer vaddr and string reason")
        original = _decode(edit.get("expected_hex"), "expected_hex")
        size = len(original)
        off = image.file_offset(site, size)
        for start, end, label in reserved:
            if start < off + size and off < end:
                raise ValueError(f"Edit at {site:#x} overlaps {label}")
        reserved.append((off, off + size, "another edit"))
        if image.data[off:off + size] != original:
            raise ValueError(f"Stale expected_hex at {site:#x}")
        if ("replacement_hex" in edit) == ("branch_to_helper" in edit):
            raise ValueError("Specify exactly one of replacement_hex or branch_to_helper")
        row = dict(site=site, file_offset=off, length=size, expected_hex=original.hex(), reason=reason)
        if "branch_to_helper" in edit:
            kind = edit["branch_to_helper"]
            if kind not in BRANCH_NAMES or not has_helper:
                raise ValueError("Expected a supported branch_to_helper and a helper payload")
            required = 5 if kind in _X86 else 4
            if size != required:
                raise ValueError(f"{kind} requires {required} bytes of expected_hex")
            if not any(p.kind == _LOAD and p.flags & 1 and p.vaddr <= site
                       and site + size <= p.vaddr + p.filesz for p in image.entries):
                raise ValueError("Branch site must be executable")
            row["branch_to_helper"] = kind
        else:
            replacement = _decode(edit["replacement_hex"], "replacement_hex")
            if len(replacement) != size:
                raise ValueError("replacement_hex length differs from expected_hex")
            row["replacement_hex"] = replacement.hex()
        rows.append(row)
    return rows


def _align(value, alignment):
    return (value + alignment - 1) & -alignment


def _padding_free(image, start, end):
    """Only consume unused zero padding outside all segments, tables and sections."""
    if (end > len(image.data) or end > _align(start, 4096) or any(image.data[start:end])
            or start < image.ehsize or (start < image.table[1] and image.phoff < end)
            or any(p.kind and p.filesz and p.offset < end and start < p.end for p in image.entries)):
        return False
    if image.shoff < end and start < image.shoff + image.shstride * image.shcount:
        return False
    section = struct.Struct(image.endian + "II" + image.word * 4)
    for i in range(image.shcount):
        pos = image.shoff + i * image.shstride
        _, kind, _, _, off, size = section.unpack_from(image.data, pos)
        if kind != 8 and size and off < end and start < off + size:
            return False
    return True


@dataclass(frozen=True)
class _Placement:
    strategy: str
    index: int
    segment: _Segment
    off: int
    addr: int
    size: int

    def metadata(self, image):
        p = self.segment
        extent = dict(phdr_index=self.index, offset=p.offset, vaddr=p.vaddr,
                      filesz=p.filesz, memsz=p.memsz)
        appended = tail = None
        if self.strategy == "appended_pt_load":
            previous = {0: "PT_NULL", 4: "PT_NOTE"}[image.entries[self.index].kind]
            appended = dict(extent, file_offset=p.offset, alignment=p.align, paddr=p.paddr,
                            replaced_phdr_type=previous)
        else:
            tail = extent
        place = dict(placement_strategy=self.strategy, phdr_index=self.index,
                     vaddr=self.addr, file_off=self.off, size=self.size, expanded_segment=tail)
        return dict(placements=[place], appended_pt_load=appended, dynamic_first_load_tail=tail,
                    expanded_segment=tail)

    def write(self, image, data, code):
        p = self.segment
        data.extend(bytes(max(0, p.end - len(data))))
        entry = image.phoff + self.index * image.phdr.size
        fields = p.offset, p.vaddr, p.paddr, p.filesz, p.memsz
        if image.bits == 32:
            image.phdr.pack_into(data, entry, p.kind, *fields, p.flags, p.align)
        else:
            image.phdr.pack_into(data, entry, p.kind, p.flags, *fields, p.align)
        data[self.off:self.off + self.size] = code


def _plan(image: _Layout, size: int) -> _Placement:
    """Only the first RX load can expand under the structural audit contract."""
    loads = [(i, p) for i, p in enumerate(image.entries) if p.kind == _LOAD]
    limit = 1 << image.bits
    first = next(((i, p) for i, p in loads if p.flags == _RX), None)
    slot = next((i for kind in (0, 4) for i, p in enumerate(image.entries) if p.kind == kind), None)
    if first:
        index, rx = first
        bound = min((p.vaddr for _, p in loads if p.vaddr > rx.vaddr), default=limit)
        if rx.memsz == rx.filesz:
            for strategy, start in (("executable_padding", rx.end),
                                    ("dynamic_first_load_tail", len(image.data))):
                addr = _align(rx.vaddr + start - rx.offset, 8)
                off = rx.offset + addr - rx.vaddr
                if addr + size > bound or off + size >= limit:
                    continue
                if strategy == "executable_padding":
                    if not _padding_free(image, rx.end, off + size):
                        continue
                elif not image.dynamic and (slot is not None or rx.end != len(image.data)):
                    continue
                length = off + size - rx.offset
                return _Placement(strategy, index, replace(rx, filesz=length, memsz=length),
                                  off, addr, size)
    if slot is None:
        raise ValueError("No safe RX padding, tail or PT_NULL/PT_NOTE slot for helper")
    # Keep the new mapping on a separate virtual page with a congruent file offset.
    alignment = 0x10000
    off = _align(len(image.data), 8)
    addr = _align(max(p.vaddr + p.memsz for _, p in loads), alignment) + off % alignment
    length = _align(size, 8)
    if addr + length > limit or off + length >= limit:
        raise ValueError("Appended PT_LOAD exceeds ELF address space")
    segment = _Segment(_LOAD, _RX, off, addr, addr, length, length, alignment)
    return _Placement("appended_pt_load", slot, segment, off, addr, size)


def audit_custom_elf(before, after, edits, record, appended_region=None):
    """Reconstruct authorized windows from baseline mappings and measured helper bytes."""
    image = _Layout(before)
    if (not isinstance(edits, (list, tuple)) or not 1 <= len(edits) <= 32
            or any(not isinstance(e, Mapping) for e in edits)):
        raise ValueError("Invalid declared_edits")
    if (("edits" in record and record["edits"] != edits)
            or ("implants" in record and record["implants"] != [dict(site=e["site"]) for e in edits])):
        raise ValueError("Coverage records disagree with declared_edits")
    requests = [dict(vaddr=e["site"], expected_hex=e["expected_hex"],
                     replacement_hex=e["replacement_hex"], reason=e.get("reason", "")) for e in edits]
    canonical = _check_edits(image, requests, False)
    for e, row in zip(edits, canonical):
        off, size = row["file_offset"], row["length"]
        if (type(e["file_offset"]) is not int or type(e["length"]) is not int
                or (off, size) != (e["file_offset"], e["length"])):
            raise ValueError("Declared site and file window disagree")
        if after[off:off + size].hex() != row["replacement_hex"]:
            raise ValueError(f"Incorrect replacement_hex at {off:#x}")
    helpers = record.get("verified_helpers", [])
    if not isinstance(helpers, (tuple, list)) or len(helpers) > 1:
        raise ValueError("Invalid verified_helpers")
    windows = []
    metadata = dict(appended_pt_load=None, dynamic_first_load_tail=None, expanded_segment=None,
                    placements=[])
    if helpers:
        h = helpers[0]
        if (not isinstance(h, Mapping) or any(type(h[k]) is not int for k in
                                             ("vaddr", "file_offset", "length"))
                or not 1 <= h["length"] <= 65536):
            raise ValueError("Invalid helper extent")
        plan = _plan(image, h["length"])
        if (plan.addr, plan.off) != (h["vaddr"], h["file_offset"]):
            raise ValueError("Helper does not match safe RX placement")
        end = plan.off + plan.size
        if hashlib.sha256(after[plan.off:end]).hexdigest() != h["sha256"]:
            raise ValueError("Helper sha256 mismatch")
        windows.append((plan.off, end))
        metadata = plan.metadata(image)
    if (any(record.get(k, [] if k == "placements" else None) != v for k, v in metadata.items())
            or ("helper_regions" in record and record["helper_regions"] != helpers)):
        raise ValueError("Inconsistent helper placement evidence")
    # The shared auditor also accepts legacy implant edits. Only use the
    # reconstructed PHDR authority here, never a caller-supplied legacy edit.
    return audit_elf_pair(image.data, after, declared_edits=canonical,
                          record=dict(metadata, edits=[]), verified_helpers=windows,
                          appended_region=appended_region)


def build_custom_elf_candidate(
    baseline_path: Path, out_dir: Path, *, byte_edits: Sequence[Mapping[str, Any]],
    helper_c_source: str | None = None, helper_code_hex: str | None = None,
    helper_thumb: bool = False, deadline: float | None = None,
) -> dict:
    """Build a measured candidate from bounded, baseline-checked ELF edits."""
    if any(x is not None and not isinstance(x, str) for x in (helper_c_source, helper_code_hex)):
        raise ValueError("Expected helper strings")
    if helper_c_source and helper_code_hex:
        raise ValueError("Helper C and hex are mutually exclusive")
    if type(helper_thumb) is not bool:
        raise ValueError("Expected boolean helper_thumb")
    before = baseline_path.read_bytes()
    image = _Layout(before)
    edits = _check_edits(image, byte_edits, bool(helper_c_source or helper_code_hex))
    branches = {row["branch_to_helper"] for row in edits if "branch_to_helper" in row}
    thumb = helper_thumb or bool(branches & {"thumb_bl", "thumb_b"})
    if thumb and ((image.machine, image.bits, image.endian) != (40, 32, "<")
                  or branches - {"thumb_bl", "thumb_b"}):
        raise ValueError("Thumb helper requires compatible ARM32 Thumb branches")
    out_dir.mkdir(parents=True, exist_ok=True)
    candidate = out_dir / "candidate"
    if candidate.resolve() == baseline_path.resolve():
        raise ValueError("Candidate must be separate from the baseline")
    backend = None
    code = bytearray()
    safety_warnings = []
    if helper_c_source:
        with TemporaryDirectory(dir=out_dir) as work:
            if image.bits == 64 or thumb:
                arch = detect_general_elf_arch(before)["name"]
                code.extend(compile_general_helper(
                    arch, helper_c_source, Path(work), thumb=thumb, deadline=deadline,
                    safety_warnings=safety_warnings))
            else:
                safety_warnings.extend(source_violations(helper_c_source))
                backend = backend_for_target_bytes(before)
                obj = backend.compile_repair(
                    helper_c_source, Path(work), deadline=deadline, target_e_flags=image.e_flags)
                validated = backend.validate_repair_object(obj, mode="leaf")
                code.extend(_decode(validated["code_hex"], "helper_code_hex", 65536))
    elif helper_code_hex:
        code.extend(_decode(helper_code_hex, "helper_code_hex", 65536))
    data = bytearray(before)
    # The endpoint coverage reader still consumes edits and implants by site.
    record = dict(patch_strategy="general_elf", target_sha256=hashlib.sha256(before).hexdigest(),
                  edits=edits, implants=[dict(site=e["site"]) for e in edits],
                  declared_edits=edits, verified_helpers=[], appended_pt_load=None, placements=[])
    if code:
        plan = _plan(image, len(code))
        if backend is not None:
            backend.relocate_implant(code, plan.addr, external_targets=validated.get("external_targets", {}),
                                     branches=validated.get("branches", []), jumps=validated["jumps"])
        plan.write(image, data, code)
        record.update(plan.metadata(image))
        record["verified_helpers"].append(dict(vaddr=plan.addr, file_offset=plan.off,
                                               length=len(code), sha256=hashlib.sha256(code).hexdigest()))
        if not record["appended_pt_load"]:
            record["helper_regions"] = record["verified_helpers"]
        for row in edits:
            if "branch_to_helper" in row:
                row["replacement_hex"] = _branch(image, row.pop("branch_to_helper"),
                                                 row["site"], plan.addr).hex()
    for row in edits:
        off = row["file_offset"]
        data[off:off + row["length"]] = bytes.fromhex(row["replacement_hex"])
    record["candidate_sha256"] = hashlib.sha256(data).hexdigest()
    audit_custom_elf(before, bytes(data), edits, record)
    with TemporaryDirectory(dir=out_dir) as staging:
        staged = Path(staging) / "candidate"
        staged.write_bytes(data)
        staged.chmod(0o755)
        staged.replace(candidate)
    return {"candidate": candidate, "record": record, "safety_warnings": safety_warnings}
