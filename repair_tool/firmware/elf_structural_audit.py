"""Check ELF loader geometry and account for candidate bytes independently of the ISA backend."""
from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace

_PT_NULL, _PT_LOAD, _PT_DYNAMIC, _PT_INTERP, _PT_NOTE, _PT_PHDR = 0, 1, 2, 3, 4, 6
_MIPS_REGINFO = _ARM_ARCHEXT = 0x70000000
_ARM_EXIDX = 0x70000001
_EM_MIPS, _EM_ARM = 8, 40
_RX, _WX = 5, 3
_Window = tuple[int, int]  # half-open file offsets


@dataclass(frozen=True, slots=True)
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


@dataclass(frozen=True, slots=True)
class _Image:
    data: bytes
    bits: int
    endian: str
    kind: int
    machine: int
    ehsize: int
    phoff: int
    entsize: int
    entries: tuple[_Segment, ...]

    @property
    def dynamic(self):
        return self.kind == 3 or any(p.kind in (_PT_DYNAMIC, _PT_INTERP) for p in self.entries)

    @property
    def table(self):
        return self.phoff, self.phoff + self.entsize * len(self.entries)

    def entry(self, index):
        start = self.phoff + self.entsize * index
        return self.data[start:start + self.entsize]

    def file_offset(self, address, size):
        offsets = [p.offset + address - p.vaddr for p in self.entries
                   if p.kind == _PT_LOAD and p.vaddr <= address
                   and address + size <= p.vaddr + p.filesz]
        if len(offsets) != 1:
            raise ValueError(f"Invalid file-backed PT_LOAD window at {address:#x}")
        return offsets[0]


def _parse(data: bytes) -> _Image:
    if (len(data) < 16 or data[:4] != b"\x7fELF" or data[4] not in (1, 2)
            or data[5] not in (1, 2) or data[6] != 1):
        raise ValueError("Invalid ELF identification")
    bits = 32 if data[4] == 1 else 64
    endian = "<" if data[5] == 1 else ">"
    header = struct.Struct(endian + ("16sHHIIIIIHHHHHH" if bits == 32 else "16sHHIQQQIHHHHHH"))
    if len(data) < header.size:
        raise ValueError(f"Truncated ELF{bits} header")
    phdr = struct.Struct(endian + ("8I" if bits == 32 else "II6Q"))
    (_, kind, machine, version, _, phoff, shoff, _, ehsize, entsize,
     count, shentsize, shnum, shstrndx) = header.unpack_from(data)
    if kind not in (2, 3) or not machine or version != 1 or ehsize != header.size:
        raise ValueError("Invalid executable ELF header")
    if (entsize != phdr.size or phoff < ehsize or count in (0, 0xffff)
            or phoff + entsize * count > len(data)):
        raise ValueError("Invalid ELF program-header table")
    if shoff or shnum or shstrndx:
        if (shoff < ehsize or shentsize != (40 if bits == 32 else 64)
                or not shnum or shoff + shnum * shentsize > len(data) or shstrndx >= shnum):
            raise ValueError("Invalid ELF section-header table")

    entries = []
    mappings = []
    for index in range(count):
        fields = phdr.unpack_from(data, phoff + index * entsize)
        if bits == 32:
            fields = (fields[0], fields[6], *fields[1:6], fields[7])
        p = _Segment(*fields)
        entries.append(p)
        if p.kind == _PT_PHDR and (p.offset != phoff or p.filesz != count * entsize):
            raise ValueError(f"PT_PHDR does not cover the program-header table at PHDR[{index}]")
        if p.kind != _PT_NULL and p.filesz and p.end > len(data):
            raise ValueError(f"PHDR[{index}] outside file")
        if p.kind != _PT_LOAD:
            continue
        if p.filesz > p.memsz or p.end > len(data) or p.vaddr + p.memsz > 1 << bits:
            raise ValueError(f"Invalid PT_LOAD extent at PHDR[{index}]")
        if p.align > 1 and (p.align & (p.align - 1) or (p.offset - p.vaddr) % p.align):
            raise ValueError(f"Invalid PT_LOAD alignment at PHDR[{index}]")
        if p.memsz:
            mappings.append((p.vaddr, p.vaddr + p.memsz))
    if not mappings:
        raise ValueError("Missing PT_LOAD mapping")
    mappings.sort()
    if any(end > start for (_, end), (start, _) in zip(mappings, mappings[1:])):
        raise ValueError("Overlapping PT_LOAD virtual mappings")
    return _Image(data, bits, endian, kind, machine, ehsize, phoff, entsize, tuple(entries))


def _number(record, *keys):
    values = [record[k] for k in keys if k in record]
    if not values or any(type(v) is not int or v < 0 or v != values[0] for v in values):
        raise ValueError(f"Invalid or missing {keys[0]}")
    return values[0]


def _window(image: _Image, edit) -> _Window:
    if isinstance(edit, (list, tuple)) and len(edit) == 2:
        edit = dict(offset=edit[0], size=edit[1])
    if not isinstance(edit, Mapping):
        raise ValueError("Expected a declared ELF edit window")
    size = _number(edit, "size", "length", "span", "redirect_span")
    offset = None
    if any(k in edit for k in ("offset", "file_offset", "file_off")):
        offset = _number(edit, "offset", "file_offset", "file_off")
    if "vaddr" in edit or "redirect_vaddr" in edit or offset is None:
        address = (_number(edit, "vaddr", "redirect_vaddr")
                   if "vaddr" in edit or "redirect_vaddr" in edit else _number(edit, "site_vaddr", "site"))
        mapped = image.file_offset(address, size)
        if offset is not None and mapped != offset:
            raise ValueError("Edit address and file offset disagree")
        offset = mapped
    if not size or offset + size > len(image.data):
        raise ValueError("Invalid edit extent")
    return offset, offset + size


def _check_header(old: _Image, new: _Image, appended):
    if (old.bits, old.endian, old.kind, old.machine) != (new.bits, new.endian, new.kind, new.machine):
        raise ValueError("ELF class, byte order, e_type or e_machine changed")
    expected = bytearray(old.data[:old.ehsize])
    if old.table != new.table:
        if (old.dynamic or not appended or _number(appended, "phdr_index") != len(old.entries)
                or len(new.entries) != len(old.entries) + 1
                or new.phoff < len(old.data) or new.entries[-1].offset != new.phoff
                or new.table[1] > new.entries[-1].end
                or any(p.kind == _PT_PHDR for p in old.entries)):
            raise ValueError("Unauthorized program-header table relocation or count")
        # Only e_phoff and e_phnum can change for a validated relocation.
        if old.bits == 32:
            struct.pack_into(old.endian + "I", expected, 28, new.phoff)
            struct.pack_into(old.endian + "H", expected, 44, len(new.entries))
        else:
            struct.pack_into(old.endian + "Q", expected, 32, new.phoff)
            struct.pack_into(old.endian + "H", expected, 56, len(new.entries))
    if expected != new.data[:new.ehsize]:
        raise ValueError("Unauthorized ELF header change")


def _check_append(p: _Segment, record: Mapping, old_size: int, new_size: int):
    if (p.kind != _PT_LOAD or p.flags != _RX or not p.filesz or p.offset < old_size
            or p.end != new_size or p.offset != _number(record, "file_offset", "offset")
            or p.vaddr != _number(record, "vaddr") or p.filesz != _number(record, "filesz")
            or p.memsz != _number(record, "memsz")
            or ("alignment" in record and p.align != _number(record, "alignment"))
            or ("paddr" in record and p.paddr != _number(record, "paddr"))):
        raise ValueError("Appended PT_LOAD does not match declared RX segment")


def _check_entries(old: _Image, new: _Image, appended, tail, helpers):
    protected = {_PT_INTERP: "PT_INTERP", _PT_DYNAMIC: "PT_DYNAMIC", _PT_PHDR: "PT_PHDR"}
    replaceable = {_PT_NULL: "PT_NULL", _PT_NOTE: "PT_NOTE"}
    if old.machine == _EM_ARM:
        protected[_ARM_ARCHEXT] = "PT_ARM_ARCHEXT"
        protected[_ARM_EXIDX] = "PT_ARM_EXIDX"
    elif old.machine == _EM_MIPS and old.dynamic and not any(
            p.kind == _PT_PHDR for p in old.entries):
        replaceable[_MIPS_REGINFO] = "PT_REGINFO"
    slot = _number(appended, "phdr_index") if appended is not None else None
    if slot is not None and slot >= len(new.entries):
        raise ValueError("Invalid appended PT_LOAD slot")
    first_rx = next((i for i, p in enumerate(old.entries)
                     if p.kind == _PT_LOAD and p.flags == _RX), None)
    extended = False
    for i, p in enumerate(new.entries):
        prev = old.entries[i] if i < len(old.entries) else None
        if (p.kind == _PT_LOAD and p.flags & _WX == _WX
                and (not prev or prev.kind != _PT_LOAD or prev.flags & _WX != _WX)):
            raise ValueError(f"New RWX (W+X) PT_LOAD at PHDR[{i}]")
        if prev and prev.kind in protected:
            if prev != p or i == slot:
                raise ValueError(f"Changed {protected[prev.kind]} at PHDR[{i}]")
            # PT_PHDR covers the table itself, whose slots are checked individually.
            if prev.kind != _PT_PHDR and (
                    old.data[prev.offset:prev.end] != new.data[p.offset:p.end]):
                raise ValueError(f"Changed {protected[prev.kind]} bytes")
        if i == slot:
            if prev and prev.kind not in replaceable:
                raise ValueError(f"Cannot replace occupied PHDR[{i}]")
            replaced = replaceable[prev.kind] if prev else None
            if appended.get("replaced_phdr_type", replaced) != replaced:
                raise ValueError(f"Incorrect replaced_phdr_type at PHDR[{i}]")
            _check_append(p, appended, len(old.data), len(new.data))
        elif prev and old.entry(i) == new.entry(i):
            continue
        elif prev and i == first_rx and tail is not None:
            if (prev.filesz != prev.memsz or p.filesz <= prev.filesz or p.filesz != p.memsz
                    or replace(prev, filesz=p.filesz, memsz=p.memsz) != p):
                raise ValueError(f"Invalid RX tail extension at PHDR[{i}]")
            for key, value in (("phdr_index", i), ("vaddr", p.vaddr), ("offset", p.offset),
                               ("filesz", p.filesz), ("memsz", p.memsz)):
                if key in tail and _number(tail, key) != value:
                    raise ValueError(f"RX tail {key} mismatch")
            if not any(prev.end <= start < end == p.end for start, end in helpers):
                raise ValueError("RX tail does not end at an authorized helper")
            extended = True
        else:
            raise ValueError(f"Unauthorized program header change at PHDR[{i}]")
    if tail is not None and not extended:
        raise ValueError("Missing declared RX tail extension")


def _account(old, new, windows):
    before, after = memoryview(old.data), memoryview(new.data)
    ranges = [(0, old.ehsize), new.table, *windows]
    if old.table != new.table:
        # Mixed placements can extend the first LOAD before copying the table.
        # Its old slot must hold either the original or the validated entry.
        for i in range(len(old.entries)):
            start = old.phoff + i * old.entsize
            if after[start:start + old.entsize] not in (old.entry(i), new.entry(i)):
                raise ValueError(f"Unexplained original PHDR[{i}] change")
        ranges.append(old.table)
    cursor = 0
    for start, end in sorted(ranges) + [(len(after), len(after))]:
        if start < cursor or end > len(after):
            raise ValueError("Overlapping or invalid patch or header windows")
        common = min(start, len(before))
        if before[cursor:common] != after[cursor:common]:
            offset = next(i for i in range(cursor, common) if before[i] != after[i])
            raise ValueError(f"Unexplained byte outside patch windows at {offset:#x}")
        # Only zero alignment padding can separate authorized appended ranges.
        gap = max(cursor, len(before))
        if any(after[gap:start]):
            offset = next(i for i in range(gap, start) if after[i])
            raise ValueError(f"Unexplained appended byte outside patch windows at {offset:#x}")
        cursor = end


def audit_elf_pair(
    before: bytes, after: bytes, *, declared_edits: Sequence, record: Mapping,
    appended_region: Mapping | None = None, verified_helpers: Sequence[_Window] | None = None,
) -> list[_Window]:
    """Check the two measured images and return resolved half-open edit windows.

    Backend-verified implants have a narrower scope than general RX segments.
    Even unused bytes in a backend-generated segment must remain zero.
    """
    if len(after) < len(before):
        raise ValueError("Truncated candidate")
    old, new = _parse(before), _parse(after)
    appended = record.get("appended_pt_load")
    tail = record.get("dynamic_first_load_tail")
    if appended_region is not None:
        if not isinstance(appended_region, Mapping):
            raise ValueError("Invalid appended region")
        if appended is None:
            appended = appended_region
        elif (_number(appended_region, "offset", "file_offset") != _number(appended, "offset", "file_offset")
              or _number(appended_region, "size", "filesz") != _number(appended, "filesz")):
            raise ValueError("Conflicting appended region")
    if any(r is not None and not isinstance(r, Mapping) for r in (appended, tail)):
        raise ValueError("Invalid PHDR authorization")
    _check_header(old, new, appended)
    edits = [_window(old, edit) for edit in declared_edits]
    if verified_helpers is None:
        helpers = [_window(new, region) for region in record.get("helper_regions", ())]
    else:
        helpers = list(verified_helpers)
        # Existing builders record an RX extension per edit. The backend has
        # already proved each in-file helper lies in original executable padding.
        if any(e.get("placement_strategy") in ("dynamic_first_load_tail", "executable_padding")
               for e in record["edits"]):
            tail = {} if tail is None else tail
    _check_entries(old, new, appended, tail, helpers)
    windows = edits + helpers
    expected_end = len(before)
    if appended is not None:
        p = new.entries[appended["phdr_index"]]
        expected_end = p.end
        if verified_helpers is None:
            start = new.table[1] if old.table != new.table else p.offset
            windows.append((start, p.end))
        elif not helpers or (max(end for _, end in helpers) + 7) & ~7 != p.end:
            raise ValueError("Invalid appended implant extent")
    elif tail is not None:
        expected_end = max([expected_end, *(end for _, end in helpers)])
    if len(after) != expected_end:
        raise ValueError("Unrecorded candidate file extent")
    _account(old, new, windows)
    return edits
