"""Verify the placed repair against the original ELF and native edit records."""
from __future__ import annotations

import hashlib
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Literal

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from ..arch.names import ARM32LE
from ..arch.registry import backend_for_target_bytes
from ..errors import RepairError
from .source_preservation import source_violations
from .v3_contracts import FrozenEndpointManifest, is_site_vaddr, validate_sha256
from .verification_records import VerificationRecord, freeze_json, require_bool, require_text

_INPUT_ERRORS = (OSError, ValueError, TypeError, LookupError, OverflowError, struct.error,
                 ELFError, RepairError)


@dataclass(frozen=True, slots=True)
class LocalPreservationVerdict(VerificationRecord):
    """Check 3 evidence, bound to the two measured images and each edited site."""

    passed: bool
    fail_tag: Literal["FAIL_LOCAL_EQUIV"] | None
    baseline_sha256: str
    candidate_sha256: str
    per_site: tuple[dict, ...]
    violations: tuple[str, ...]

    def __post_init__(self):
        require_bool(self.passed, "passed")
        self._strings("violations")
        if (self.passed == bool(self.violations)
                or self.fail_tag != (None if self.passed else "FAIL_LOCAL_EQUIV")):
            raise ValueError("Inconsistent local verification result")
        for key in ("baseline_sha256", "candidate_sha256"):
            digest = getattr(self, key)
            if self.passed or digest != "":
                validate_sha256(digest, key)
        if not isinstance(self.per_site, (tuple, list)) or any(
                not isinstance(row, Mapping) for row in self.per_site):
            raise TypeError("Expected per-site records")
        for row in self.per_site:
            if "passed" in row:
                require_bool(row["passed"], "site passed")
                if self.passed and not row["passed"]:
                    raise ValueError("Failed site in successful verification")
        object.__setattr__(self, "per_site", freeze_json(self.per_site))


def _index(records, name):
    if not isinstance(records, (tuple, list)) or not records:
        raise ValueError(f"Missing or empty {name}")
    indexed = {}
    for row in records:
        site = row.get("site") if isinstance(row, Mapping) else None
        if not is_site_vaddr(site) or site in indexed:
            raise ValueError(f"Invalid or duplicate site in {name}")
        indexed[site] = row
    return indexed


def _executable_offset(view, address, size):
    if not is_site_vaddr(address) or type(size) is not int or size <= 0 or size % 4:
        raise ValueError("Unaligned address or empty/unaligned code")
    offsets = [s["offset"] + address - s["vaddr"] for s in view.executable_segments()
               if s["vaddr"] <= address and address + size <= s["vaddr"] + s["filesz"]]
    if (len(offsets) != 1 or offsets[0] + size > len(view.data)
            or view.vaddr_to_offset(address) != offsets[0]):
        raise ValueError(f"Invalid executable mapping at {address:#x}")
    return offsets[0]


def _verify_arm_body(backend, object_bytes, body, base):
    """Check placed ARM instructions, excluding only mapped .text data ranges."""
    elf = ELFFile(BytesIO(object_bytes))
    text_index = elf.get_section_index(".text")
    markers = {}
    for section in elf.iter_sections(type="SHT_SYMTAB"):
        for symbol in section.iter_symbols():
            if symbol["st_shndx"] != text_index:
                continue
            kind = symbol.name.partition(".")[0]
            offset = symbol["st_value"]
            if kind not in {"$a", "$d", "$t"} or offset >= len(body):
                continue
            if offset % 4 or kind == "$t" or offset in markers or (offset == 0 and kind == "$d"):
                raise ValueError("Invalid ARM repair mapping symbol")
            markers[offset] = kind

    # Unmarked bytes are instructions. A data marker cannot cover repair_entry.
    markers.setdefault(0, "$a")
    offsets = sorted(markers)
    for start, end in zip(offsets, offsets[1:] + [len(body)]):
        if markers[start] == "$a":
            backend.validate_trampoline_code(body[start:end], base + start)


def _verify_object(backend, directory, artifact, span, mode, code, base, entry):
    artifact = artifact or {}
    if artifact.get("mode", mode) != mode:
        raise ValueError("Artifact mode disagrees with edit")
    body = code[:entry - base] if mode == "wrapper" else code
    path = directory / artifact["object"] if artifact.get("object") is not None else None
    if path is None or not path.exists():
        # A recorded path alone provides no evidence for skipping any words.
        backend.validate_trampoline_code(code, base)
        # Only raw payloads record a digest of the unrelocated body as placed.
        digest = artifact.get("code_sha256") if path is None else None
        if digest is not None and hashlib.sha256(body).hexdigest() != digest:
            raise ValueError("Implanted body differs from recorded code digest")
        return
    if not path.is_file():
        raise ValueError("Expected a regular object file")
    separate = mode == "wrapper" and span["sequence"] in {"direct_bl", "direct_jal"}
    result = backend.validate_repair_object(path, mode=mode, separate_trampoline=separate)
    digest = artifact.get("object_sha256")
    object_bytes = path.read_bytes()
    if digest is not None and hashlib.sha256(object_bytes).hexdigest() != digest:
        raise ValueError("Object digest mismatch")
    relocated = bytearray.fromhex(result["code_hex"])
    backend.relocate_implant(relocated, base, external_targets=result.get("external_targets", {}),
                             branches=result.get("branches", []), jumps=result["jumps"])
    if mode == "wrapper" and not separate:
        if result["trampoline_offset"] != entry - base:
            raise ValueError("Object trampoline entry mismatch")
        backend.patch_original_callee_load(relocated, entry - base, len(code) - (entry - base),
                                           span["bytes_hex"])
    if relocated != (body if separate else code):
        raise ValueError("Placed bytes differ from relocated repair object")
    if backend.name == ARM32LE:
        _verify_arm_body(backend, object_bytes, body, base)


def _verify_site(backend, original, final, edit, implant, artifact, directory, windows):
    site, mode = edit["site"], edit["mode"]
    if mode not in ("leaf", "wrapper") or implant["mode"] != mode:
        raise ValueError("Invalid or inconsistent implant mode")
    span = backend.register_patch_site(original, site)
    redirect, width = span["redirect_vaddr"], span["redirect_span"]
    base, entry, size = implant["vaddr"], implant["entry_vaddr"], implant["size"]
    if (edit["redirect_vaddr"] != redirect or edit["redirect_span"] != width
            or edit["implant_vaddr"] != base or edit["entry_vaddr"] != entry):
        raise ValueError("Edit and registered redirect/implant geometry disagree")
    offset = _executable_offset(final, base, size)
    if (not is_site_vaddr(entry) or not base <= entry < base + size
            or (entry == base) != (mode == "leaf")):
        raise ValueError("Invalid repair or trampoline entry")
    expected = bytes.fromhex(edit["expected_hex"])
    if not expected or not bytes.fromhex(span["bytes_hex"]).startswith(expected):
        raise ValueError("Stale original call evidence")
    start = _executable_offset(final, redirect, width)
    if start != _executable_offset(original, redirect, width):
        raise ValueError("Moved original redirect mapping")
    if offset < len(original.data) and not any(
            block["offset"] <= offset and offset + size <= block["offset"] + block["capacity"]
            and base - block["vaddr"] == offset - block["offset"]
            for block in original.executable_padding_regions(alignment=8)):
        raise ValueError("Implant overlaps original program data")
    windows.extend(((start, start + width), (offset, offset + size)))
    actual = final.bytes_at(redirect, width)
    if (actual != backend.encode_redirect(span, entry)
            or actual.hex() != edit.get("redirect_hex", actual.hex())):
        raise ValueError(f"Incorrect redirect, predicate or delay slot at {redirect:#x}")
    code = final.bytes_at(base, size)
    if mode == "wrapper":
        tail = code[entry - base:]
        backend.validate_trampoline_code(tail, entry)
        backend.validate_wrapper_abi(tail, entry, base, span)
    if any(code.hex() != implant[key] for key in ("hex", "final_hex") if key in implant):
        raise ValueError("Final implant bytes disagree with record")
    _verify_object(backend, directory, artifact, span, mode, code, base, entry)


def _headers(view):
    header = view.elf.header
    start = header["e_phoff"]
    end = start + header["e_phnum"] * header["e_phentsize"]
    if (header["e_type"] not in ("ET_EXEC", "ET_DYN") or header["e_ehsize"] != 52
            or header["e_phentsize"] != 32 or start < 52 or not start < end <= len(view.data)):
        raise ValueError("Invalid executable ELF header or program table")
    for segment in view.load_segments():
        if (segment["filesz"] > segment["memsz"]
                or segment["offset"] + segment["filesz"] > len(view.data)
                or segment["vaddr"] + segment["memsz"] > 1 << 32):
            raise ValueError("Invalid LOAD extent")
    return start, end


def _locality(original, final, windows, record):
    before, after = memoryview(original.data), memoryview(final.data)
    if len(after) < len(before):
        raise ValueError("Truncated candidate")
    old_table, new_table = _headers(original), _headers(final)
    if before[:28] != after[:28] or before[32:44] != after[32:44] or before[46:52] != after[46:52]:
        raise ValueError("Unexpected ELF identity, entry or section metadata change")
    if new_table != old_table and new_table[0] < len(before):
        raise ValueError("Program table moved into original data")
    for segment in original.load_segments():
        if not any(all(s[k] == segment[k] for k in ("offset", "vaddr", "flags"))
                   and s["filesz"] >= segment["filesz"] and s["memsz"] >= segment["memsz"]
                   for s in final.load_segments()):
            raise ValueError("Original LOAD mapping or permissions changed")
    expected_end = max([len(before), *(end for _, end in windows)])
    if "appended_pt_load" in record:
        extra = record["appended_pt_load"]
        start, size = extra["file_offset"], extra["filesz"]
        if (start < len(before) or _executable_offset(final, extra["vaddr"], size) != start
                or start + size != ((expected_end + 7) & ~7)):
            raise ValueError("Invalid appended segment")
        expected_end = start + size
    if len(after) != expected_end:
        raise ValueError("Unrecorded candidate file extent")

    # A relocated table is appended. Only zero alignment gaps may separate
    # the original EOF, the new table and the verified code ranges.
    ranges = [(0, 52), old_table, *windows]
    if new_table != old_table:
        ranges.append(new_table)
    cursor = 0
    for start, end in sorted(ranges) + [(len(after), len(after))]:
        if start < cursor:
            raise ValueError("Overlapping patch or header windows")
        if (before[cursor:start] != after[cursor:min(start, len(before))]
                or any(after[max(cursor, len(before)):start])):
            raise ValueError(f"Unexpected bytes outside patch windows in [{cursor:#x}, {start:#x})")
        cursor = end


def _verify_pair(original, final, backend, record, directory, sources, expected_sites,
                 primitive_ids, rows, violations):
    edits = _index(record.get("edits"), "edits")
    implants = _index(record.get("implants"), "implants")
    if edits.keys() != implants.keys():
        raise ValueError("Edits and implants must match one-to-one")
    if expected_sites is not None and (any(not is_site_vaddr(s) for s in expected_sites)
            or len(expected_sites) != len(edits) or set(expected_sites) != edits.keys()):
        raise ValueError("Patch does not match expected sites")
    if sources is not None and (not isinstance(sources, Mapping) or sources.keys() != edits.keys()):
        raise ValueError("C source inventory does not match edits")
    if primitive_ids is not None and (not isinstance(primitive_ids, Mapping)
                                      or not primitive_ids.keys() <= edits.keys()):
        raise ValueError("Primitive metadata references an unedited site")
    artifacts = _index(record["artifacts"], "artifacts") if record.get("artifacts") else {}
    if not artifacts.keys() <= edits.keys():
        raise ValueError("Object artifact references an unedited site")
    windows = []
    for site, edit in edits.items():
        problems = []
        try:
            if sources is not None:
                problems.extend(source_violations(sources[site]))
            _verify_site(backend, original, final, edit, implants[site], artifacts.get(site),
                         directory, windows)
        except _INPUT_ERRORS as exc:
            problems.append(f"Invalid patch evidence or code: {exc}")
        row = {"site": site, "passed": not problems, "violations": problems}
        if edit.get("mode") in ("wrapper", "leaf"):
            row["mode"] = edit["mode"]
        for key in ("redirect_vaddr", "redirect_span", "implant_vaddr", "entry_vaddr"):
            if type(edit.get(key)) is int:
                row[key] = edit[key]
        if primitive_ids is not None and site in primitive_ids:
            require_text(primitive_ids[site], "primitive id")
            row["primitive_id"] = primitive_ids[site]
        rows.append(row)
        violations.extend(f"{site:#x}: {message}" for message in problems)
    _locality(original, final, windows, record)


def verify_final_elf_preservation(
    *, baseline_binary: Path, candidate_binary: Path, patch_record: Mapping,
    c_sources_by_site: Mapping[int, str] | None = None,
    expected_sites: Sequence[int] | None = None,
    manifest: FrozenEndpointManifest | None = None,
    primitive_ids_by_site: Mapping[int, str] | None = None,
) -> LocalPreservationVerdict:
    """Check actual ELF bytes and optional source evidence for arbitrary C repairs."""
    rows, violations = [], []
    baseline_sha = candidate_sha = ""
    try:
        before = Path(baseline_binary).read_bytes()
        baseline_sha = hashlib.sha256(before).hexdigest()
        after = Path(candidate_binary).read_bytes()
        candidate_sha = hashlib.sha256(after).hexdigest()
        backend = backend_for_target_bytes(before)
        other = backend_for_target_bytes(after)
        if backend.name != other.name:
            raise ValueError("ELF architecture mismatch")
        if not isinstance(patch_record, Mapping):
            raise ValueError("Missing patch record")
        for field, value in (("target_sha256", baseline_sha), ("candidate_sha256", candidate_sha)):
            if field in patch_record and patch_record[field] != value:
                violations.append(f"{field} mismatch")
        if manifest is not None:
            if (type(manifest) is not FrozenEndpointManifest or manifest.binary_sha256 != baseline_sha
                    or manifest.architecture != backend.name):
                raise ValueError("Endpoint manifest does not match baseline")
            if expected_sites is not None and set(expected_sites) != set(manifest.required_sites):
                raise ValueError("Conflicting expected sites and manifest")
            expected_sites = manifest.required_sites
        with backend.analyze_elf(Path(baseline_binary)) as original, \
                other.analyze_elf(Path(candidate_binary)) as final:
            if original.data != before or final.data != after:
                raise ValueError("ELF changed during verification")
            _verify_pair(original, final, backend, patch_record, Path(candidate_binary).parent,
                         c_sources_by_site, expected_sites, primitive_ids_by_site, rows, violations)
    except _INPUT_ERRORS as exc:
        violations.append(f"ELF verification failed: {exc}")
    return LocalPreservationVerdict(not violations, "FAIL_LOCAL_EQUIV" if violations else None,
                                    baseline_sha, candidate_sha, tuple(rows), tuple(violations))
