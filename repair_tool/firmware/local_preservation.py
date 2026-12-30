"""Verify local repairs against original ELF or text artifacts."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Literal

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from ..arch.names import ARM32LE, MIPS32BE, MIPS32LE
from ..arch.platforms import architecture_for_elf_bytes
from ..arch.registry import backend_for_target_bytes
from ..arch.wrapper_abi import check_mips_replay
from ..errors import RepairError
from .custom_elf_patch import audit_custom_elf
from .elf_structural_audit import audit_elf_pair
from .script_safety import analyze_php_safety, analyze_shell_safety, check_php_ast_syntax
from .source_preservation import source_violations
from .text_edits import changed_line_count, replay_text_edits
from .v3_contracts import FrozenEndpointManifest, is_site_vaddr, validate_sha256
from .verification_records import VerificationRecord, freeze_json, require_bool, require_text
from .wrapper_sanity import analyze_wrapper_c_source

_INPUT_ERRORS = (OSError, ValueError, TypeError, LookupError, OverflowError, struct.error,
                 ELFError, RepairError)
_TextKind = Literal["php", "shell", "lua", "config"]
ArtifactKind = Literal["elf", _TextKind]
"""Supported native and text artifact formats."""
_SyntaxChecker = Callable[[str, Path], tuple[bool, str]]


@dataclass(frozen=True, slots=True)
class LocalPreservationVerdict(VerificationRecord):
    """Check 3 evidence, bound to the two measured images and each edited site."""

    passed: bool
    fail_tag: Literal["FAIL_LOCAL_EQUIV"] | None
    baseline_sha256: str
    candidate_sha256: str
    per_site: tuple[dict, ...]
    violations: tuple[str, ...]
    safety_warnings: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping):
        """Read Check 3 records written before warnings were aggregated."""
        return super(LocalPreservationVerdict, cls).from_dict({"safety_warnings": (), **data})

    def __post_init__(self):
        require_bool(self.passed, "passed")
        self._strings("violations")
        self._strings("safety_warnings")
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
        warnings = list(self.safety_warnings)
        for row in self.per_site:
            findings = row.get("safety_warnings", ())
            if not isinstance(findings, tuple):
                raise TypeError("Expected per-site warnings")
            for finding in findings:
                require_text(finding, "safety warning")
            warnings.extend(findings)
        object.__setattr__(self, "safety_warnings", tuple(dict.fromkeys(warnings)))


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
        backend.patch_original_callee_load(
            relocated, entry - base, len(code) - (entry - base),
            span.get("got_load_hex", span["bytes_hex"]))
    if relocated != (body if separate else code):
        raise ValueError("Placed bytes differ from relocated repair object")
    if backend.name == ARM32LE:
        _verify_arm_body(backend, object_bytes, body, base)


def _verify_site(backend, original, final, edit, implant, artifact, directory, redirects, helpers):
    site, mode = edit["site"], edit["mode"]
    if mode not in ("leaf", "wrapper") or implant["mode"] != mode:
        raise ValueError("Invalid or inconsistent implant mode")
    span = backend.register_patch_site(original, site)
    if (mode == "leaf" and backend.name in (MIPS32BE, MIPS32LE)
            and (span.get("replayed_gap_hex")
                 or (original.elf.header["e_type"] == "ET_DYN"
                     and span.get("sequence") == "canonical_16_byte"))):
        raise ValueError("Leaf mode cannot drop replayed instructions at split or PIC redirect site; use wrapper mode")
    if span["sequence"] == "split_t9_jalr":
        # Older records may omit replay evidence. Bind supplied fields to
        # the original ELF, including for edits without a wrapper ABI check.
        fields = ("replayed_gap_hex", "replayed_delay_hex", "preserved_delay_hex")
        declared = {key: edit[key] for key in fields if key in edit}
        mismatch = any(value != span[key] for key, value in declared.items())
        if mismatch or mode == "leaf":
            check_mips_replay({**span, **declared}, backend.byte_order)
        if mismatch:
            raise ValueError("MIPS split replay evidence disagrees with ELF")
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
    redirects.append((start, width))
    helpers.append((offset, offset + size))
    actual = final.bytes_at(redirect, width)
    if (actual != backend.encode_redirect(span, entry)
            or actual.hex() != edit.get("redirect_hex", actual.hex())):
        raise ValueError(f"Incorrect redirect, predicate or delay slot at {redirect:#x}")
    code = final.bytes_at(base, size)
    if mode == "wrapper":
        tail = code[entry - base:]
        backend.validate_trampoline_code(tail, entry)
        backend.validate_wrapper_abi(
            tail, entry, base, span, e_flags=original.elf.header["e_flags"],
        )
    if any(code.hex() != implant[key] for key in ("hex", "final_hex") if key in implant):
        raise ValueError("Final implant bytes disagree with record")
    _verify_object(backend, directory, artifact, span, mode, code, base, entry)


def _check_digests(record, baseline_sha, candidate_sha, violations):
    if not isinstance(record, Mapping):
        raise ValueError("Missing patch record")
    for field, value in (("target_sha256", baseline_sha), ("baseline_sha256", baseline_sha),
                         ("candidate_sha256", candidate_sha)):
        if field in record and record[field] != value:
            violations.append(f"{field} mismatch")


def verify_general_elf_candidate(
    baseline_binary: Path, candidate_binary: Path, *, declared_edits: Sequence,
    appended_region: Mapping | None = None, patch_record: Mapping | None = None,
    c_sources_by_site: Mapping[int, str] | None = None,
    expected_sites: Sequence[int] | None = None,
    manifest: FrozenEndpointManifest | None = None,
) -> LocalPreservationVerdict:
    """Audit structural preservation independently of call-site and ABI contracts.

    Declare edits as (file offset, size) pairs or mappings with size and offset
    or vaddr. Optional helper_regions use the same schema in the candidate.
    An appended RX segment requires phdr_index, offset, vaddr, filesz and memsz
    in appended_region or the patch record's appended_pt_load.
    General repairs bind each site to both byte strings and the helper digest.
    Source key zero denotes a shared helper.
    """
    baseline_sha = candidate_sha = ""
    rows, violations = [], []
    try:
        before = Path(baseline_binary).read_bytes()
        baseline_sha = hashlib.sha256(before).hexdigest()
        after = Path(candidate_binary).read_bytes()
        candidate_sha = hashlib.sha256(after).hexdigest()
        record = {} if patch_record is None else patch_record
        _check_digests(record, baseline_sha, candidate_sha, violations)
        custom = record.get("patch_strategy") == "general_elf"
        if custom:
            if record["declared_edits"] != declared_edits:
                raise ValueError("Conflicting declared_edits")
            for key in ("target_sha256", "candidate_sha256"):
                validate_sha256(record[key], key)
        if custom or "verified_helpers" in record or any(
                isinstance(e, Mapping) and "site" in e and "replacement_hex" in e
                for e in declared_edits):
            edits = audit_custom_elf(before, after, declared_edits, record, appended_region)
        else:
            # Make the audit resolve a supplied site even when an offset is also present.
            windows = [dict(e, vaddr=e["site"]) if isinstance(e, Mapping) and "site" in e
                       and "vaddr" not in e else e for e in declared_edits]
            edits = audit_elf_pair(before, after, declared_edits=windows,
                                   record=record, appended_region=appended_region)
        sites = set()
        for edit, (start, end) in zip(declared_edits, edits):
            site = edit.get("site", edit.get("vaddr")) if isinstance(edit, Mapping) else None
            if site is None:
                rows.append(dict(offset=start, size=end - start))
                continue
            if (not is_site_vaddr(site, bits=64, align=1) or site in sites
                    or edit.get("vaddr", site) != site):
                raise ValueError("Invalid or duplicate declared site")
            sites.add(site)
            rows.append(dict(site=site, file_offset=start, length=end - start,
                             passed=True, violations=[]))
        if manifest is not None:
            if (type(manifest) is not FrozenEndpointManifest or manifest.binary_sha256 != baseline_sha
                    or manifest.architecture != architecture_for_elf_bytes(before, strict_abi=False)
                    or record.get("manifest_sha256", manifest.manifest_sha256) != manifest.manifest_sha256):
                raise ValueError("Endpoint manifest does not match baseline")
            if set(manifest.required_sites) != sites or len(sites) != len(rows):
                raise ValueError("Patch does not match manifest sites")
        if expected_sites is not None and (
                any(not is_site_vaddr(s, bits=64, align=1) for s in expected_sites)
                or len(expected_sites) != len(rows) or len(sites) != len(rows)
                or set(expected_sites) != sites):
            raise ValueError("Patch does not match expected sites")
        if c_sources_by_site is not None:
            if not isinstance(c_sources_by_site, Mapping):
                raise ValueError("Invalid C source inventory")
            for site, source in c_sources_by_site.items():
                if type(site) is not int or (site != 0 and site not in sites):
                    raise ValueError("C source references an unedited site")
                warnings = [f"{site:#x}: {msg}" for msg in source_violations(source)]
                for row in rows:
                    if warnings and (site == 0 or row.get("site") == site):
                        row.setdefault("safety_warnings", []).extend(warnings)
    except _INPUT_ERRORS as exc:
        violations.append(f"ELF verification failed: {exc}")
    return LocalPreservationVerdict(not violations, "FAIL_LOCAL_EQUIV" if violations else None,
                                    baseline_sha, candidate_sha, tuple(rows), tuple(violations))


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
    redirects, helpers = [], []
    for site, edit in edits.items():
        problems, warnings = [], []
        try:
            if sources is not None:
                warnings = [f"{site:#x}: {msg}" for msg in source_violations(sources[site])]
                warnings.extend(f"{site:#x}: {msg}" for msg in analyze_wrapper_c_source(
                    sources[site], mode=edit.get("mode", "wrapper")))
            _verify_site(backend, original, final, edit, implants[site], artifacts.get(site),
                         directory, redirects, helpers)
        except _INPUT_ERRORS as exc:
            problems.append(f"Invalid patch evidence or code: {exc}")
        row = {"site": site, "passed": not problems, "violations": problems}
        if warnings:
            row["safety_warnings"] = warnings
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
    audit_elf_pair(original.data, final.data, declared_edits=redirects, record=record,
                   verified_helpers=helpers)


def verify_final_elf_preservation(
    *, baseline_binary: Path, candidate_binary: Path, patch_record: Mapping,
    c_sources_by_site: Mapping[int, str] | None = None,
    expected_sites: Sequence[int] | None = None,
    manifest: FrozenEndpointManifest | None = None,
    primitive_ids_by_site: Mapping[int, str] | None = None,
) -> LocalPreservationVerdict:
    """Check actual ELF bytes and optional source evidence for arbitrary C repairs."""
    if isinstance(patch_record, Mapping) and patch_record.get("patch_strategy") == "general_elf":
        return verify_general_elf_candidate(
            baseline_binary, candidate_binary, declared_edits=patch_record.get("declared_edits", ()),
            patch_record=patch_record, c_sources_by_site=c_sources_by_site,
            expected_sites=expected_sites, manifest=manifest)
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
        _check_digests(patch_record, baseline_sha, candidate_sha, violations)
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


def detect_artifact_kind(path: Path, raw_bytes: bytes | None = None) -> ArtifactKind:
    """Prefer ELF magic, then script extensions and interpreters, defaulting to config."""
    if raw_bytes is None:
        with path.open("rb") as stream:
            raw_bytes = stream.read(512)
    if raw_bytes.startswith(b"\x7fELF"):
        return "elf"
    suffix = path.suffix.lower()
    if suffix in (".php", ".php5", ".phtml"):
        return "php"
    if suffix in (".sh", ".ash", ".bash"):
        return "shell"
    if suffix == ".lua":
        return "lua"
    first = raw_bytes[:512].partition(b"\n")[0].lower()
    if first.startswith(b"#!"):
        if re.search(rb"\b(?:ba|da|a|k|z)?sh\b", first):
            return "shell"
        if b"lua" in first:
            return "lua"
        if b"php" in first:
            return "php"
    return "config"


def _check_syntax(kind: _TextKind, path: Path, data: bytes, suffix: str) -> bool:
    """Raise on syntax failures and return whether a check was available."""
    if kind == "config":
        if suffix == ".json":
            json.loads(data)
        elif suffix in (".ini", ".conf", ".cfg"):
            lines = [line.strip() for line in data.decode().splitlines()
                     if line.strip() and not line.lstrip().startswith(("#", ";"))]
            if not lines or any(not re.fullmatch(r"\[[^\]]+\]|[^\s=:]+\s*[:=].*", line)
                                for line in lines):
                raise ValueError("Expected configuration sections or key/value lines")
        else:
            return False
        return True

    program, flag = {"shell": ("sh", "-n"), "php": ("php", "-l"), "lua": ("luac", "-p")}[kind]
    executable = shutil.which(program)
    if executable:
        options = ["-d", "short_open_tag=1"] if kind == "php" else []
        result = subprocess.run([executable, *options, flag, str(path.absolute())], timeout=10,
                                stdin=subprocess.DEVNULL, capture_output=True, check=False)
        if result.returncode:
            raise ValueError(f"{program} syntax check failed")
    elif kind == "php":
        try:
            ok, reason = check_php_ast_syntax(data)
        except ImportError:
            return False
        if not ok:
            raise ValueError(reason)
    else:
        return False
    return True


def verify_text_preservation(
    *, baseline_file: Path, candidate_file: Path, artifact_kind: _TextKind | None = None,
    max_changed_lines: int = 200, syntax_checker: _SyntaxChecker | None = None,
    patch_record: Mapping[str, object] | None = None,
) -> LocalPreservationVerdict:
    """Check syntax and bind optional declared replacements to the exact file contents."""
    baseline_sha = candidate_sha = ""
    kind = artifact_kind
    changed_lines = 0
    syntax_checked = False
    safety_warnings: list[str] = []
    violations: list[str] = []
    try:
        before = baseline_file.read_bytes()
        baseline_sha = hashlib.sha256(before).hexdigest()
        after = candidate_file.read_bytes()
        candidate_sha = hashlib.sha256(after).hexdigest()
        if kind is None:
            detected = detect_artifact_kind(baseline_file, before)
            if detected == "elf":
                raise ValueError("Expected a text artifact")
            kind = detected
        if before == after:
            raise ValueError("No-op text repair")
        if not after:
            raise ValueError("Empty candidate")
        if b"\x00" in before or b"\x00" in after:
            raise ValueError("Binary NUL in text artifact")

        if patch_record is not None:
            _check_digests(patch_record, baseline_sha, candidate_sha, violations)
            if patch_record.get("artifact_kind", kind) != kind:
                raise ValueError("Text artifact kind mismatch")
            if "edits" in patch_record:
                replayed = replay_text_edits(before.decode(errors="surrogateescape"), patch_record["edits"])
                if replayed.encode(errors="surrogateescape") != after:
                    raise ValueError("Candidate does not match declared text edits")

        changed_lines, deleted = changed_line_count(before, after)
        if changed_lines > max_changed_lines:
            safety_warnings.append(f"Changed line count {changed_lines} exceeds limit {max_changed_lines}")
        original_lines = len(before.splitlines())
        if original_lines > 20 and deleted > 0.8 * original_lines:
            safety_warnings.append("Wholesale replacement of over 80% of original lines")

        if syntax_checker is None:
            suffix = (baseline_file.suffix or candidate_file.suffix).lower()
            syntax_checked = _check_syntax(kind, candidate_file, after, suffix)
            if not syntax_checked and kind != "config":
                raise ValueError(f"{kind} syntax checker unavailable")
        else:
            ok, reason = syntax_checker(kind, candidate_file)
            syntax_checked = True
            require_bool(ok, "syntax result")
            if not ok:
                raise ValueError(reason or "Syntax check failed")
        if kind in ("php", "shell"):
            analyze = analyze_php_safety if kind == "php" else analyze_shell_safety
            safety = analyze(before.decode(errors="surrogateescape"), after.decode(errors="surrogateescape"))
            safety_warnings.extend(safety.violations)
            safety_warnings.extend(safety.warnings)
        if candidate_file.read_bytes() != after or baseline_file.read_bytes() != before:
            raise ValueError("Text artifact changed during verification")
    except (*_INPUT_ERRORS, subprocess.SubprocessError) as exc:
        violations.append(f"Text verification failed: {exc}")
    row = {"artifact_kind": kind, "changed_lines": changed_lines,
           "syntax_checked": syntax_checked, "passed": not violations}
    if safety_warnings or kind in ("php", "shell"):
        row["safety_warnings"] = safety_warnings
    return LocalPreservationVerdict(not violations, "FAIL_LOCAL_EQUIV" if violations else None,
                                    baseline_sha, candidate_sha, (row,), tuple(violations))


def verify_artifact_preservation(
    *, baseline_file: Path, candidate_file: Path, patch_record: Mapping[str, object] | None = None,
    artifact_kind: ArtifactKind | None = None, c_sources_by_site: Mapping[int, str] | None = None,
    expected_sites: Sequence[int] | None = None, manifest: FrozenEndpointManifest | None = None,
    primitive_ids_by_site: Mapping[int, str] | None = None, max_changed_lines: int = 200,
    syntax_checker: _SyntaxChecker | None = None,
) -> LocalPreservationVerdict:
    """Dispatch verification according to the original artifact or explicit kind."""
    try:
        kind = artifact_kind or detect_artifact_kind(baseline_file)
    except OSError as exc:
        return LocalPreservationVerdict(False, "FAIL_LOCAL_EQUIV", "", "", (), (str(exc),))
    if kind == "elf":
        return verify_final_elf_preservation(
            baseline_binary=baseline_file, candidate_binary=candidate_file,
            patch_record=patch_record if patch_record is not None else {},
            c_sources_by_site=c_sources_by_site, expected_sites=expected_sites,
            manifest=manifest, primitive_ids_by_site=primitive_ids_by_site,
        )
    return verify_text_preservation(baseline_file=baseline_file, candidate_file=candidate_file,
                                    artifact_kind=kind, max_changed_lines=max_changed_lines,
                                    syntax_checker=syntax_checker, patch_record=patch_record)
