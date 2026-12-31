"""Bounded local repair tools over JSON-RPC stdio, using only the project and stdlib."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from itertools import islice
from pathlib import Path
from typing import Literal

from ..arch.general_elf_arch import (
    disassemble_general_elf_window, inspect_general_elf_overview, read_general_elf_memory,
    search_general_elf_strings,
)
from ..arch.registry import backend_for_target_bytes
from ..errors import RepairError
from ..paths import resolve_under
from ..storage import save_json, sha
from .custom_elf_patch import BRANCH_NAMES, build_custom_elf_candidate
from .elf_structural_audit import audit_elf_pair
from .ep_suite import (
    FrozenSuiteRecord, discover_suite_source, validate_inventory, validate_suite_code,
    verify_append_only_dev_extension,
)
from .ep_suite_preflight import MAX_SUITE_BYTES
from .ghidra_index import GhidraIndex
from .implant import build_candidate
from .local_preservation import (
    detect_artifact_kind, verify_artifact_preservation, verify_final_elf_preservation,
)
from .managed_primitives import MANAGED_PRIMITIVE_IDS, emit_managed_primitive, managed_primitive_schema
from .review_artifacts import format_patch_diff_markdown, read_dev_summary_markdown
from .runtimes.firmae_live import FirmAECaseConfig, FirmAELiveSession
from .source_preservation import source_violations
from .text_edits import apply_text_edits
from .wrapper_sanity import analyze_wrapper_c_source

_MAX_FRAME = 1 << 20
_MODES = ("repair", "qa", "text_repair", "reviewer")


def _obj(required="", **properties):
    return dict(type="object", properties=properties, required=required.split(),
                additionalProperties=False)


def _string(limit=256, minimum=1, **kwargs):
    return dict(type="string", minLength=minimum, maxLength=limit, **kwargs)


def _int(high, low=1):
    return dict(type="integer", minimum=low, maximum=high)


def _array(items, limit, minimum=1):
    return dict(type="array", items=items, minItems=minimum, maxItems=limit)


_WORD = _int(0xffffffff, 0)
_ADDRESS = {"anyOf": [_WORD, _string(10, pattern=r"0[xX][0-9a-fA-F]{1,8}")]}
_ELF_ADDRESS = {"anyOf": [_int(0xffffffffffffffff, 0),
                          _string(20, pattern=r"(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})")]}
_BYTE_EDIT = _obj("vaddr expected_hex", vaddr=_ELF_ADDRESS,
                  expected_hex=_string(512, pattern=r"(?:[0-9a-fA-F]{2})+"),
                  replacement_hex=_string(512, pattern=r"(?:[0-9a-fA-F]{2})+"),
                  branch_to_helper=_string(enum=list(BRANCH_NAMES)), reason=_string(4096, 0))
_OPTIONAL_ADDRESS = {"anyOf": [*_ADDRESS["anyOf"], {"type": "null"}]}
_ID = _string(12, pattern=r"cand-[0-9]{3,8}")
_EDIT = _obj("site mode source", site=_ADDRESS, mode=_string(enum=["wrapper", "leaf"]),
             source=_string(32768), expected_hex=_string(512, pattern=r"(?:[0-9a-fA-F]{2})+"))
_TEXT_EDIT = _obj("old new", old=_string(32768), new=_string(32768, 0), reason=_string(4096, 0))
_REQUEST = _obj("method path", method=_string(enum=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]),
                path=_string(2048, pattern=r"/(?!/)[^\s]*"), port=_int(65535),
                headers=dict(type="object", additionalProperties=_string(4096, 0)),
                body=_string(16384, 0))

# The advertised schemas also drive validation, including nested edit/request objects.
_ELF_READ = {
    "inspect_elf_overview": ("Read target identity, executable mappings, padding and imports.", _obj()),
    "list_functions": ("Filter optional Ghidra function entries by name and inclusive address range.",
                       _obj(query=_string(256, 0), vaddr_min=_OPTIONAL_ADDRESS,
                            vaddr_max=_OPTIONAL_ADDRESS, limit=_int(500))),
    "find_xrefs": ("Read incoming references to an address or its enclosing string or function.",
                   _obj("vaddr", vaddr=_ADDRESS, limit=_int(128))),
    "decompile_function": ("Read the cached C view at a function entry or interior address.",
                           _obj("vaddr", vaddr=_ADDRESS, max_chars=_int(65536))),
    "list_call_sites": ("List redirectable calls, optionally within an inclusive address range.",
                        _obj(callee_filter={"anyOf": [_array(_string(), 64, 0), {"type": "null"}]},
                             vaddr_min=_OPTIONAL_ADDRESS, vaddr_max=_OPTIONAL_ADDRESS, limit=_int(500))),
    "search_strings": ("Find printable strings in file-backed loads, ignoring case.",
                       _obj("query", query=_string(), min_len=_int(1024), limit=_int(200))),
    "disassemble_window": ("Read executable bytes. Default 1024 bytes, max 4096 bytes.",
                           _obj("start_vaddr", start_vaddr=_ADDRESS, byte_length=_int(4096))),
    "read_memory": ("Read bytes and decoded words from any loaded segment (.data/.rodata/.got/.text). Default 256, max 4096.",
                    _obj("start_vaddr", start_vaddr=_ELF_ADDRESS, byte_length=_int(4096))),
    "inspect_webroot": ("List, read or search static assets by relative path.",
                        _obj("action", action=_string(enum=["list", "read", "search"]),
                             path=_string(1024, 0), query=_string(256, 0), max_bytes=_int(65536))),
}
_GENERAL_READ = {name: _ELF_READ[name] for name in
                 ("inspect_elf_overview", "search_strings", "disassemble_window", "read_memory",
                  "inspect_webroot")}
_GENERAL_READ["disassemble_window"] = (
    _ELF_READ["disassemble_window"][0],
    _obj("start_vaddr", start_vaddr=_ELF_ADDRESS, byte_length=_int(4096)))
_ARM_READ = _ELF_READ | {"disassemble_window": (
    _ELF_READ["disassemble_window"][0],
    _obj("start_vaddr", start_vaddr=_ADDRESS, byte_length=_int(4096), thumb={"type": "boolean"}))}
_TEXT_READ = {
    "inspect_webroot": _ELF_READ["inspect_webroot"],
    "read_target_text": ("Read numbered target lines, starting at line 1 by default.",
                         _obj(start_line=_int(128 << 20), max_lines=_int(800))),
}
_QA = {
    "submit_ep_suite": ("Validate and save a Python regression suite without running it.",
                        _obj("source summary", source=_string(MAX_SUITE_BYTES, 0), summary=_string(4096))),
}
_ELF_REPAIR = {
    "emit_reference_primitive": ("Use primitive_id 'list' with empty params for schemas and examples.",
                                 _obj("primitive_id params", primitive_id=_string(), params={"type": "object"})),
    "compile_and_implant": ("Build a complete set of freestanding C edits and run Check 3.",
                            _obj("edits", edits=_array(_EDIT, 32))),
    "sandbox_smoke_test": ("Send normal HTTP self-checks to an isolated candidate guest if enabled.",
                           _obj("candidate_id requests", candidate_id=_ID, requests=_array(_REQUEST, 8))),
    "submit_candidate": ("Submit a verified candidate. The controller records its sites.",
                         _obj("candidate_id summary", candidate_id=_ID, summary=_string(4096),
                              rationale=_string(8192, 0))),
    "apply_custom_elf_patch": (
        "Apply baseline-checked ELF byte edits with an optional shared RX helper and run Check 3.",
        _obj("byte_edits", byte_edits=_array(_BYTE_EDIT, 32),
             helper_c_source=_string(32768, 0, default=""),
             helper_thumb={"type": "boolean", "default": False},
             helper_code_hex=_string(131072, 0, default="", pattern=r"(?:[0-9a-fA-F]{2})*"))),
}
_TEXT_REPAIR = {
    "propose_text_patch": ("Apply unique text replacements to the original and run Check 3.",
                           _obj("edits", edits=_array(_TEXT_EDIT, 8))),
    "sandbox_smoke_test": _ELF_REPAIR["sandbox_smoke_test"],
    "submit_candidate": _ELF_REPAIR["submit_candidate"],
}


_ARTIFACT = _string(enum=["baseline", "candidate"], default="baseline")
_REVIEW = {
    "inspect_webroot": _ELF_READ["inspect_webroot"],
    "read_artifact_bytes": ("Read up to 4096 bytes by file offset from a pinned artifact.",
                            _obj(offset=_int(128 << 20, 0), byte_length=_int(4096), artifact=_ARTIFACT)),
    "read_dev_summary": ("Read dev_summary.md with Dev outcomes, raw NVRAM diffs, warnings and Witness results.", _obj()),
    "submit_review": ("Submit one decision. Explain REVISE or INCONCLUSIVE in feedback.",
                      _obj("decision candidate_sha256",
                           decision=_string(enum=["ACCEPT", "REVISE", "INCONCLUSIVE"]),
                           candidate_sha256=_string(64, 64, pattern="[0-9a-f]{64}"),
                           feedback=_string(8192, 0, default=""))),
}
_REVIEW_TEXT = _REVIEW | {
    "read_target_text": _TEXT_READ["read_target_text"],
    "read_candidate_text": ("Read numbered candidate lines.", _TEXT_READ["read_target_text"][1]),
    "read_patch_diff": ("Compare the pinned files as a unified diff.", _obj()),
}
_REVIEW_ELF = _REVIEW | {
    "read_patch_diff": ("Compare modified ranges and paired executable windows. Page with next_offset.",
                        _obj(offset=_int(128 << 20, 0))),
    "inspect_elf_overview": (_ELF_READ["inspect_elf_overview"][0], _obj(artifact=_ARTIFACT)),
    "search_strings": (_ELF_READ["search_strings"][0],
                       _obj("query", **_ELF_READ["search_strings"][1]["properties"], artifact=_ARTIFACT)),
    "disassemble_window": (_ELF_READ["disassemble_window"][0],
                           _obj("start_vaddr", start_vaddr=_ELF_ADDRESS, byte_length=_int(4096),
                                thumb={"type": "boolean"}, artifact=_ARTIFACT)),
    "read_memory": (_ELF_READ["read_memory"][0],
                    _obj("start_vaddr", start_vaddr=_ELF_ADDRESS, byte_length=_int(4096),
                         artifact=_ARTIFACT)),
}


def _validate(value, schema, key="arguments"):
    if "anyOf" in schema:
        for option in schema["anyOf"]:
            try:
                _validate(value, option, key)
                return
            except ValueError:
                pass
        raise ValueError(f"Invalid {key}")
    kind = schema["type"]
    if type(value) is not {"integer": int, "boolean": bool, "string": str, "object": dict,
                           "array": list, "null": type(None)}[kind]:
        raise ValueError(f"Expected {kind} for {key}")
    if kind == "object":
        if len(value) > 64 or set(schema.get("required", ())) - value.keys():
            raise ValueError(f"Invalid or missing fields in {key}")
        for name, item in value.items():
            subschema = schema.get("properties", {}).get(name, schema.get("additionalProperties", True))
            if not subschema:
                raise ValueError(f"Unexpected field in {key}: {name[:64]}")
            if subschema is not True:
                _validate(item, subschema, name)
    if kind == "array":
        if not schema["minItems"] <= len(value) <= schema["maxItems"]:
            raise ValueError(f"Invalid item count for {key}")
        for item in value:
            _validate(item, schema["items"], key)
    if kind == "integer" and not schema["minimum"] <= value <= schema["maximum"]:
        raise ValueError(f"Out of range: {key}")
    if kind == "string" and (
            not schema["minLength"] <= len(value) <= schema["maxLength"]
            or "\0" in value or ("enum" in schema and value not in schema["enum"])
            or ("pattern" in schema and not re.fullmatch(schema["pattern"], value))):
        raise ValueError(f"Invalid {key}")


def _addr(value):
    return int(value, 16) if isinstance(value, str) else value


def _elf_addr(value):
    return int(value) if isinstance(value, str) and value.isdecimal() else _addr(value)


def _call_annotations(view, start, stop):
    annotations = {}
    for site in view.indirect_calls(""):
        if not site.get("redirectable") or not site.get("callee"):
            continue
        address = site["vaddr"]
        # Canonical MIPS records omit the redirect address when it is the site.
        redirect = site.get("redirect_vaddr", address)
        if not (start <= address < stop or start <= redirect < stop):
            continue
        callee = "".join(c if c.isprintable() else "?" for c in site["callee"][:256])
        suffix = (f"  ; <call: {callee}, site={address:#x}, redirect={redirect:#x}, "
                  f"seq={site['sequence']}>")
        for location in {address, redirect}:
            if start <= location < stop:
                annotations[location] = annotations.get(location, "") + suffix
    return annotations


def _disassemble(target, backend, start, data, annotations):
    triple, machine, endian = {
        "mips32be": ("mips-linux-gnu", "mips", "-EB"),
        "mips32le": ("mipsel-linux-gnu", "mips", "-EL"),
        "arm32le": ("arm-linux-gnueabi", "arm", "-EL"),
    }[backend.name]
    stop = start + len(data)
    tools = [(name, tool) for name in ("llvm-objdump-18", "llvm-objdump", "objdump")
             if (tool := shutil.which(name))]

    def decode(path, *options):
        for name, tool in tools:
            flags = [f"--triple={triple}"] if name.startswith("llvm") else ["-m", machine, endian]
            try:
                proc = subprocess.run([tool, *options, *flags, str(path)], capture_output=True,
                                      env={**os.environ, "DEBUGINFOD_URLS": ""}, timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if proc.returncode:
                continue
            lines = []
            for line in proc.stdout.decode(errors="replace").splitlines():
                match = re.match(r"^\s*((?:0[xX])?[a-fA-F0-9]+):\s*\S", line)
                if match and start <= (address := int(match[1], 16)) < stop:
                    lines.append(line[:256] + annotations.get(address, ""))
            if lines:
                return name, "\n".join(lines)

    if result := decode(target, "-d", f"--start-address={start}", f"--stop-address={stop}"):
        return result
    # A sectionless ELF can yield a successful -d with no instructions.
    if tools:
        try:
            with tempfile.TemporaryDirectory() as directory:
                raw = Path(directory) / "window.bin"
                raw.write_bytes(data)
                if result := decode(raw, "-D", "-b", "binary", f"--adjust-vma={start}"):
                    return result
        except OSError:
            pass
    return "hex", "\n".join(
        f"{start+i:#010x}: {int.from_bytes(data[i:i+4], backend.endianness):08x}"
        + annotations.get(start+i, "")
        for i in range(0, len(data), 4))


def _web_files(root, path):
    if path.is_file():
        yield path
        return
    if not path.is_dir():
        raise ValueError("Unknown asset directory")
    remaining = 4096
    pending = [path]
    while pending and remaining:
        folder = pending.pop()
        with os.scandir(folder) as entries:
            for entry in sorted(islice(entries, remaining), key=lambda item: item.name):
                remaining -= 1
                if entry.is_symlink():
                    continue
                child = resolve_under(root, str(Path(entry.path).relative_to(root)))
                if child.is_dir():
                    pending.append(child)
                elif child.is_file():
                    yield child


def _source_guard(source):
    # The compiler must not be a second file-reading API. Permit the reference
    # templates' endian switch but no includes, token pasting or inline assembly.
    plain = re.sub(r"(?m)^#(?:if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__|else|endif)$", "", source)
    if (not source.strip() or re.search(
            r"#|%:|\?\?|\\\s*[\r\n]|\b(?:_*asm_*|_Pragma|__has_include\w*)\b", plain)):
        raise ValueError("Use self-contained freestanding C without directives or assembly")


def _smoke(config, candidate, requests, slot):
    from .runtime_observations import ReadinessSpec

    metadata = dict(config["firmae_config"])
    for key in ("image_path", "kernel_dir"):
        metadata[key] = Path(metadata[key])
    ready = {k: config[k] for k in ("ready_path", "ready_port", "ready_timeout") if k in config}
    if "readiness_spec" in config:
        ready["readiness"] = ReadinessSpec.from_dict(config["readiness_spec"])
    rows = []
    with closing(FirmAELiveSession(FirmAECaseConfig(**metadata), slot, cleanup=True)) as session:
        deployed = session.replace_target_and_reboot(config["target_rel"], candidate, **ready)
        if not deployed["live_verified"] or deployed["sha256"] != sha(candidate):
            raise ValueError("Smoke deployment identity mismatch")
        for request in requests:
            response = session.deliver_http(**request)
            alive = session.check_service_alive(probe_path=ready.get("ready_path", "/"),
                                                port=ready.get("ready_port", 80),
                                                readiness=ready.get("readiness"),
                                                process_name=config.get("process_name"))
            rows.append(dict(http_status=response.http_status, body_bytes=response.body_bytes,
                             snippet=response.body_text.encode()[:512].decode(errors="ignore"),
                             receive=response.receive, transport_ok=response.transport_ok,
                             service_alive_after=alive.service_alive_after))
    return {"available": True, "results": rows}


class RepairTools:
    """Bind a repair, QA or read-only reviewer session to controller-selected artifacts."""

    def __init__(self, state_dir: str | Path, target_binary: str | Path, webroot_dir: str | Path,
                 smoke_config: dict | None = None, ghidra_index_dir: Path | None = None,
                 mode: Literal["repair", "qa", "text_repair", "reviewer"] = "repair",
                 extension_parent_suite: FrozenSuiteRecord | None = None, *,
                 require_full_roles: bool = True, candidate_binary: str | Path | None = None,
                 dev_summary_path: str | Path | None = None) -> None:
        if mode not in _MODES:
            raise ValueError("Unknown server mode")
        if extension_parent_suite is not None and (
                mode != "qa" or not isinstance(extension_parent_suite, FrozenSuiteRecord)):
            raise ValueError("Extension parent requires a frozen suite in QA mode")
        if type(require_full_roles) is not bool:
            raise ValueError("Expected boolean require_full_roles")
        self.require_full_roles = require_full_roles
        self.extension_parent_suite = extension_parent_suite
        self.mode = mode
        self.state = Path(state_dir).resolve()
        self.target = Path(target_binary).resolve(strict=True)
        self.web = Path(webroot_dir).resolve(strict=True)
        if not self.web.is_dir() or self.state.is_relative_to(self.web) or self.web.is_relative_to(self.state):
            raise ValueError("Separate the state and asset directories")
        if not self.target.is_file() or self.target.stat().st_size > 128 << 20:
            raise ValueError("Invalid target")
        self.artifact_kind = detect_artifact_kind(self.target)
        if mode == "repair" and self.artifact_kind != "elf":
            raise ValueError("Use mode='text_repair' for non-ELF targets")
        if mode == "text_repair" and self.artifact_kind == "elf":
            raise ValueError("Use mode='repair' for ELF targets")
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.digest = sha(self.target)
        self.candidate = None
        self.dev_summary = None
        if mode == "reviewer":
            if candidate_binary is None:
                raise ValueError("Reviewer requires a pinned candidate")
            candidate = Path(candidate_binary).resolve(strict=True)
            if (not candidate.is_file() or candidate.stat().st_size > 128 << 20
                    or candidate.samefile(self.target)
                    or (detect_artifact_kind(candidate) == "elf") != (self.artifact_kind == "elf")):
                raise ValueError("Invalid review candidate")
            self.candidate = candidate
            self.candidate_digest = sha(candidate)
            if dev_summary_path is not None:
                summary = Path(dev_summary_path).resolve(strict=True)
                if summary.is_relative_to(self.web):
                    raise ValueError("Separate review evidence from web assets")
                self.dev_summary = read_dev_summary_markdown(summary, self.digest, self.candidate_digest)
        elif candidate_binary is not None or dev_summary_path is not None:
            raise ValueError("Review inputs require reviewer mode")
        self.backend = None
        if self.artifact_kind == "elf":
            with self.target.open("rb") as stream:
                header = stream.read(64)
            if header[4:5] == b"\x02":
                data = self.target.read_bytes()
                audit_elf_pair(data, data, declared_edits=[], record={})
            else:
                self.backend = backend_for_target_bytes(header)
        self.smoke = smoke_config if mode in ("repair", "text_repair") else None
        self.ghidra = None
        self._ghidra_reason = "ghidra_index_not_configured"
        if self.backend is not None and ghidra_index_dir is not None:
            try:
                self.ghidra = GhidraIndex.load(ghidra_index_dir, expected_sha256=self.digest)
            except (OSError, ValueError, RepairError, RuntimeError):
                self._ghidra_reason = "ghidra_index_invalid"

    def active_tools(self) -> dict[str, tuple[str, dict]]:
        """Return all tools available for this mode and target."""
        if self.mode == "reviewer":
            if self.artifact_kind != "elf":
                return _REVIEW_TEXT
            if self.backend is None:
                return _REVIEW_ELF
            return _REVIEW_ELF | {name: _ELF_READ[name] for name in
                                  ("list_functions", "find_xrefs", "decompile_function", "list_call_sites")}
        readers = _ELF_READ if self.artifact_kind == "elf" else _TEXT_READ
        if self.artifact_kind == "elf" and self.backend is None:
            readers = _GENERAL_READ
            if self.mode == "repair":
                extra = ("apply_custom_elf_patch", "submit_candidate") + (
                    ("sandbox_smoke_test",) if self.smoke is not None else ())
                return readers | {name: _ELF_REPAIR[name] for name in extra}
        elif self.backend is not None and self.backend.name == "arm32le":
            readers = _ARM_READ
        if self.mode == "qa":
            return readers | _QA
        tools = readers | (_ELF_REPAIR if self.mode == "repair" else _TEXT_REPAIR)
        if self.smoke is None:
            tools.pop("sandbox_smoke_test", None)
        return tools

    def call(self, name: str, arguments: dict[str, object]) -> dict[str, object] | str:
        """Validate a listed invocation before dispatching to its implementation."""
        started = time.monotonic()
        ok = False
        tools = self.active_tools()
        tool = name if isinstance(name, str) and name in tools else None
        try:
            if tool is None:
                raise ValueError("Unknown tool")
            _validate(arguments, tools[tool][1])
            if sha(self.target) != self.digest:
                raise ValueError("Target changed since initialization")
            if self.mode == "reviewer":
                self._check_candidate()
            result = getattr(self, tool)(**arguments)
            ok = True
            return result
        finally:
            if self.mode != "reviewer":
                self._trace(tool, arguments, ok, started)

    def _trace(self, tool: str | None, arguments: object, ok: bool, started: float) -> None:
        # Only record declared parameter names. Even a short value can contain a secret.
        keys = []
        if tool and isinstance(arguments, dict):
            keys = [key for key in self.active_tools()[tool][1]["properties"] if key in arguments][:8]
        record = dict(ts=time.time(), tool=tool or "unknown", ok=ok,
                      elapsed_ms=round((time.monotonic() - started) * 1000, 3), args=keys)
        try:
            with resolve_under(self.state, "mcp_trace.jsonl").open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(record, separators=(",", ":")) + "\n")
        except (OSError, RepairError):
            # A trace write failure must not change a tool result or mask its error.
            pass

    def _check_candidate(self):
        if self.candidate is None or sha(self.candidate) != self.candidate_digest:
            raise ValueError("Review candidate unavailable or changed")

    def _artifact(self, artifact):
        if artifact == "baseline":
            return self.target, self.digest
        if artifact == "candidate" and self.candidate is not None:
            return self.candidate, self.candidate_digest
        raise ValueError("Unknown artifact")

    def read_artifact_bytes(self, artifact="baseline", offset=0, byte_length=256):
        """Read a bounded hexadecimal preview at a file offset."""
        path, digest = self._artifact(artifact)
        if not 0 <= offset < path.stat().st_size or not 1 <= byte_length <= 4096:
            raise ValueError("Invalid byte window")
        with path.open("rb") as stream:
            stream.seek(offset)
            data = stream.read(byte_length)
        return dict(artifact=artifact, offset=offset, byte_length=len(data), hex=data.hex(), sha256=digest)

    def read_patch_diff(self, offset=0) -> str:
        """Compare pinned files without accepting external diff input or paths."""
        candidate, digest = self._artifact("candidate")
        before, after = self.target.read_bytes(), candidate.read_bytes()
        return format_patch_diff_markdown(
            before, after, self.digest, digest, offset=offset,
            overview=self.inspect_elf_overview if self.artifact_kind == "elf" else None,
            disassemble=self.disassemble_window)

    def read_dev_summary(self) -> str:
        """Return the controller's pinned Markdown evidence verbatim."""
        return self.dev_summary or "Dev verification summary unavailable."

    def submit_review(self, decision: str, candidate_sha256: str, feedback: str = "") -> dict:
        """Publish a single read-only decision bound to both measured files."""
        _validate(dict(decision=decision, candidate_sha256=candidate_sha256, feedback=feedback),
                  _REVIEW["submit_review"][1])
        if decision != "ACCEPT" and not feedback.strip():
            raise ValueError("Feedback is required for this decision")
        self._check_candidate()
        if candidate_sha256 != self.candidate_digest or sha(self.target) != self.digest:
            raise ValueError("Review artifact digest mismatch")
        record = dict(decision=decision, candidate_sha256=self.candidate_digest,
                      baseline_sha256=self.digest, feedback=feedback)
        path = resolve_under(self.state, "review_submission.json")
        try:
            with tempfile.TemporaryDirectory(dir=self.state) as staging:
                staged = Path(staging) / path.name
                staged.write_text(json.dumps(record, indent=2), encoding="utf-8")
                staged.chmod(0o444)
                os.link(staged, path)
        except FileExistsError:
            raise ValueError("Review already submitted") from None
        return dict(submitted=True, decision=decision, candidate_sha256=candidate_sha256)

    def inspect_elf_overview(self, artifact="baseline"):
        """Report ELF metadata without disclosing any host path."""
        target, digest = self._artifact(artifact)
        if self.backend is None:
            return inspect_general_elf_overview(target)
        with self.backend.analyze_elf(target) as view:
            names = sorted({symbol.name[:256] for section in view.elf.iter_sections()
                            if section["sh_type"] == "SHT_DYNSYM"
                            for symbol in section.iter_symbols()
                            if symbol.name and symbol["st_shndx"] == "SHN_UNDEF"})
            return dict(architecture=self.backend.name, endianness=self.backend.endianness,
                        elf_type=view.elf.header["e_type"], file_size=len(view.data), sha256=digest,
                        executable_segments=view.executable_segments()[:128],
                        padding_regions=view.executable_padding_regions()[:128],
                        dynamic_imports=names[:256], dynamic_import_count=len(names))

    def list_functions(self, query="", vaddr_min=None, vaddr_max=None, limit=100):
        """List optional navigation hints for the pinned target."""
        if self.ghidra is None:
            return dict(available=False, reason=self._ghidra_reason)
        return dict(available=True, **self.ghidra.list_functions(
            query, _addr(vaddr_min), _addr(vaddr_max), limit))

    def find_xrefs(self, vaddr, limit=100):
        """Read incoming references from the verified local index."""
        if self.ghidra is None:
            return dict(available=False, reason=self._ghidra_reason)
        return dict(available=True, **self.ghidra.find_xrefs(_addr(vaddr), limit))

    def decompile_function(self, vaddr, max_chars=24000):
        """Return a cached source view when the exporter completed this function."""
        if self.ghidra is None:
            return dict(available=False, reason=self._ghidra_reason)
        return dict(available=True, **self.ghidra.decompile_function(_addr(vaddr), max_chars))

    def list_call_sites(self, callee_filter=None, vaddr_min=None, vaddr_max=None, limit=200):
        """Return bounded, backend-registered call windows."""
        low = 0 if vaddr_min is None else _addr(vaddr_min)
        high = 0xffffffff if vaddr_max is None else _addr(vaddr_max)
        if low > high:
            raise ValueError("Invalid address range")
        rows = []
        with self.backend.analyze_elf(self.target) as view:
            for site in view.indirect_calls(""):
                address = site["vaddr"]
                if not site.get("redirectable") or not low <= address <= high:
                    continue
                if callee_filter is not None and site.get("callee") not in callee_filter:
                    continue
                span = view.indirect_call_at(address)
                rows.append(dict(vaddr=address, vaddr_hex=hex(address), callee=span.get("callee"),
                                 sequence=span["sequence"], redirect_vaddr=span["redirect_vaddr"],
                                 redirect_span=span["redirect_span"], bytes_hex=span["bytes_hex"]))
                if len(rows) == limit:
                    break
        return {"sites": rows}

    def search_strings(self, query, min_len=4, limit=50, artifact="baseline"):
        """Search loaded ASCII runs with a bounded preview per result."""
        target, _ = self._artifact(artifact)
        if self.backend is None:
            return search_general_elf_strings(target, query, min_len, limit)
        needle = query.encode("ascii").lower()
        rows = []
        with self.backend.analyze_elf(target) as view:
            for segment in view.load_segments():
                base = segment["offset"]
                for match in re.compile(rb"[ -~]+").finditer(view.data, base, base+segment["filesz"]):
                    if match.end()-match.start() < min_len:
                        continue
                    index = match[0].lower().find(needle)
                    if index < 0:
                        continue
                    address = segment["vaddr"] + match.start() - base
                    begin = match.start() + max(0, index-128)
                    rows.append(dict(vaddr=address, vaddr_hex=hex(address),
                                     text=view.data[begin:min(match.end(), begin+512)].decode("ascii")))
                    if len(rows) == limit:
                        return {"matches": rows}
        return {"matches": rows}

    def disassemble_window(self, start_vaddr, byte_length=1024, thumb=False, artifact="baseline"):
        """Decode a file-backed executable window, stopping at its segment boundary."""
        target, _ = self._artifact(artifact)
        if self.backend is None or thumb:
            return disassemble_general_elf_window(
                target, _elf_addr(start_vaddr), byte_length, thumb=thumb)
        start = _elf_addr(start_vaddr)
        with self.backend.analyze_elf(target) as view:
            for seg in view.executable_segments():
                end = seg["vaddr"] + seg["filesz"]
                if seg["vaddr"] <= start < end:
                    data = view.bytes_at(start, min(byte_length, end-start))
                    annotations = _call_annotations(view, start, start + len(data))
                    tool, text = _disassemble(target, self.backend, start, data, annotations)
                    return dict(start_vaddr=start, byte_length=len(data), tool=tool, disassembly=text)
        raise ValueError("Expected a file-backed executable address")

    def read_memory(self, start_vaddr, byte_length=256, artifact="baseline"):
        """Read bytes and endian-decoded words from any file-backed PT_LOAD segment."""
        target, _ = self._artifact(artifact)
        return read_general_elf_memory(target, _elf_addr(start_vaddr), byte_length)

    def read_target_text(self, start_line: int = 1, max_lines: int = 400) -> dict[str, object]:
        """Read a one-based window while counting lines in the original file."""
        return self._read_text("baseline", start_line, max_lines)

    def read_candidate_text(self, start_line: int = 1, max_lines: int = 400) -> dict[str, object]:
        """Read a numbered window of the pinned candidate."""
        return self._read_text("candidate", start_line, max_lines)

    def _read_text(self, artifact, start_line, max_lines):
        target, digest = self._artifact(artifact)
        if start_line < 1 or not 1 <= max_lines <= 800:
            raise ValueError("Out of range: start_line or max_lines")
        rows: list[str] = []
        total = 0
        remaining = _MAX_FRAME
        with target.open(encoding="utf-8", errors="replace") as stream:
            for total, line in enumerate(stream, 1):
                if start_line <= total < start_line + max_lines:
                    remaining -= len(line)
                    if remaining < 0:
                        raise ValueError("Text window too large. Request fewer lines.")
                    rows.append(f"{total}: " + line.removesuffix("\n"))
        if start_line > total:
            raise ValueError("Out of range: start_line")
        return dict(artifact_kind=self.artifact_kind, total_lines=total, start_line=start_line,
                    end_line=start_line + len(rows) - 1, content="\n".join(rows), sha256=digest)

    def submit_ep_suite(self, source: str, summary: str) -> dict[str, object]:
        """Validate literal case declarations and publish the exact submitted UTF-8 bytes."""
        if self.mode != "qa":
            raise ValueError("QA submission requires QA mode")
        code_ok, issues = validate_suite_code(source)
        if not code_ok:
            return dict(submitted=False, valid=False, issues=list(issues))
        try:
            data = source.encode("utf-8")
            if self.extension_parent_suite is None:
                inventory = discover_suite_source(source)
            else:
                inventory, _ = verify_append_only_dev_extension(
                    self.extension_parent_suite, source, require_full_roles=self.require_full_roles)
            valid, issues = validate_inventory(inventory, require_full_roles=self.require_full_roles,
                                               require_handler_obligations=False)
        except (ValueError, TypeError, OverflowError, RecursionError, OSError) as exc:
            return dict(submitted=False, valid=False, issues=[str(exc)])
        marker_issues = [
            f"{c.case_id}: invalid marker_paths entry {mp!r} — marker_paths are guest filesystem "
            "marker files under /tmp/, /var/, /htdocs/, /boaroot/, or /www/ (not HTTP routes); "
            "leave marker_paths=() when no guest marker file is created."
            for c in inventory.cases for mp in c.marker_paths
            if (len(mp) > 240 or ".." in mp
                or not re.fullmatch(r"/(?:tmp|var|htdocs|boaroot|www)/[A-Za-z0-9._/-]+", mp)
                or any(part in ("", ".") for part in mp[1:].split("/")))
        ]
        if not valid or marker_issues:
            return dict(submitted=False, valid=False, issues=[*issues, *marker_issues])
        path = resolve_under(self.state, "ep_suite.py")
        manifest = resolve_under(self.state, "qa_submission.json")
        if self.target in (path, manifest):
            raise ValueError("Separate the target and QA output files")
        with tempfile.TemporaryDirectory(dir=self.state) as staging:
            staged = Path(staging) / path.name
            staged.write_bytes(data)
            staged.replace(path)
        details = dict(suite_sha256=sha(path), dev_case_ids=list(inventory.dev_case_ids),
                       holdout_case_ids=list(inventory.holdout_case_ids),
                       dev_extension=inventory.dev_extension.to_dict() if inventory.dev_extension else None)
        if inventory.handler_obligations is not None:
            details["handler_obligations"] = inventory.handler_obligations.to_dict()
        save_json(manifest, dict(suite_path=str(path), summary=summary, **details,
                                 inapplicable_roles=dict(inventory.inapplicable_roles),
                                 roles_by_case={c.case_id: c.role for c in inventory.cases}))
        return dict(submitted=True, valid=True, **details)

    def inspect_webroot(self, action, path="", query="", max_bytes=16384):
        """Read regular files only, bounding both traversal and returned text."""
        target = resolve_under(self.web, path) if path else self.web
        if action == "read":
            if not target.is_file():
                raise ValueError("Expected a regular asset")
            with target.open("rb") as stream:
                data = stream.read(max_bytes+1)
            return dict(content=data[:max_bytes].decode(errors="replace"), truncated=len(data) > max_bytes)
        if action == "search" and not query.strip():
            raise ValueError("Missing search query")
        rows = []
        remaining = max_bytes
        for asset in islice(_web_files(self.web, target), 512):
            name = str(asset.relative_to(self.web))
            if action == "list":
                row = name
            else:
                with asset.open("rb") as stream:
                    content = stream.read(262144).decode(errors="replace")
                index = content.lower().find(query.lower())
                if index < 0:
                    continue
                row = dict(path=name, snippet=content[max(0, index-96):index+len(query)+96])
            remaining -= len(json.dumps(row).encode())
            if remaining < 0:
                break
            rows.append(row)
        return {"files" if action == "list" else "matches": rows}

    def emit_reference_primitive(self, primitive_id, params):
        """List optional examples or emit an ABI-specific source example."""
        if primitive_id == "list":
            ids = sorted(MANAGED_PRIMITIVE_IDS)
            return {"primitive_ids": ids, "schemas": {key: managed_primitive_schema(key) for key in ids}}
        try:
            item = emit_managed_primitive(primitive_id, params)
        except ValueError as exc:
            if primitive_id not in MANAGED_PRIMITIVE_IDS:
                raise ValueError(f"{exc}. Use primitive_id 'list' with empty params for valid IDs.") from exc
            schema = managed_primitive_schema(primitive_id)
            required = ", ".join(sorted(schema["required"]))
            optional = ", ".join(sorted(schema["optional"]))
            alternatives = schema.get("input_alternatives")
            alternative_text = (f"; accepted input alternatives: {alternatives}"
                                if alternatives else "")
            raise ValueError(f"{exc}. Expected keys for {primitive_id} (required: {required}, "
                             f"optional: {optional}{alternative_text})") from exc
        return dict(primitive_id=item.primitive_id, params=dict(item.params),
                    mode=item.mode, source=item.source)

    def _allocate(self) -> Path:
        if self.mode not in ("repair", "text_repair"):
            raise ValueError("Candidate builds require repair mode")
        parent = resolve_under(self.state, "candidates")
        parent.mkdir(mode=0o700, exist_ok=True)
        for index in range(1, 10001):
            folder = resolve_under(parent, f"cand-{index:03d}")
            try:
                folder.mkdir(mode=0o700)
            except FileExistsError:
                continue
            return folder
        raise ValueError("Candidate budget exhausted")

    def propose_text_patch(self, edits: list[dict[str, str]]) -> dict[str, object]:
        """Apply bounded edits to the original bytes and record the preservation verdict."""
        original = self.target.read_bytes().decode("utf-8", errors="surrogateescape")
        updated, edit_warnings = apply_text_edits(original, edits, enforce_line_limit=False)
        folder = self._allocate()
        candidate = folder / "candidate"
        candidate.write_bytes(updated.encode("utf-8", errors="surrogateescape"))
        check = verify_artifact_preservation(baseline_file=self.target, candidate_file=candidate,
                                             artifact_kind=self.artifact_kind)
        record = dict(artifact_kind=self.artifact_kind, edits=edits, target_sha256=self.digest,
                      candidate_sha256=check.candidate_sha256)
        save_json(folder / "patch_record.json", record)
        warnings = self._save_check(folder, check, edit_warnings)
        return dict(candidate_id=folder.name, built_ok=True, check3_passed=check.passed,
                    check3_fail_tag=check.fail_tag, check3_violations=list(check.violations),
                    warnings=warnings, safety_warnings=warnings,
                    candidate_sha256=check.candidate_sha256, artifact_kind=self.artifact_kind,
                    size_delta_bytes=candidate.stat().st_size - self.target.stat().st_size)

    def apply_custom_elf_patch(self, byte_edits, helper_c_source="", helper_code_hex="",
                               helper_thumb=False):
        """Build a general ELF repair and publish its measured Check 3 evidence."""
        def build(folder, sources):
            if helper_c_source:
                _source_guard(helper_c_source)
                sources[0] = helper_c_source
            edits = [dict(e, vaddr=_elf_addr(e["vaddr"])) for e in byte_edits]
            return build_custom_elf_candidate(
                self.target, folder, byte_edits=edits, helper_c_source=helper_c_source,
                helper_code_hex=helper_code_hex, helper_thumb=helper_thumb, deadline=time.monotonic() + 120)

        result = self._build_elf(build)
        result.setdefault("helper_vaddr", None)
        return result

    def compile_and_implant(self, edits):
        """Build against verified call bytes and immediately check the final machine code."""
        def build(folder, sources):
            resolved = []
            with self.backend.analyze_elf(self.target) as view:
                for edit in edits:
                    address = _addr(edit["site"])
                    _source_guard(edit["source"])
                    span = view.indirect_call_at(address)
                    expected = span["bytes_hex"]
                    if edit.get("expected_hex", expected).lower() != expected.lower():
                        raise ValueError(f"Stale expected_hex for {address:#x}")
                    resolved.append(dict(edit, site=address, expected_hex=expected))
                    sources[address] = edit["source"]
            return build_candidate(self.target, resolved, folder, deadline=time.monotonic()+120)

        # Check 3 recomputes these on a successful build. Evaluate here only
        # when compilation failed before it could run.
        failure_warnings = (
            f"{_addr(edit['site']):#x}: {warning}"
            for edit in edits
            for warning in analyze_wrapper_c_source(edit["source"], mode=edit.get("mode", "wrapper"))
        )
        return self._build_elf(build, failure_warnings)

    @staticmethod
    def _save_check(folder, check, extra):
        evidence = check.to_dict()
        warnings = list(dict.fromkeys([*check.safety_warnings, *extra]))
        evidence["safety_warnings"] = warnings
        save_json(folder / "check3.json", evidence)
        return warnings

    def _build_elf(self, build, failure_warnings=()):
        folder = self._allocate()
        sources = {}
        result = dict(candidate_id=folder.name, built_ok=False, check3_passed=False,
                      check3_fail_tag=None, check3_violations=[], size_delta_bytes=None,
                      candidate_sha256=None, implanted_sites=[])
        try:
            built = build(folder, sources)
            save_json(folder / "c_sources.json", sources)
        except (RepairError, ValueError, OSError) as exc:
            findings = [f"{site:#x}: {msg}" for site, src in sources.items()
                        for msg in source_violations(src)]
            warnings = list(dict.fromkeys([*findings, *failure_warnings]))
            result.update(diagnostics=str(exc), check3_fail_tag="FAIL_GENERATION",
                          warnings=warnings, safety_warnings=warnings)
            save_json(folder / "check3.json", result)
            return result
        record, candidate = built["record"], built["candidate"]
        save_json(folder / "patch_record.json", record)
        check = verify_final_elf_preservation(baseline_binary=self.target, candidate_binary=candidate,
                                              patch_record=record, c_sources_by_site=sources)
        helper = [f"0x0: {msg}" for msg in built.get("safety_warnings", ())]
        warnings = self._save_check(folder, check, helper)
        result.update(built_ok=True, warnings=warnings, safety_warnings=warnings, check3_passed=check.passed, check3_fail_tag=check.fail_tag,
                      check3_violations=list(check.violations), candidate_sha256=check.candidate_sha256,
                      size_delta_bytes=candidate.stat().st_size-self.target.stat().st_size,
                      implanted_sites=[row["site"] for row in record["implants"]])
        if record.get("verified_helpers"):
            result["helper_vaddr"] = record["verified_helpers"][0]["vaddr"]
        return result

    def _checked(self, candidate_id: str) -> tuple[Path, dict]:
        folder = resolve_under(self.state, f"candidates/{candidate_id}")
        check = json.loads(resolve_under(folder, "check3.json").read_text())
        if check.get("passed") is not True:
            raise ValueError(f"Fix Check 3 before submission: {check.get('violations') or check.get('diagnostics')}")
        path = resolve_under(folder, "candidate")
        if sha(path) != check["candidate_sha256"] or self.digest != check["baseline_sha256"]:
            raise ValueError("Candidate identity changed. Rebuild before submission.")
        return path, check

    def sandbox_smoke_test(self, candidate_id, requests):
        """Exercise only a fresh private guest, never a caller-selected host."""
        if not self.smoke:
            return {"available": False, "reason": "smoke_runner_not_configured"}
        for request in requests:
            for key, value in request.get("headers", {}).items():
                if (not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", key)
                        or key.lower() in {"host", "transfer-encoding", "content-length"}
                        or "\r" in value or "\n" in value):
                    raise ValueError("Invalid smoke request header")
        path, _ = self._checked(candidate_id)
        return _smoke(self.smoke, path, requests, resolve_under(self.state, "smoke"))

    def submit_candidate(self, candidate_id: str, summary: str, rationale: str = "") -> dict[str, object]:
        """Publish a checked candidate with exact ELF sites or an empty text site list."""
        if self.mode not in ("repair", "text_repair"):
            raise ValueError("Candidate submission requires repair mode")
        candidate, check = self._checked(candidate_id)
        if not summary.strip():
            raise ValueError("Supply a nonempty summary")
        elf = self.artifact_kind == "elf"
        sites = [row["site"] for row in check["per_site"]] if elf else []
        record_path = resolve_under(candidate.parent, "patch_record.json")
        record = json.loads(record_path.read_bytes())
        if (record["target_sha256"] != self.digest or record["candidate_sha256"] != check["candidate_sha256"]
                or (elf and sites != [edit["site"] for edit in record["edits"]])):
            raise ValueError("Patch record disagrees with Check 3")
        submission = dict(candidate_id=candidate_id, candidate_path=str(candidate),
                          candidate_sha256=check["candidate_sha256"], covered_sites=sites,
                          patch_record_path=str(record_path),
                          c_sources_path=str(resolve_under(candidate.parent, "c_sources.json")) if elf else "",
                          summary=summary, rationale=rationale)
        if not elf:
            submission["artifact_kind"] = self.artifact_kind
        save_json(resolve_under(self.state, "submission.json"), submission)
        return dict(submitted=True, candidate_id=candidate_id, candidate_sha256=check["candidate_sha256"])


def _error(identity, code, message):
    return {"jsonrpc": "2.0", "id": identity, "error": {"code": code, "message": message}}


def _rpc(server: RepairTools, request: object) -> dict[str, object] | None:
    if (not isinstance(request, dict) or request.get("jsonrpc") != "2.0"
            or not isinstance(request.get("method"), str)
            or type(request.get("id")) not in (int, str, type(None))):
        return _error(None, -32600, "Invalid request")
    method, identity = request["method"], request.get("id")
    params = request.get("params", {})
    if "id" not in request:
        return None
    if not isinstance(params, dict):
        return _error(identity, -32602, "Expected named parameters")
    if method == "initialize":
        version = params.get("protocolVersion", "2024-11-05")
        if not isinstance(version, str):
            return _error(identity, -32602, "Invalid protocol version")
        result = dict(protocolVersion=version, capabilities={"tools": {}},
                      serverInfo={"name": "iotpatch", "version": "1.0"})
    elif method in ("notifications/initialized", "ping"):
        result = {}
    elif method == "tools/list":
        result = {"tools": [dict(name=name, description=description, inputSchema=schema)
                            for name, (description, schema) in server.active_tools().items()]}
    elif method == "tools/call":
        if (set(params) - {"name", "arguments", "_meta"}
                or params.get("name") not in tuple(server.active_tools())):
            return _error(identity, -32602, "Unknown tool or invalid parameters")
        try:
            data = server.call(params["name"], params.get("arguments", {}))
            text = data if isinstance(data, str) else json.dumps(data)
            result = dict(content=[{"type": "text", "text": text}], isError=False)
            if not isinstance(data, str):
                result["structuredContent"] = data
        except (ValueError, TypeError, OSError, RepairError, RuntimeError, KeyError) as exc:
            result = dict(isError=True, content=[{"type": "text", "text": str(exc)[:4096]}])
    else:
        return _error(identity, -32601, "Method not found")
    return dict(jsonrpc="2.0", id=identity, result=result)


def _frame(stream, first):
    length = first.partition(b":")[2].strip()
    if not length.isdigit() or not 0 < int(length) <= _MAX_FRAME:
        raise ValueError("Invalid Content-Length")
    for _ in range(16):
        line = stream.readline(4097)
        if line in (b"\n", b"\r\n"):
            payload = stream.read(int(length))
            if len(payload) == int(length):
                return payload
            break
        if len(line) > 4096 or not line.lower().startswith(b"content-type:"):
            break
    raise ValueError("Malformed headers or truncated frame")


def serve(server, reader, writer):
    """Process bounded binary stdio frames, mirroring each request's framing."""
    while line := reader.readline(_MAX_FRAME+1):
        framed = line.lower().startswith(b"content-length:")
        if not line.strip():
            continue
        try:
            if len(line) > _MAX_FRAME:
                while line and not line.endswith(b"\n"):
                    line = reader.readline(_MAX_FRAME+1)
                raise ValueError("Line too long")
            payload = _frame(reader, line) if framed else line
            request = json.loads(payload, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        except (ValueError, RecursionError):
            response = _error(None, -32700, "Parse error")
        else:
            try:
                response = _rpc(server, request)
            except (ArithmeticError, AttributeError, LookupError, OSError, RepairError, RuntimeError,
                    TypeError, ValueError, subprocess.SubprocessError):
                response = _error(None, -32603, "Internal error")
        if response is None:
            continue
        encoded = json.dumps(response, allow_nan=False, ensure_ascii=False).encode()
        writer.write((f"Content-Length: {len(encoded)}\r\n\r\n".encode()+encoded)
                     if framed else encoded+b"\n")
        writer.flush()


def main() -> None:
    """Run the local stdio server with explicit controller-owned roots."""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("state-dir", "target-binary", "webroot-dir"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--smoke-endpoint-config", type=json.loads)
    parser.add_argument("--ghidra-index-dir", type=Path)
    parser.add_argument("--mode", choices=_MODES, default="repair")
    parser.add_argument("--extension-parent-suite", type=Path)
    parser.add_argument("--candidate-binary", "--candidate", type=Path)
    parser.add_argument("--dev-summary-path", "--dev-summary", type=Path)
    parser.add_argument("--require-full-roles", action=argparse.BooleanOptionalAction, default=True)
    args = parser.parse_args()
    parent = None
    if args.extension_parent_suite is not None:
        if args.mode != "qa":
            parser.error("--extension-parent-suite requires --mode qa")
        parent = FrozenSuiteRecord.from_dict(json.loads(args.extension_parent_suite.read_bytes()))
    server = RepairTools(args.state_dir, args.target_binary, args.webroot_dir, args.smoke_endpoint_config,
                         ghidra_index_dir=args.ghidra_index_dir, mode=args.mode,
                         extension_parent_suite=parent, require_full_roles=args.require_full_roles,
                         candidate_binary=args.candidate_binary, dev_summary_path=args.dev_summary_path)
    serve(server, sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    main()
