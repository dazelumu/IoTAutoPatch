"""Measure positive execution of each C repair in a disposable firmware twin."""
from __future__ import annotations

import inspect
import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Literal, get_args

import tree_sitter_c
from tree_sitter import Language, Parser

from ..storage import sha
from .implant import build_candidate
from .runtime_observations import MarkerObservation, ReadinessSpec
from .v3_contracts import validate_site_vaddr
from .verification_records import VerificationRecord, as_record, require_bool, require_text

_Mode = Literal["wrapper", "leaf", "custom_elf", "text"]
_Status = Literal["witnessed", "hit_never_allowed", "unexercised", "inconsistent",
                  "unavailable", "not_applicable"]
_Failure = Literal["FAIL_FUNCTIONAL", "FAIL_EVIDENCE", "FAIL_INFRA"]
_FAILURES = {"unavailable": "FAIL_INFRA", "inconsistent": "FAIL_INFRA",
             "hit_never_allowed": "FAIL_FUNCTIONAL", "unexercised": "FAIL_EVIDENCE"}


def _status(hit: bool, allow: bool, available: bool, complete: bool) -> _Status:
    if not (available and complete):
        return "unavailable"
    if allow and not hit:
        return "inconsistent"
    if hit:
        return "witnessed" if allow else "hit_never_allowed"
    return "unexercised"


@dataclass(frozen=True, slots=True)
class WitnessMarkerSpec(VerificationRecord):
    """Guest paths for one site in a single witness run."""

    site_vaddr: int
    mode: _Mode
    hit_marker: str
    allow_marker: str

    def __post_init__(self):
        require_text(self.hit_marker, "hit_marker")
        require_text(self.allow_marker, "allow_marker")
        if self.hit_marker == self.allow_marker or self.mode not in get_args(_Mode):
            raise ValueError("Invalid witness marker specification")


@dataclass(frozen=True, slots=True)
class SiteExecutionWitness(VerificationRecord):
    """Observed entry and normal completion or permission to call through."""

    site_vaddr: int
    mode: _Mode
    hit: bool
    allow: bool
    marker_available: bool
    marker_complete: bool
    status: _Status
    case_ids_hit: tuple[str, ...] = ()
    case_ids_allowed: tuple[str, ...] = ()
    detail: str = ""

    def __post_init__(self):
        for name in ("hit", "allow", "marker_available", "marker_complete"):
            require_bool(getattr(self, name), name)
        self._strings("case_ids_hit")
        self._strings("case_ids_allowed")
        if self.mode not in get_args(_Mode) or self.status not in get_args(_Status):
            raise ValueError("Invalid witness mode or status")
        if self.status != "not_applicable" and self.status != _status(
                self.hit, self.allow, self.marker_available, self.marker_complete):
            raise ValueError("Witness status disagrees with marker observations")


@dataclass(frozen=True, slots=True)
class ExecutionWitnessReport(VerificationRecord):
    """Bind the site verdicts to the measured candidate, baseline and twin."""

    candidate_sha256: str
    baseline_sha256: str
    twin_sha256: str | None
    passed: bool
    fail_tag: _Failure | None
    sites: tuple[SiteExecutionWitness, ...]
    unexercised_sites: tuple[int, ...]
    rejected_sites: tuple[int, ...]
    reasons: tuple[str, ...]

    def __post_init__(self):
        require_bool(self.passed, "passed")
        self._strings("reasons")
        sites = tuple(as_record(site, SiteExecutionWitness) for site in self.sites)
        object.__setattr__(self, "sites", sites)
        for name, status in (("unexercised_sites", "unexercised"),
                             ("rejected_sites", "hit_never_allowed")):
            addresses = tuple(s.site_vaddr for s in sites if s.status == status)
            if tuple(getattr(self, name)) != addresses:
                raise ValueError(f"Inconsistent {name}")
            object.__setattr__(self, name, addresses)
        if self.fail_tag is not None and self.fail_tag not in get_args(_Failure):
            raise ValueError("Invalid witness failure tag")
        if self.passed != (self.fail_tag is None) or (self.passed and (
                not sites or any(s.status != "witnessed" for s in sites))):
            raise ValueError("Inconsistent execution witness verdict")


# Force inlining even at -O0. The object contract permits only repair_entry
# and the controller's own trampoline, including on PIC builds without a GOT.
_TRACE = r"""
#define __V3_INLINE static inline __attribute__((always_inline))
__V3_INLINE void __v3_touch_marker(const char *path) {
#if defined(__mips__)
    register long nr __asm__("$2") = 4005;
    register long arg __asm__("$4") = (long)path;
    register long flags __asm__("$5") = 0x0101;
    register long mode __asm__("$6") = 0600;
    register long err __asm__("$7");
#define __V3_CLOBBERS "$1", "$3", "$8", "$9", "$10", "$11", "$12", "$13", \
                      "$14", "$15", "$24", "$25", "hi", "lo", "memory"
    __asm__ volatile("syscall" : "+r"(nr), "=r"(err), "+r"(arg),
                     "+r"(flags), "+r"(mode) : : __V3_CLOBBERS);
    if (!err) {
        arg = nr;
        nr = 4006;
        __asm__ volatile("syscall" : "+r"(nr), "=r"(err), "+r"(arg)
                         : : "$5", "$6", __V3_CLOBBERS);
    }
#undef __V3_CLOBBERS
#elif defined(__arm__)
    register long nr __asm__("r7") = 5;
    register long arg __asm__("r0") = (long)path;
    register long flags __asm__("r1") = 0x0041;
    register long mode __asm__("r2") = 0600;
    __asm__ volatile("svc #0" : "+r"(arg) : "r"(nr), "r"(flags), "r"(mode)
                     : "memory", "cc");
    if (arg >= 0) {
        nr = 6;
        __asm__ volatile("svc #0" : "+r"(arg) : "r"(nr) : "memory", "cc");
    }
#elif defined(__x86_64__)
    long fd;
    __asm__ volatile("syscall" : "=a"(fd) : "a"(2L), "D"(path), "S"(0x41L),
                     "d"(0600L) : "rcx", "r11", "memory", "cc");
    if (fd >= 0)
        __asm__ volatile("syscall" : "=a"(fd) : "a"(3L), "D"(fd)
                         : "rcx", "r11", "memory", "cc");
#elif defined(__aarch64__)
    register long nr __asm__("x8") = 56;
    register long arg __asm__("x0") = -100;
    register long name __asm__("x1") = (long)path;
    register long flags __asm__("x2") = 0x41;
    register long mode __asm__("x3") = 0600;
    __asm__ volatile("svc #0" : "+r"(arg) : "r"(nr), "r"(name), "r"(flags),
                     "r"(mode) : "memory", "cc");
    if (arg >= 0) {
        nr = 57;
        __asm__ volatile("svc #0" : "+r"(arg) : "r"(nr) : "memory", "cc");
    }
#else
#error Unsupported Linux witness ABI
#endif
}
"""


def _touch(name: str, path: str) -> str:
    # Volatile individual stores prevent constant pooling and implicit memcpy.
    data = path.encode("ascii") + b"\0"
    stores = "\n".join(f"    p[{i}] = {byte};" for i, byte in enumerate(data))
    return f"""
__V3_INLINE void __v3_touch_{name}(void) {{
    volatile char p[{max(32, len(data))}] __attribute__((aligned(8)));
{stores}
    __v3_touch_marker((const char *)p);
}}
"""


def _identifier(node):
    while node is not None and node.type != "identifier":
        node = (node.named_children[0] if node.type == "parenthesized_declarator"
                else node.child_by_field_name("declarator"))
    return node


def _entry(data: bytes):
    root = Parser(Language(tree_sitter_c.language())).parse(data).root_node
    entries = []
    for fn in root.named_children:
        if fn.type != "function_definition" or fn.has_error:
            continue
        decl = fn.child_by_field_name("declarator")
        while decl.type == "pointer_declarator":
            decl = decl.child_by_field_name("declarator")
        name = decl.child_by_field_name("declarator")
        if decl.type == "function_declarator" and name and name.text == b"repair_entry":
            entries.append((fn, decl, name))
    if len(entries) != 1:
        raise ValueError("Expected one repair_entry definition")
    return entries[0]


def instrument_c_source_for_witness(
    source: str, *, mode: Literal["wrapper", "leaf"], hit_marker: str, allow_marker: str,
) -> str:
    """Wrap the parsed C definition while preserving the external calling convention."""
    if mode not in ("wrapper", "leaf"):
        raise ValueError("Execution witness requires wrapper or leaf C")
    data = source.encode()
    fn, decl, name = _entry(data)
    params = decl.child_by_field_name("parameters")
    args = []
    for param in params.named_children:
        if param.type == "comment" or param.text == b"void":
            continue
        ident = _identifier(param.child_by_field_name("declarator"))
        if ident is None:
            raise ValueError("Expected named, non-variadic repair_entry parameters")
        args.append(ident.text.decode())
    body = fn.child_by_field_name("body")
    start = fn.start_byte
    prefix = data[start:name.start_byte]
    for child in reversed(fn.named_children):
        if child.type == "storage_class_specifier":
            prefix = prefix[:child.start_byte-start] + prefix[child.end_byte-start:]
    result = prefix.decode().lstrip()
    signature = result + data[name.start_byte:body.start_byte].decode().rstrip()
    original = (f"__attribute__((always_inline)) static {result}__v3_orig_repair_entry"
                + data[name.end_byte:fn.end_byte].decode())
    call = f"__v3_orig_repair_entry({', '.join(args)})"
    if mode == "wrapper":
        action = (f"int __v3_rc = {call};\n"
                  "    if (__v3_rc == 0) { __v3_touch_allow(); }\n    return __v3_rc;")
    elif (fn.child_by_field_name("type").text == b"void"
          and fn.child_by_field_name("declarator") == decl):
        action = f"{call};\n    __v3_touch_allow();"
    else:
        action = f"{result}__v3_rc = {call};\n    __v3_touch_allow();\n    return __v3_rc;"
    return (_TRACE + _touch("hit", hit_marker) + _touch("allow", allow_marker)
            + "#undef __V3_INLINE\n" + data[:start].decode() + original
            + f"\n{signature} {{\n    __v3_touch_hit();\n    {action}\n}}\n"
            + data[fn.end_byte:].decode())


def build_execution_witness_twin(
    baseline_binary: Path, candidate_binary: Path, patch_record: Mapping[str, Any],
    c_sources_by_site: Mapping[int, str], out_dir: Path, *, run_token: str | None = None,
    deadline: float | None = None,
) -> dict:
    """Rebuild the recorded sites from the baseline and publish only the traced twin."""
    baseline, candidate = sha(baseline_binary), sha(candidate_binary)
    recorded = [patch_record[key] for key in ("target_sha256", "baseline_sha256")
                if key in patch_record]
    if not recorded or any(value != baseline for value in recorded):
        raise ValueError("Baseline SHA-256 mismatch")
    if patch_record.get("candidate_sha256") != candidate:
        raise ValueError("Candidate SHA-256 mismatch")
    token = secrets.token_hex(4) if run_token is None else run_token
    if not re.fullmatch(r"[0-9a-fA-F]{8}", token):
        raise ValueError("Expected eight hexadecimal run_token characters")

    rows = patch_record.get("edits", ())
    edits = {row["site"]: row for row in rows}
    implants = patch_record.get("implants", ())
    addresses = {row["site"] for row in implants}
    if (not implants or len(addresses) != len(implants) or len(edits) != len(rows)
            or (edits and set(edits) != addresses)):
        raise ValueError("Expected matching, nonempty implants and edits")
    specs, instrumented = [], []
    for implant in implants:
        site = implant["site"]
        validate_site_vaddr(site)
        edit = edits.get(site, implant)
        mode = implant["mode"]
        expected = edit.get("expected_hex")
        if (not expected or edit.get("mode", mode) != mode or site not in c_sources_by_site
                or "effect" in implant or implant.get("expected_hex", expected) != expected):
            raise ValueError(f"Missing or inconsistent C edit at {site:#x}")
        spec = WitnessMarkerSpec(site, mode, f"/tmp/.v3_h_{token}_{site:08x}",
                                 f"/tmp/.v3_a_{token}_{site:08x}")
        source = instrument_c_source_for_witness(
            c_sources_by_site[site], mode=mode, hit_marker=spec.hit_marker,
            allow_marker=spec.allow_marker)
        specs.append(spec)
        instrumented.append(dict(site=site, mode=mode, expected_hex=expected, source=source))

    out_dir.mkdir(parents=True, exist_ok=True)
    twin = out_dir / "witness_twin"
    if twin.resolve() in (baseline_binary.resolve(), candidate_binary.resolve()):
        raise ValueError("Witness output aliases an input binary")
    with TemporaryDirectory(dir=out_dir) as staging:
        built = build_candidate(baseline_binary, instrumented, Path(staging),
                                deadline=deadline, allow_witness_trace=True)
        binary = built["candidate"]
        binary.chmod(0o755)
        digest = sha(binary)
        binary.replace(twin)
    return dict(twin_path=twin, twin_sha256=digest, baseline_sha256=baseline,
                candidate_sha256=candidate, run_token=token, specs=tuple(specs))


def adjudicate_execution_witness(
    *, candidate_sha256: str, baseline_sha256: str, twin_sha256: str | None,
    specs: Sequence[WitnessMarkerSpec], per_case_markers: Mapping[str, MarkerObservation],
    serial_crash_signals: Sequence[str] = (),
) -> ExecutionWitnessReport:
    """Combine observations across valid cases, prioritizing unreliable telemetry."""
    available = all(obs.available for obs in per_case_markers.values())
    complete = all(obs.complete for obs in per_case_markers.values())

    def present(path):
        return tuple(sorted(cid for cid, obs in per_case_markers.items()
                            if obs.markers.get(path, {}).get("present")))

    sites, reasons = [], []
    failures = set()
    if not specs:
        reasons.append("No execution witness sites")
        failures.add("FAIL_EVIDENCE")
    if not (available and complete):
        failures.add("FAIL_INFRA")
        reasons.append("Marker observations unavailable or incomplete")
    if serial_crash_signals:
        failures.add("FAIL_FUNCTIONAL")
        reasons.extend(f"Serial crash signal {signal}" for signal in serial_crash_signals)
    for spec in specs:
        hits, allowed = present(spec.hit_marker), present(spec.allow_marker)
        status = _status(bool(hits), bool(allowed), available, complete)
        if status in _FAILURES:
            failures.add(_FAILURES[status])
            reasons.append(f"Site {spec.site_vaddr:#x} {status}")
        sites.append(SiteExecutionWitness(spec.site_vaddr, spec.mode, bool(hits), bool(allowed),
                                          available, complete, status, hits, allowed))

    priority = ("FAIL_INFRA", "FAIL_FUNCTIONAL", "FAIL_EVIDENCE")
    tag = next((item for item in priority if item in failures), None)
    return ExecutionWitnessReport(
        candidate_sha256, baseline_sha256, twin_sha256, tag is None, tag, tuple(sites),
        tuple(s.site_vaddr for s in sites if s.status == "unexercised"),
        tuple(s.site_vaddr for s in sites if s.status == "hit_never_allowed"), tuple(reasons))


def run_execution_witness_session(
    session, target_rel: str, twin_path: Path, specs: Sequence[WitnessMarkerSpec],
    run_valid_cases_fn: Callable[[Any], Sequence[str]], *, candidate_sha256: str,
    baseline_sha256: str, readiness: ReadinessSpec | None = None,
    reset_state_fn: Callable[[Any], Any] | None = None,
) -> ExecutionWitnessReport:
    """Run a valid-case batch after reboot and sample its cumulative markers once."""
    digest = sha(twin_path)
    deploy = session.replace_target_and_reboot
    signature = inspect.signature(deploy)
    try:
        signature.bind(target_rel, twin_path, readiness=readiness)
    except TypeError:
        probe = readiness or ReadinessSpec()
        legacy = dict(ready_path=probe.path, ready_port=probe.port,
                      ready_timeout=probe.timeout_seconds)
        deployed = deploy(target_rel, twin_path, **{k: v for k, v in legacy.items()
                                                    if k in signature.parameters})
    else:
        deployed = deploy(target_rel, twin_path, readiness=readiness)
    # Legacy reboot callbacks return None. FirmAE returns live identity evidence.
    if deployed is not None and (not isinstance(deployed, Mapping)
                                 or deployed.get("live_verified") is not True
                                 or deployed.get("sha256") != digest):
        raise OSError("Live guest digest did not match witness twin")
    offset = session.serial_offset()
    if reset_state_fn is not None:
        reset_state_fn(session)
    cases = tuple(run_valid_cases_fn(session))
    paths = [path for s in specs for path in (s.hit_marker, s.allow_marker)]
    observation = session.check_markers(paths)
    signals = session.serial_crash_signals(start_offset=offset)
    crashes = tuple(str(s.get("signal_name", s) if isinstance(s, Mapping) else s)
                    for s in signals)
    # A cumulative sample cannot prove which individual case touched a site.
    label = cases[0] if len(cases) == 1 else "batch[" + ",".join(cases) + "]"
    samples = {label: observation} if cases or not observation.complete else {}
    return adjudicate_execution_witness(
        candidate_sha256=candidate_sha256, baseline_sha256=baseline_sha256, twin_sha256=digest,
        specs=specs, per_case_markers=samples, serial_crash_signals=crashes)
