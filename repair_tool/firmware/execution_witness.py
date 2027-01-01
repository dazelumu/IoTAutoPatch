"""Measure positive execution of each C repair in a disposable firmware twin."""
from __future__ import annotations

import inspect
import os
import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Literal, Self, TypedDict, cast, get_args

from ..errors import RUNTIME_ERRORS
from ..storage import sha
from .implant import build_candidate
from .runtime_observations import KERNEL_SIGNALS, MarkerObservation, ReadinessSpec
from .v3_contracts import validate_sha256, validate_site_vaddr
from .verification_records import VerificationRecord, as_record, require_bool, require_text
from .wrapper_sanity import declarator_identifier, parse_repair_entry

_Mode = Literal["wrapper", "leaf", "custom_elf", "text"]
_Status = Literal["witnessed", "hit_never_allowed", "unexercised", "inconsistent",
                  "unavailable", "not_applicable"]
_Failure = Literal["FAIL_FUNCTIONAL", "FAIL_EVIDENCE", "FAIL_INFRA"]
_FAILURES: dict[str, _Failure] = {"unavailable": "FAIL_INFRA", "inconsistent": "FAIL_INFRA",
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

    def __post_init__(self) -> None:
        validate_site_vaddr(self.site_vaddr)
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
    marker_prefix: str = ""
    hit_path: str = ""
    allow_path: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Read site observations recorded before marker paths were retained."""
        return super(SiteExecutionWitness, cls).from_dict({
            "marker_prefix": "", "hit_path": "", "allow_path": "", **data,
        })

    def __post_init__(self) -> None:
        validate_site_vaddr(self.site_vaddr)
        for name in ("hit", "allow", "marker_available", "marker_complete"):
            require_bool(getattr(self, name), name)
        if not all(isinstance(value, str) for value in (self.marker_prefix, self.hit_path, self.allow_path)):
            raise TypeError("Expected string marker paths")
        self._strings("case_ids_hit")
        self._strings("case_ids_allowed")
        if self.mode not in get_args(_Mode) or self.status not in get_args(_Status):
            raise ValueError("Invalid witness mode or status")
        if self.status != "not_applicable" and self.status != _status(
                self.hit, self.allow, self.marker_available, self.marker_complete):
            raise ValueError("Witness status disagrees with marker observations")


def _mandatory_site_fail_tags(sites: Sequence[SiteExecutionWitness]) -> set[_Failure]:
    tags = {_FAILURES[s.status] for s in sites if s.status in _FAILURES}
    if any(not s.marker_available or not s.marker_complete for s in sites):
        tags.add("FAIL_INFRA")
    return tags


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
    executed_case_ids: tuple[str, ...] = ()
    fail_tags: tuple[_Failure, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Accept reports predating explicit batch membership."""
        fields: dict[str, object] = {"executed_case_ids": (), **data}
        if "fail_tags" not in data:
            raw = data.get("sites")
            if not isinstance(raw, (tuple, list)):
                raise ValueError("Expected witness sites")
            sites = tuple(as_record(site, SiteExecutionWitness) for site in raw)
            tags = _mandatory_site_fail_tags(sites)
            primary = data.get("fail_tag")
            if primary is not None:
                if primary not in get_args(_Failure):
                    raise ValueError("Invalid witness failure tag")
                tags.add(cast(_Failure, primary))
            reasons = data.get("reasons")
            if isinstance(reasons, (list, tuple)) and any(
                    isinstance(r, str) and r.startswith("Serial crash signal ") for r in reasons):
                tags.add("FAIL_FUNCTIONAL")
            ordered = tuple(tag for tag in ("FAIL_INFRA", "FAIL_EVIDENCE", "FAIL_FUNCTIONAL") if tag in tags)
            fields.update(sites=sites, fail_tags=ordered, fail_tag=ordered[0] if ordered else None)
        return super(ExecutionWitnessReport, cls).from_dict(fields)

    def __post_init__(self) -> None:
        require_bool(self.passed, "passed")
        self._strings("reasons")
        self._strings("executed_case_ids")
        sites = tuple(as_record(site, SiteExecutionWitness) for site in self.sites)
        object.__setattr__(self, "sites", sites)
        for name, status in (("unexercised_sites", "unexercised"),
                             ("rejected_sites", "hit_never_allowed")):
            addresses = tuple(s.site_vaddr for s in sites if s.status == status)
            if tuple(getattr(self, name)) != addresses:
                raise ValueError(f"Inconsistent {name}")
            object.__setattr__(self, name, addresses)
        self._strings("fail_tags")
        mandatory = _mandatory_site_fail_tags(sites)
        if any(r.startswith("Serial crash signal ") for r in self.reasons):
            mandatory.add("FAIL_FUNCTIONAL")
        if (self.fail_tag != (self.fail_tags[0] if self.fail_tags else None)
                or not mandatory <= set(self.fail_tags)
                or len(set(self.fail_tags)) != len(self.fail_tags)
                or any(tag not in get_args(_Failure) for tag in self.fail_tags)):
            raise ValueError("Inconsistent witness failure tags")
        if (self.passed != (self.fail_tag is None) or self.passed == bool(self.reasons)
                or (self.passed and (not sites or any(s.status != "witnessed" for s in sites)))):
            raise ValueError("Inconsistent execution witness verdict")


def _ordered_union(first: tuple[str, ...], second: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(first + second))


def witness_tags(failures: Sequence[_Failure] | set[_Failure]) -> tuple[_Failure, ...]:
    """Order batch failures with incomplete telemetry first."""
    priority: tuple[_Failure, ...] = ("FAIL_INFRA", "FAIL_FUNCTIONAL", "FAIL_EVIDENCE")
    return tuple(tag for tag in priority if tag in failures)


def combine_execution_witness_reports(
    first: ExecutionWitnessReport, second: ExecutionWitnessReport,
) -> ExecutionWitnessReport:
    """Union coverage on one twin. Only a resolved coverage gap can be forgiven."""
    if not isinstance(first, ExecutionWitnessReport) or not isinstance(second, ExecutionWitnessReport):
        raise ValueError("Expected two execution witness reports")
    validate_sha256(first.twin_sha256, "twin_sha256")
    validate_sha256(second.twin_sha256, "twin_sha256")
    if (first.candidate_sha256 != second.candidate_sha256 or first.baseline_sha256 != second.baseline_sha256
            or first.twin_sha256 != second.twin_sha256
            or tuple(s.site_vaddr for s in first.sites) != tuple(s.site_vaddr for s in second.sites)):
        raise ValueError("Witness batches must measure the same candidate, baseline, twin and sites")

    sites: list[SiteExecutionWitness] = []
    for a, b in zip(first.sites, second.sites, strict=True):
        if (a.mode, a.hit_path, a.allow_path) != (b.mode, b.hit_path, b.allow_path):
            raise ValueError("Witness batches use different marker specifications")
        # Never synthesize successful execution from two incomplete observations.
        rank = {"hit_never_allowed": 3, "witnessed": 2, "unexercised": 1}
        selected = max((a, b), key=lambda site: rank.get(site.status, 0))
        sites.append(replace(
            selected, case_ids_hit=_ordered_union(a.case_ids_hit, b.case_ids_hit),
            case_ids_allowed=(() if selected.status == "hit_never_allowed"
                              else _ordered_union(a.case_ids_allowed, b.case_ids_allowed)),
            detail="; ".join(dict.fromkeys(filter(None, (a.detail, b.detail)))),
        ))
    missing = tuple(s.site_vaddr for s in sites if s.status == "unexercised")
    rejected = tuple(s.site_vaddr for s in sites if s.status == "hit_never_allowed")
    reasons: list[str] = []
    failures: set[_Failure] = set()
    for report in (first, second):
        gaps = {f"Site {site:#x} unexercised" for site in report.unexercised_sites}
        other = [r for r in report.reasons if r not in gaps]
        reasons.extend(other)
        for tag in report.fail_tags:
            if tag == "FAIL_EVIDENCE" and gaps and not other:
                continue
            failures.add(tag)
            if not other:
                reasons.append(f"Witness batch failed ({tag})")
        for site in report.sites:
            if site.status == "hit_never_allowed":
                failures.add("FAIL_FUNCTIONAL")
                reasons.append(f"Site {site.site_vaddr:#x} hit_never_allowed")
            elif site.status in ("unavailable", "inconsistent"):
                failures.add("FAIL_INFRA")
                reasons.append(f"Site {site.site_vaddr:#x} {site.status}")
    if missing:
        failures.add("FAIL_EVIDENCE")
        reasons.extend(f"Site {site:#x} unexercised" for site in missing)
    if reasons and not failures:
        failures.add("FAIL_EVIDENCE")
    tags = witness_tags(failures)
    tag = tags[0] if tags else None
    return ExecutionWitnessReport(
        first.candidate_sha256, first.baseline_sha256, first.twin_sha256, tag is None, tag,
        tuple(sites), missing, rejected, tuple(dict.fromkeys(reasons)),
        _ordered_union(first.executed_case_ids, second.executed_case_ids), tags)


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


def instrument_c_source_for_witness(
    source: str, *, mode: Literal["wrapper", "leaf"], hit_marker: str, allow_marker: str,
) -> str:
    """Wrap the parsed C definition while preserving the external calling convention."""
    if mode not in ("wrapper", "leaf"):
        raise ValueError("Execution witness requires wrapper or leaf C")
    data = source.encode()
    fn, decl, name = parse_repair_entry(data)
    pointer = fn.child_by_field_name("declarator") != decl
    void = fn.child_by_field_name("type").text == b"void" and not pointer
    if mode == "wrapper" and (void or pointer):
        raise ValueError("Wrapper repair_entry must return a non-void, non-pointer result")
    params = decl.child_by_field_name("parameters")
    args = []
    for param in params.named_children:
        if param.type == "comment" or param.text == b"void":
            continue
        ident = declarator_identifier(param.child_by_field_name("declarator"))
        if ident is None:
            raise ValueError("Expected named, non-variadic repair_entry parameters")
        args.append(ident.text.decode())
    body = fn.child_by_field_name("body")
    start = fn.start_byte
    prefix = local_type = data[start:name.start_byte]
    for child in reversed(fn.named_children):
        if child.start_byte >= name.start_byte:
            continue
        if child.type in ("storage_class_specifier", "attribute_specifier"):
            local_type = local_type[:child.start_byte-start] + local_type[child.end_byte-start:]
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
    elif void:
        action = f"{call};\n    __v3_touch_allow();"
    else:
        action = (f"{local_type.decode().lstrip()}__v3_rc = {call};\n"
                  "    __v3_touch_allow();\n    return __v3_rc;")
    return (_TRACE + _touch("hit", hit_marker) + _touch("allow", allow_marker)
            + "#undef __V3_INLINE\n" + data[:start].decode() + original
            + f"\n{signature}\n{{\n    __v3_touch_hit();\n    {action}\n}}\n"
            + data[fn.end_byte:].decode())


class WitnessTwin(TypedDict):
    """Artifacts and immutable identities shared across witness batches."""

    twin_path: Path
    twin_sha256: str
    baseline_sha256: str
    candidate_sha256: str
    run_token: str
    specs: tuple[WitnessMarkerSpec, ...]


def build_execution_witness_twin(
    baseline_binary: Path, candidate_binary: Path, patch_record: Mapping[str, Any],
    c_sources_by_site: Mapping[int, str], out_dir: Path, *, run_token: str | None = None,
    deadline: float | None = None,
) -> WitnessTwin:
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
    return WitnessTwin(twin_path=twin, twin_sha256=digest, baseline_sha256=baseline,
                       candidate_sha256=candidate, run_token=token, specs=tuple(specs))


def adjudicate_execution_witness(
    *, candidate_sha256: str, baseline_sha256: str, twin_sha256: str | None,
    specs: Sequence[WitnessMarkerSpec], per_case_markers: Mapping[str, MarkerObservation],
    serial_crash_signals: Sequence[str] = (), pre_markers: MarkerObservation | None = None,
) -> ExecutionWitnessReport:
    """Combine observations across valid cases, prioritizing unreliable telemetry."""
    available = all(obs.available for obs in per_case_markers.values())
    complete = all(obs.complete for obs in per_case_markers.values())

    stale = {path for path, entry in pre_markers.markers.items() if entry["present"]} if pre_markers else set()

    def present(path: str) -> tuple[str, ...]:
        if path in stale:
            return ()
        return tuple(sorted(cid for cid, obs in per_case_markers.items()
                            if obs.markers.get(path, {}).get("present")))

    sites, reasons = [], []
    failures: set[_Failure] = set()
    if pre_markers and not (pre_markers.available and pre_markers.complete):
        available = complete = False
        failures.add("FAIL_INFRA")
        reasons.append("Pre-workload marker channel unavailable or incomplete")
    if stale:
        failures.add("FAIL_EVIDENCE")
        reasons.extend(f"Marker path pre-populated before valid workload: {path}" for path in sorted(stale))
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
        if stale.intersection((spec.hit_marker, spec.allow_marker)):
            hits = allowed = ()
        status = _status(bool(hits), bool(allowed), available, complete)
        if status in _FAILURES:
            failures.add(_FAILURES[status])
            reasons.append(f"Site {spec.site_vaddr:#x} {status}")
        sites.append(SiteExecutionWitness(spec.site_vaddr, spec.mode, bool(hits), bool(allowed),
                                          available, complete, status, hits, allowed,
                                          marker_prefix=os.path.commonprefix((spec.hit_marker, spec.allow_marker)),
                                          hit_path=spec.hit_marker, allow_path=spec.allow_marker))

    tags = witness_tags(failures)
    tag = tags[0] if tags else None
    return ExecutionWitnessReport(
        candidate_sha256, baseline_sha256, twin_sha256, tag is None, tag, tuple(sites),
        tuple(s.site_vaddr for s in sites if s.status == "unexercised"),
        tuple(s.site_vaddr for s in sites if s.status == "hit_never_allowed"), tuple(reasons),
        tuple(per_case_markers), tags)


class WitnessWorkloadError(RuntimeError):
    """Retain serial evidence and chain the original callback failure."""

    def __init__(self, cause: BaseException, crashes: tuple[str, ...], serial_error: str = "") -> None:
        self.crashes = crashes
        self.serial_error = serial_error
        details = serial_error or ", ".join(crashes)
        super().__init__(f"{cause} (serial telemetry: {details})")


def run_execution_witness_session(
    session, target_rel: str, twin_path: Path, specs: Sequence[WitnessMarkerSpec],
    run_valid_cases_fn: Callable[[Any], Sequence[str]], *, candidate_sha256: str,
    baseline_sha256: str, readiness: ReadinessSpec | None = None,
    reset_state_fn: Callable[[Any], Any] | None = None,
    baseline_normal_serial_signals: Sequence[str] = (), vuln_class: str = "",
) -> ExecutionWitnessReport:
    """Measure cumulative marker changes across one valid workload after reboot."""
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
    paths = [path for s in specs for path in (s.hit_marker, s.allow_marker)]

    def abort(tag: _Failure, reason: str) -> ExecutionWitnessReport:
        return ExecutionWitnessReport(candidate_sha256, baseline_sha256, digest, False, tag,
                                      (), (), (), (reason,), executed_case_ids=(), fail_tags=(tag,))

    def serial_crashes() -> tuple[str, ...]:
        signals = session.serial_crash_signals(start_offset=offset)
        crashes = tuple(str(s.get("signal_name", s) if isinstance(s, Mapping) else s) for s in signals)
        recurring = set(baseline_normal_serial_signals) - KERNEL_SIGNALS
        return tuple(s for s in crashes if vuln_class == "buffer_overflow" or s not in recurring)

    # Readiness and reset probes can exercise shared dispatchers. Verify absence independently.
    clear_markers = getattr(session, "clear_markers", None)
    if callable(clear_markers):
        try:
            if clear_markers(paths) is False:
                return abort("FAIL_INFRA", "Pre-workload marker cleanup failed")
        except RUNTIME_ERRORS as exc:
            return abort("FAIL_INFRA", f"Pre-workload marker cleanup failed: {exc}")
    pre_markers = session.check_markers(paths)
    if type(pre_markers) is not MarkerObservation or not (pre_markers.available and pre_markers.complete):
        return abort("FAIL_INFRA", "Pre-workload marker channel unavailable or incomplete")
    if pre_markers.any_present:
        return abort("FAIL_EVIDENCE", "Marker path pre-populated before valid workload")
    try:
        cases = tuple(run_valid_cases_fn(session))
    except RUNTIME_ERRORS as exc:
        try:
            crashes = serial_crashes()
        except RUNTIME_ERRORS as error:
            raise WitnessWorkloadError(exc, (), f"{type(error).__name__}: {error}") from exc
        if crashes:
            raise WitnessWorkloadError(exc, crashes) from exc
        raise
    observation = session.check_markers(paths)
    crashes = serial_crashes()
    # A cumulative sample cannot prove which individual case touched a site.
    label = cases[0] if len(cases) == 1 else "batch[" + ",".join(cases) + "]"
    samples = {label: observation} if cases or not observation.complete else {}
    report = adjudicate_execution_witness(
        candidate_sha256=candidate_sha256, baseline_sha256=baseline_sha256, twin_sha256=digest,
        specs=specs, per_case_markers=samples, serial_crash_signals=crashes, pre_markers=pre_markers)
    return replace(report, executed_case_ids=cases)
