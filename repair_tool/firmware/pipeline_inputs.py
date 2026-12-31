"""Shared case, submission and live probe contracts for the CLI pipeline."""
from __future__ import annotations

import base64
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from .local_preservation import ArtifactKind, detect_artifact_kind
from .runtime_observations import (
    HttpObservation, MarkerObservation, NvramSnapshot, ServiceLivenessObservation, http_exchange_completed, usable_response,
)
from .runtimes.firmae_authoritative import FirmAECaseConfig, MountBackend
from .runtimes.firmae_live import FirmAELiveSession
from .v3_contracts import FrozenEndpointManifest
from .verification_records import VerificationRecord, freeze_json, require_bool

_TEMPLATE_VAR = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}")


def freeze_str_map(raw: Mapping[str, str] | None) -> Mapping[str, str]:
    """Copy a string mapping into an immutable snapshot."""
    items = dict(raw or {})
    for key, value in items.items():
        if type(key) is not str or type(value) is not str:
            raise TypeError("Expected string key/value mapping")
    return MappingProxyType(items)


def _decode_body(body: str | None, body_base64: str | None) -> bytes | None:
    if body is not None and body_base64 is not None:
        raise ValueError("Specify at most one of body or body_base64")
    if body_base64 is not None:
        return base64.b64decode(body_base64)
    if body is not None:
        return body.encode("utf-8")
    return None


@dataclass(frozen=True, slots=True)
class HttpProbeSpec(VerificationRecord):
    """Declarative HTTP or UDP probe with optional prerequisite setup requests."""

    case_id: str
    method: str
    path: str
    port: int = 80
    headers: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    body: str | None = None
    body_base64: str | None = None
    scheme: Literal["http", "https", "udp"] = "http"
    timeout_seconds: float = 10.0
    site_vaddr: int | None = None
    expect_rejected_cleanly: bool = True
    expected_tier2_literal_accepted: bool = False
    expected_status_codes: tuple[int, ...] = ()
    length_tolerance: float = 0.15
    prerequisite_requests: tuple[Mapping[str, Any], ...] = ()
    response_marker_substrings: tuple[str, ...] = ()
    post_probe_settle_seconds: float = 0.0

    def __post_init__(self) -> None:
        require_bool(self.expect_rejected_cleanly, "expect_rejected_cleanly")
        require_bool(self.expected_tier2_literal_accepted, "expected_tier2_literal_accepted")
        object.__setattr__(self, "headers", freeze_str_map(self.headers))
        object.__setattr__(self, "expected_status_codes", tuple(self.expected_status_codes))
        object.__setattr__(self, "prerequisite_requests", freeze_json(self.prerequisite_requests))
        object.__setattr__(self, "response_marker_substrings", tuple(self.response_marker_substrings))
        if not self.case_id or type(self.case_id) is not str:
            raise ValueError("case_id must be a nonempty string")
        if self.scheme not in ("http", "https", "udp"):
            raise ValueError("Unsupported probe scheme")
        delay = self.post_probe_settle_seconds
        if type(delay) not in (int, float) or not math.isfinite(delay) or delay < 0:
            raise ValueError("post_probe_settle_seconds must be finite and nonnegative")
        _decode_body(self.body, self.body_base64)


@dataclass(frozen=True, slots=True)
class PipelineCaseSpec:
    """Complete controller-owned specification for one firmware repair case."""

    case_id: str
    vuln_class: str
    endpoint: str
    target_rel: str
    firmware_sha256: str
    firmae_config: FirmAECaseConfig
    case_brief: str
    safety_probes: tuple[HttpProbeSpec, ...]
    normal_probes: tuple[HttpProbeSpec, ...]
    normal_corpus_provenance: str

    from .runtime_observations import ReadinessSpec, Transport

    ready_path: str = "/"
    ready_port: int = 80
    ready_timeout: float = 120.0
    ready_protocol: Transport = field(default="http", kw_only=True)
    ready_probe_bytes: bytes = field(default=b"", kw_only=True)
    ready_expect_substrings: tuple[str, ...] = field(default=(), kw_only=True)
    process_name: str | None = None
    marker_paths: tuple[str, ...] = ()
    require_persistent_nvram_check: bool = True
    frozen_manifest: FrozenEndpointManifest | None = None
    enable_causal_redeploy: bool = True
    mount_backend: MountBackend = "auto"
    post_ready_settle_seconds: float = 0.0
    require_baseline_usable: bool = True

    def readiness_spec(self) -> ReadinessSpec:
        """Build the shared boot and liveness probe for this case."""
        return self.ReadinessSpec.from_bytes(
            protocol=self.ready_protocol, port=self.ready_port, path=self.ready_path,
            probe_bytes=self.ready_probe_bytes, expect_substrings=self.ready_expect_substrings,
            timeout_seconds=self.ready_timeout,
        )

    artifact_kind: Literal["auto", "elf", "php", "shell", "lua", "config"] = "auto"
    enable_phase0b_qa: bool = False
    qa_require_full_roles: bool = True
    case_timeout_seconds: float = 30.0
    strict_sealed_holdout: bool = True
    enable_phase0r_rehost: bool = False
    phase0r_max_rounds: int = 3
    phase0r_proposer: Callable[[Mapping[str, Any]], Sequence[Mapping[str, str]] | None] | None = None

    require_execution_witness: bool = True
    enable_qa_witness_extension: bool = True
    idle_nvram_sample_seconds: float | None = None
    enable_independent_reviewer: bool = True
    require_nonempty_holdout: bool = True

    def __post_init__(self) -> None:
        for name in ("enable_independent_reviewer", "require_execution_witness", "enable_qa_witness_extension",
                     "strict_sealed_holdout", "require_nonempty_holdout",
                     "enable_phase0r_rehost", "require_persistent_nvram_check", "enable_causal_redeploy",
                     "require_baseline_usable", "enable_phase0b_qa", "qa_require_full_roles"):
            require_bool(getattr(self, name), name)
        delay = self.idle_nvram_sample_seconds
        if delay is not None and (type(delay) not in (int, float) or not math.isfinite(delay) or delay < 0):
            raise ValueError("idle_nvram_sample_seconds must be finite and nonnegative")
        if type(self.phase0r_max_rounds) is not int or self.phase0r_max_rounds < 1:
            raise ValueError("Invalid phase0r_max_rounds")
        if (type(self.case_timeout_seconds) not in (int, float) or not math.isfinite(self.case_timeout_seconds)
                or self.case_timeout_seconds <= 0):
            raise ValueError("Invalid case timeout")
        if not self.enable_phase0b_qa and (not self.safety_probes or not self.normal_probes):
            raise ValueError("Both safety_probes and normal_probes must be non-empty")


@dataclass(frozen=True, slots=True)
class Phase0Artifacts:
    """Extracted read-only artifacts and baseline runtime measurements."""

    target_binary: Path
    webroot_dir: Path
    baseline_sha256: str
    baseline_normal_observations: Mapping[str, HttpObservation]
    baseline_safety_observations: Mapping[str, HttpObservation]
    baseline_nvram: NvramSnapshot
    baseline_defect_reproduced: bool
    extracted_web_files: int
    baseline_normal_serial_signals: tuple[str, ...] = ()
    reproduced_safety_case_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a detached JSON summary of Phase 0 outputs."""
        return {
            "target_binary": str(self.target_binary),
            "webroot_dir": str(self.webroot_dir),
            "baseline_sha256": self.baseline_sha256,
            "baseline_normal_observations": {
                k: v.to_dict() for k, v in self.baseline_normal_observations.items()
            },
            "baseline_safety_observations": {
                k: v.to_dict() for k, v in self.baseline_safety_observations.items()
            },
            "baseline_nvram": self.baseline_nvram.to_dict(),
            "baseline_defect_reproduced": self.baseline_defect_reproduced,
            "extracted_web_files": self.extracted_web_files,
            "reproduced_safety_case_ids": list(self.reproduced_safety_case_ids),
            "baseline_normal_serial_signals": list(self.baseline_normal_serial_signals),
        }


@dataclass(frozen=True, slots=True)
class SubmissionRecord:
    """Verified candidate build submitted by Phase 1 through iotpatch_mcp."""

    candidate_id: str
    candidate_path: Path
    candidate_sha256: str
    patch_record_path: Path
    c_sources_path: Path | None
    covered_sites: tuple[int, ...]
    summary: str
    rationale: str = ""
    artifact_kind: str = "elf"

    def to_dict(self) -> dict[str, Any]:
        """Return a detached JSON representation of the submission."""
        return {
            "candidate_id": self.candidate_id,
            "candidate_path": str(self.candidate_path),
            "candidate_sha256": self.candidate_sha256,
            "patch_record_path": str(self.patch_record_path),
            "c_sources_path": str(self.c_sources_path) if self.c_sources_path else "",
            "artifact_kind": self.artifact_kind,
            "covered_sites": list(self.covered_sites),
            "summary": self.summary,
            "rationale": self.rationale,
        }


def artifact_kind_for_case(case_spec: PipelineCaseSpec, phase0: Phase0Artifacts) -> ArtifactKind:
    """Resolve automatic artifact detection against the baseline."""
    if case_spec.artifact_kind == "auto":
        return detect_artifact_kind(phase0.target_binary)
    return case_spec.artifact_kind


def _substitute(value: str, variables: Mapping[str, str]) -> str:
    return _TEMPLATE_VAR.sub(lambda m: variables.get(m.group(1), m.group(0)), value)


def _merge_cookies(existing: dict[str, str], headers: Mapping[str, str]) -> None:
    for key, value in headers.items():
        if key.lower() != "set-cookie":
            continue
        first = value.split(";", 1)[0].strip()
        if "=" in first:
            name, _, val = first.partition("=")
            existing[name.strip()] = val.strip()


def execute_probe_sequence(session: Any, probe: HttpProbeSpec) -> HttpObservation:
    """Run optional prerequisite setup requests, propagating cookies and regex tokens."""
    cookies: dict[str, str] = {}
    variables: dict[str, str] = {}
    for step in probe.prerequisite_requests:
        step_headers = {k: _substitute(v, variables) for k, v in dict(step.get("headers", {})).items()}
        if cookies and not any(k.lower() == "cookie" for k in step_headers):
            step_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        step_path = _substitute(str(step.get("path", "/")), variables)
        raw_body = step.get("body")
        step_body = _substitute(str(raw_body), variables) if raw_body is not None else None
        obs = session.deliver_http(
            str(step.get("method", "GET")),
            step_path,
            port=int(step.get("port", probe.port)),
            headers=step_headers,
            body=step_body,
            timeout_seconds=float(step.get("timeout_seconds", probe.timeout_seconds)),
            scheme=str(step.get("scheme", "http")),
        )
        if step.get("capture_cookies", True):
            _merge_cookies(cookies, obs.headers)
        for token_name, pattern in dict(step.get("extract_regex", {})).items():
            match = re.search(str(pattern), obs.body_text)
            if match:
                variables[str(token_name)] = match.group(1) if match.groups() else match.group(0)

    final_headers = {k: _substitute(v, variables) for k, v in probe.headers.items()}
    if cookies and not any(k.lower() == "cookie" for k in final_headers):
        final_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    final_path = _substitute(probe.path, variables)
    if probe.body is not None:
        final_body: bytes | None = _substitute(probe.body, variables).encode("utf-8")
    else:
        final_body = _decode_body(None, probe.body_base64)
    if probe.scheme == "udp":
        return session.deliver_udp(
            probe.port, final_body or b"", timeout_seconds=probe.timeout_seconds
        )
    return session.deliver_http(
        probe.method,
        final_path,
        port=probe.port,
        headers=final_headers,
        body=final_body,
        timeout_seconds=probe.timeout_seconds,
        scheme=probe.scheme,
    )


def probe_and_settle(session: Any, probe: HttpProbeSpec) -> HttpObservation:
    """Allow asynchronous guest work to finish before collecting evidence."""
    observation = execute_probe_sequence(session, probe)
    if probe.post_probe_settle_seconds > 0:
        time.sleep(probe.post_probe_settle_seconds)
    return observation


def combine_markers(
    fs_marker: MarkerObservation | None,
    http_obs: HttpObservation,
    response_substrings: Sequence[str],
) -> MarkerObservation | None:
    """Combine filesystem and response markers for a legacy probe."""
    if fs_marker is None and not response_substrings:
        return None
    if fs_marker is not None and not fs_marker.available and not response_substrings:
        return fs_marker
    merged: dict[str, dict[str, bool | int | None]] = (
        {k: dict(v) for k, v in fs_marker.markers.items()} if fs_marker is not None else {}
    )
    complete = fs_marker is None or (fs_marker.available and fs_marker.complete)
    if response_substrings:
        complete = complete and bool(http_obs and (
            usable_response(http_obs) if http_obs.protocol.lower() in ("tcp", "udp")
            else http_exchange_completed(http_obs)))
    for needle in response_substrings:
        present = bool(http_obs and needle in http_obs.body_text)
        merged[f"http_response:{needle}"] = {"present": present, "size": len(needle) if present else None}
    return MarkerObservation(
        available=True,
        complete=complete,
        any_present=any(entry["present"] for entry in merged.values()),
        markers=merged,
    )


def fault_observed(
    vuln_class: str,
    http_obs: HttpObservation,
    marker: MarkerObservation | None,
    liveness: ServiceLivenessObservation,
) -> bool:
    """Interpret a legacy safety observation for baseline and causal replay."""
    if vuln_class == "buffer_overflow":
        return (
            not http_obs.transport_ok
            or http_obs.timed_out
            or http_obs.receive in {"eof_empty", "reset", "upstream_error", "timeout"}
            or bool(liveness.serial_crash_signals)
            or not liveness.service_alive_after
        )
    if vuln_class == "access_control":
        return (http_obs.transport_ok and not http_obs.timed_out and http_obs.http_status is not None
                and 200 <= http_obs.http_status < 300)
    if vuln_class == "command_injection" or marker is not None:
        return bool(marker and marker.available and marker.any_present)
    return not http_obs.transport_ok or (http_obs.http_status is not None and http_obs.http_status >= 500)


SessionFactory = Callable[[PipelineCaseSpec, Path], FirmAELiveSession]
"""Create a guest session for a case and its isolated sandbox."""
ResetState = Callable[[FirmAELiveSession], object]
"""Restore guest state between trials."""


def default_session_factory(
    case_spec: PipelineCaseSpec, sandbox_dir: Path
) -> FirmAELiveSession:
    """Create a disposable session for the supplied sandbox."""
    # A separate CGI/helper can run under any symlink basename. Only scope
    # serial faults to the service itself, subject to the offline ELF check.
    name = Path(case_spec.target_rel).name
    lower = name.lower()
    monitor = (case_spec.process_name and case_spec.process_name == name
               and case_spec.artifact_kind in ("elf", "auto")
               and ".so." not in lower
               and not lower.endswith((".so", ".sh", ".php", ".lua", ".py", ".conf",
                                       ".ini", ".cfg", ".xml", ".json")))
    return FirmAELiveSession(
        case_spec.firmae_config,
        sandbox_dir,
        mount_backend=case_spec.mount_backend,
        cleanup=True,
        monitored_comms=(case_spec.process_name, name) if monitor else None,
        monitored_target_rel=case_spec.target_rel if monitor else None,
    )


def settle_after_ready(case_spec: PipelineCaseSpec) -> None:
    """Allow background init hooks to finish restarting services after readiness."""
    if case_spec.post_ready_settle_seconds > 0:
        time.sleep(case_spec.post_ready_settle_seconds)


def trial_options(spec: PipelineCaseSpec, reset_state_fn: ResetState | None) -> dict:
    """Share configured trial and readiness options across calibration and replay."""
    return dict(
        reset_state_fn=reset_state_fn, case_timeout_seconds=spec.case_timeout_seconds,
        default_marker_paths=spec.marker_paths, liveness_probe_path=spec.ready_path,
        liveness_port=spec.ready_port, process_name=spec.process_name,
        liveness_readiness=spec.readiness_spec(),
    )
