"""Three-phase local CLI repair and independent FirmAE verification pipeline.

Phase 0 extracts read-only target/webroot assets and records baseline normal
and defect behavior on a clean FirmAE instance. Phase 1 invokes an external
CLI agent restricted strictly to ``iotpatch_mcp`` tools. Phase 2 boots a
fresh clean FirmAE instance to enforce independent Check 3, Check 1, Check 2,
endpoint coverage, and optional causal rollback/redeploy checks.
"""
from __future__ import annotations

import base64
import json
import math
import os
import re
import shlex
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from ..storage import save_json, sha
from .endpoint_coverage import EndpointCoverageVerdict, evaluate_endpoint_coverage
from .ghidra_index import ensure_ghidra_index
from .local_preservation import LocalPreservationVerdict, verify_final_elf_preservation
from .runtime_observations import (
    HttpObservation,
    MarkerObservation,
    NvramSnapshot,
    ServiceLivenessObservation,
)
from .runtimes.firmae_authoritative import FirmAECaseConfig, MountBackend
from .runtimes.firmae_live import FirmAELiveSession
from .v3_contracts import FrozenEndpointManifest
from .v3_verifier import (
    BinaryVerdict,
    CausalRedeployRecord,
    CheckResult,
    ExpectedTestInventory,
    NormalTrialRecord,
    SafetyTrialRecord,
    adjudicate_binary_verdict,
    evaluate_check1_safety_and_state,
    evaluate_check2_functional_equivalence,
)
from .verification_records import VerificationRecord, freeze_json

_DEFAULT_DISALLOWED = (
    "WebSearch",
    "WebFetch",
    "Bash",
    "Edit",
    "Write",
    "NotebookEdit",
    "TaskCreate",
    "TaskUpdate",
    "TaskList",
    "TaskGet",
    "TodoWrite",
)
_REPO_SKILL = Path(__file__).resolve().parents[2] / "skills" / "iot-patch-repair" / "SKILL.md"
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_TEMPLATE_VAR = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}")
_PATH_TOKEN = re.compile(r"/[^\s\"'<>]{2,}")


def _freeze_str_map(raw: Mapping[str, str] | None) -> Mapping[str, str]:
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
        object.__setattr__(self, "headers", _freeze_str_map(self.headers))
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
    ready_path: str = "/"
    ready_port: int = 80
    ready_timeout: float = 120.0
    process_name: str | None = None
    marker_paths: tuple[str, ...] = ()
    require_persistent_nvram_check: bool = True
    frozen_manifest: FrozenEndpointManifest | None = None
    enable_causal_redeploy: bool = True
    mount_backend: MountBackend = "auto"
    post_ready_settle_seconds: float = 0.0
    require_baseline_usable: bool = True

    def __post_init__(self) -> None:
        if not self.safety_probes or not self.normal_probes:
            raise ValueError("Both safety_probes and normal_probes must be non-empty")


@dataclass(frozen=True, slots=True)
class CliAgentConfig:
    """Execution settings and budgets for the Phase 1 headless CLI agent."""

    cli_bin: str = "claude"
    model: str = "glm-5.3"
    max_turns: int = 40
    max_rounds: int = 3
    cli_timeout_seconds: float = 1200.0
    permission_mode: str | None = "bypassPermissions"
    disallowed_tools: tuple[str, ...] = _DEFAULT_DISALLOWED
    env_file: Path | None = None
    skill_path: Path | None = None
    enable_smoke_test: bool = False
    extra_cli_args: tuple[str, ...] = ()
    extra_env: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    ghidra_cache_dir: Path | None = None
    ghidra_headless: Path | None = None
    ghidra_timeout_seconds: float = 300.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "disallowed_tools", tuple(self.disallowed_tools))
        object.__setattr__(self, "extra_cli_args", tuple(self.extra_cli_args))
        object.__setattr__(self, "extra_env", _freeze_str_map(self.extra_env))
        if self.max_turns < 1 or self.max_rounds < 1 or self.cli_timeout_seconds <= 0:
            raise ValueError("Invalid CLI budget parameters")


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
            "baseline_normal_serial_signals": list(self.baseline_normal_serial_signals),
        }


@dataclass(frozen=True, slots=True)
class SubmissionRecord:
    """Verified candidate build submitted by Phase 1 through iotpatch_mcp."""

    candidate_id: str
    candidate_path: Path
    candidate_sha256: str
    patch_record_path: Path
    c_sources_path: Path
    covered_sites: tuple[int, ...]
    summary: str
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a detached JSON representation of the submission."""
        return {
            "candidate_id": self.candidate_id,
            "candidate_path": str(self.candidate_path),
            "candidate_sha256": self.candidate_sha256,
            "patch_record_path": str(self.patch_record_path),
            "c_sources_path": str(self.c_sources_path),
            "covered_sites": list(self.covered_sites),
            "summary": self.summary,
            "rationale": self.rationale,
        }


@dataclass(frozen=True, slots=True)
class Phase1RoundArtifacts:
    """CLI execution telemetry and optional submitted candidate for one round."""

    round_index: int
    exit_code: int
    duration_seconds: float
    num_turns: int | None
    total_cost_usd: float | None
    session_id: str | None
    cli_is_error: bool
    result_text: str
    submission: SubmissionRecord | None

    def to_dict(self) -> dict[str, Any]:
        """Return a detached JSON summary of one Phase 1 round."""
        return {
            "round_index": self.round_index,
            "exit_code": self.exit_code,
            "duration_seconds": self.duration_seconds,
            "num_turns": self.num_turns,
            "total_cost_usd": self.total_cost_usd,
            "session_id": self.session_id,
            "cli_is_error": self.cli_is_error,
            "result_text": self.result_text,
            "submission": self.submission.to_dict() if self.submission else None,
        }


@dataclass(frozen=True, slots=True)
class RoundResult:
    """Combined Phase 1 generation and Phase 2 independent verdict for one round."""

    round_index: int
    phase1: Phase1RoundArtifacts
    verdict: BinaryVerdict
    feedback_for_next_round: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return a detached JSON summary of one round."""
        return {
            "round_index": self.round_index,
            "phase1": self.phase1.to_dict(),
            "verdict": self.verdict.to_dict(),
            "feedback_for_next_round": self.feedback_for_next_round,
        }


@dataclass(frozen=True, slots=True)
class PipelineRunResult:
    """Final auditable result for a complete multi-round pipeline run."""

    case_id: str
    vuln_class: str
    architecture: str
    verdict: Literal["PASS", "FAIL"]
    fail_tag: str | None
    fail_tags: tuple[str, ...]
    rounds_used: int
    duration_seconds: float
    phase0: Phase0Artifacts
    rounds: tuple[RoundResult, ...]
    final_candidate_path: Path | None
    final_candidate_sha256: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return a detached JSON tree compatible with rq_metrics aggregation."""
        return {
            "case_id": self.case_id,
            "vuln_class": self.vuln_class,
            "architecture": self.architecture,
            "verdict": self.verdict,
            "fail_tag": self.fail_tag,
            "fail_tags": list(self.fail_tags),
            "rounds_used": self.rounds_used,
            "duration_seconds": self.duration_seconds,
            "phase0": self.phase0.to_dict(),
            "rounds": [item.to_dict() for item in self.rounds],
            "final_candidate_path": str(self.final_candidate_path) if self.final_candidate_path else None,
            "final_candidate_sha256": self.final_candidate_sha256,
        }


def parse_env_file(env_path: Path) -> dict[str, str]:
    """Parse KEY=VALUE or export KEY="VALUE" lines without executing shell code."""
    parsed: dict[str, str] = {}
    for raw_line in Path(env_path).read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _ENV_LINE.match(line)
        if not match:
            continue
        key, raw_value = match.groups()
        raw_value = raw_value.strip()
        if not raw_value:
            parsed[key] = ""
            continue
        try:
            tokens = shlex.split(raw_value, comments=True)
            parsed[key] = tokens[0] if len(tokens) == 1 else raw_value.strip("\"'")
        except ValueError:
            parsed[key] = raw_value.strip("\"'")
    return parsed


def build_cli_command(cfg: CliAgentConfig, mcp_config_path: Path) -> list[str]:
    """Build the headless CLI argv list; the prompt is always delivered via stdin."""
    cmd = [
        cfg.cli_bin,
        "-p",
        "--model",
        cfg.model,
        "--output-format",
        "json",
        "--max-turns",
        str(cfg.max_turns),
        "--mcp-config",
        str(mcp_config_path),
        "--strict-mcp-config",
    ]
    if cfg.permission_mode:
        cmd.extend(["--permission-mode", cfg.permission_mode])
    cmd.extend(cfg.extra_cli_args)
    if cfg.disallowed_tools:
        cmd.append("--disallowedTools")
        cmd.extend(cfg.disallowed_tools)
    return cmd


def build_phase1_prompt(
    case_spec: PipelineCaseSpec,
    skill_text: str,
    *,
    round_index: int,
    prior_feedback: str = "",
) -> str:
    """Build the Phase 1 repair prompt without exposing hidden Phase 2 corpora."""
    sections = [
        skill_text.strip(),
        "",
        "## Assigned Repair Case",
        f"- Case ID: `{case_spec.case_id}`",
        f"- Defect Class: `{case_spec.vuln_class}`",
        f"- Target Endpoint: `{case_spec.endpoint}`",
        f"- Target Binary (guest path): `/{case_spec.target_rel.lstrip('/')}`",
        f"- Architecture: `{case_spec.firmae_config.arch}`",
        f"- Round: `{round_index}`",
        "",
        "### Case Brief",
        case_spec.case_brief.strip(),
        "",
        "## Required Workflow",
        "1. Inspect the target ELF (`inspect_elf_overview`, `list_call_sites`, `search_strings`, "
        "`disassemble_window`) and static web assets (`inspect_webroot`) to identify the root cause "
        "and ALL related call sites in this endpoint.",
        "2. Write general freestanding C (`wrapper` or `leaf`) or optionally call "
        "`emit_reference_primitive` as a helper, then build via `compile_and_implant`.",
        "3. Confirm Check 3 passes (`check3_passed: true`), fix any compiler or ABI violations, "
        "optionally run `sandbox_smoke_test` if available, and finish by calling `submit_candidate` "
        "with your passing `candidate_id` and every implanted site address.",
    ]
    if prior_feedback.strip():
        sections.extend([
            "",
            "## Independent Verification Feedback From Previous Round",
            prior_feedback.strip(),
        ])
    return "\n".join(sections) + "\n"


def _sanitize_diagnostic(text: str) -> str:
    """Redact URI query strings and long paths so Phase 2 payloads never leak."""
    cleaned = re.sub(r"\?[^\s\"')]+", "?<redacted>", text)
    cleaned = _PATH_TOKEN.sub("<path>", cleaned)
    return cleaned[:240]


def format_non_leaky_feedback(verdict: BinaryVerdict) -> str:
    """Summarize failed checks and tags without revealing hidden Phase 2 test inputs."""
    if verdict.verdict == "PASS":
        return ""
    lines = [
        f"Previous candidate FAILED independent verification.",
        f"- Primary fail_tag: `{verdict.fail_tag}`",
        f"- All fail_tags: `{list(verdict.fail_tags)}`",
    ]
    for name, check in verdict.checks.items():
        if check.passed:
            continue
        lines.append(f"- Check `{name}` (`{check.fail_tag}`):")
        if name == "check2":
            lines.append(
                "  - Functional regression detected on independent normal business requests "
                "(e.g., rejected valid input, changed HTTP status, or altered response length). "
                "Verify you did not over-restrict valid input lengths/characters or corrupt ABI state."
            )
            continue
        for reason in check.reasons[:6]:
            lines.append(f"  - {_sanitize_diagnostic(reason)}")
    return "\n".join(lines)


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


def _probe_and_settle(session: Any, probe: HttpProbeSpec) -> HttpObservation:
    """Allow asynchronous guest work to finish before collecting evidence."""
    observation = execute_probe_sequence(session, probe)
    if probe.post_probe_settle_seconds > 0:
        time.sleep(probe.post_probe_settle_seconds)
    return observation


def _combine_markers(
    fs_marker: MarkerObservation | None,
    http_obs: HttpObservation,
    response_substrings: Sequence[str],
) -> MarkerObservation | None:
    if fs_marker is None and not response_substrings:
        return None
    if fs_marker is not None and not fs_marker.available:
        return fs_marker
    merged: dict[str, dict[str, bool | int | None]] = (
        {k: dict(v) for k, v in fs_marker.markers.items()} if fs_marker is not None else {}
    )
    complete = True if fs_marker is None else fs_marker.complete
    for needle in response_substrings:
        present = needle in http_obs.body_text
        merged[f"http_response:{needle}"] = {"present": present, "size": len(needle) if present else None}
    return MarkerObservation(
        available=True,
        complete=complete,
        any_present=any(entry["present"] for entry in merged.values()),
        markers=merged,
    )


def _usable(obs: HttpObservation) -> bool:
    return (obs.transport_ok and not obs.timed_out
            and obs.http_status is not None and obs.http_status < 500)


def _apply_baseline_liveness(
    liveness: ServiceLivenessObservation,
    *,
    vuln_class: str,
    baseline_normal_signals: tuple[str, ...],
) -> ServiceLivenessObservation:
    """Discount recurring user-space signals only for otherwise live non-BOF services."""
    if (vuln_class == "buffer_overflow" or not liveness.available
            or not liveness.http_alive or liveness.process_alive is False):
        return liveness
    ignored = set(baseline_normal_signals) - {"Kernel panic", "Unhandled kernel", "do_page_fault"}
    remaining = tuple(name for name in liveness.serial_crash_signals if name not in ignored)
    return replace(liveness, serial_crash_signals=remaining, service_alive_after=not remaining)


def _fault_observed(
    vuln_class: str,
    http_obs: HttpObservation,
    marker: MarkerObservation | None,
    liveness: ServiceLivenessObservation,
) -> bool:
    if vuln_class == "buffer_overflow":
        return (
            not http_obs.transport_ok
            or http_obs.timed_out
            or http_obs.receive in {"eof_empty", "reset", "upstream_error", "timeout"}
            or bool(liveness.serial_crash_signals)
            or not liveness.service_alive_after
        )
    if vuln_class == "command_injection" or marker is not None:
        return bool(marker and marker.available and marker.any_present)
    return not http_obs.transport_ok or (http_obs.http_status is not None and http_obs.http_status >= 500)


def _default_session_factory(
    case_spec: PipelineCaseSpec, sandbox_dir: Path
) -> FirmAELiveSession:
    return FirmAELiveSession(
        case_spec.firmae_config,
        sandbox_dir,
        mount_backend=case_spec.mount_backend,
        cleanup=True,
    )


def _settle_after_ready(case_spec: PipelineCaseSpec) -> None:
    """Allow background init hooks to finish restarting services after readiness."""
    if case_spec.post_ready_settle_seconds > 0:
        time.sleep(case_spec.post_ready_settle_seconds)


def run_phase0_baseline(
    case_spec: PipelineCaseSpec,
    workdir: Path,
    *,
    session_factory: Callable[[PipelineCaseSpec, Path], Any] | None = None,
) -> Phase0Artifacts:
    """Extract read-only target/webroot assets and measure baseline guest behavior."""
    workdir = Path(workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    extract_dir = workdir / "extracted"
    sandbox_dir = workdir / "sandbox_phase0"
    factory = session_factory or _default_session_factory

    with closing(factory(case_spec, sandbox_dir)) as session:
        extracted = session.extract_target_and_webroot(case_spec.target_rel, extract_dir)
        target_raw = extracted.get("target") or extracted.get("target_path")
        if not target_raw:
            raise KeyError("extract_target_and_webroot missing 'target' path")
        target_binary = Path(target_raw).resolve()
        webroot_dir = Path(extracted.get("webroot_dir") or extract_dir).resolve()
        baseline_sha = sha(target_binary)

        session.start(
            wait_ready=True,
            ready_path=case_spec.ready_path,
            ready_port=case_spec.ready_port,
            ready_timeout=case_spec.ready_timeout,
        )
        _settle_after_ready(case_spec)
        baseline_nvram = session.snapshot_nvram()
        normal_obs: dict[str, HttpObservation] = {}
        normal_signals: set[str] = set()
        for probe in case_spec.normal_probes:
            offset = session.serial_offset()
            obs = _probe_and_settle(session, probe)
            normal_obs[probe.case_id] = obs
            if _usable(obs):
                normal_signals.update(
                    row["signal_name"] for row in session.serial_crash_signals(start_offset=offset)
                )

        safety_obs: dict[str, HttpObservation] = {}
        reproduced = False
        for probe in case_spec.safety_probes:
            offset = session.serial_offset()
            obs = _probe_and_settle(session, probe)
            safety_obs[probe.case_id] = obs
            fs_marker = session.check_markers(case_spec.marker_paths) if case_spec.marker_paths else None
            marker = _combine_markers(fs_marker, obs, probe.response_marker_substrings)
            liveness = session.check_service_alive(
                probe_path=case_spec.ready_path,
                port=case_spec.ready_port,
                process_name=case_spec.process_name,
                serial_offset=offset,
            )
            if _fault_observed(case_spec.vuln_class, obs, marker, liveness):
                reproduced = True

    artifacts = Phase0Artifacts(
        target_binary=target_binary,
        webroot_dir=webroot_dir,
        baseline_sha256=baseline_sha,
        baseline_normal_observations=MappingProxyType(normal_obs),
        baseline_safety_observations=MappingProxyType(safety_obs),
        baseline_nvram=baseline_nvram,
        baseline_defect_reproduced=reproduced,
        extracted_web_files=int(extracted.get("web_file_count", 0)),
        baseline_normal_serial_signals=tuple(sorted(normal_signals)),
    )
    save_json(workdir / "phase0_artifacts.json", artifacts.to_dict())
    return artifacts


def _load_submission(mcp_state_dir: Path) -> SubmissionRecord | None:
    sub_path = mcp_state_dir / "submission.json"
    if not sub_path.is_file():
        return None
    raw = json.loads(sub_path.read_text(encoding="utf-8"))
    return SubmissionRecord(
        candidate_id=str(raw["candidate_id"]),
        candidate_path=Path(raw["candidate_path"]),
        candidate_sha256=str(raw["candidate_sha256"]),
        patch_record_path=Path(raw["patch_record_path"]),
        c_sources_path=Path(raw["c_sources_path"]),
        covered_sites=tuple(int(site) for site in raw["covered_sites"]),
        summary=str(raw["summary"]),
        rationale=str(raw.get("rationale", "")),
    )


def _default_cli_runner(
    cmd: list[str], prompt: str, env: dict[str, str], timeout: float, cwd: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=prompt,
        text=True,
        capture_output=True,
        env=env,
        timeout=timeout,
        cwd=str(cwd),
    )


def run_phase1_repair_round(
    case_spec: PipelineCaseSpec,
    phase0: Phase0Artifacts,
    round_dir: Path,
    cli_cfg: CliAgentConfig,
    *,
    round_index: int,
    prior_feedback: str = "",
    cli_runner: Callable[[list[str], str, dict[str, str], float, Path], Any] | None = None,
) -> Phase1RoundArtifacts:
    """Run one headless CLI repair round bound exclusively to iotpatch_mcp."""
    round_dir = Path(round_dir).resolve()
    round_dir.mkdir(parents=True, exist_ok=True)
    mcp_state_dir = round_dir / "mcp_state"
    mcp_state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    mcp_args = [
        "-m",
        "repair_tool.firmware.iotpatch_mcp",
        "--state-dir",
        str(mcp_state_dir),
        "--target-binary",
        str(phase0.target_binary),
        "--webroot-dir",
        str(phase0.webroot_dir),
    ]
    if cli_cfg.ghidra_cache_dir is not None:
        index_dir = ensure_ghidra_index(
            phase0.target_binary, cli_cfg.ghidra_cache_dir, architecture=case_spec.firmae_config.arch,
            ghidra_headless=cli_cfg.ghidra_headless, timeout_seconds=cli_cfg.ghidra_timeout_seconds,
        )
        if index_dir is not None:
            mcp_args.extend(["--ghidra-index-dir", str(index_dir)])
    if cli_cfg.enable_smoke_test:
        smoke_cfg = {
            "target_rel": case_spec.target_rel,
            "ready_path": case_spec.ready_path,
            "ready_port": case_spec.ready_port,
            "ready_timeout": case_spec.ready_timeout,
            "process_name": case_spec.process_name,
            "firmae_config": {
                "arch": case_spec.firmae_config.arch,
                "image_source": case_spec.firmae_config.image_source,
                "image_path": str(case_spec.firmae_config.image_path),
                "kernel_dir": str(case_spec.firmae_config.kernel_dir),
                "guest_ip": case_spec.firmae_config.guest_ip,
                "host_cidr": case_spec.firmae_config.host_cidr,
                "network_type": case_spec.firmae_config.network_type,
                "net_bridge": case_spec.firmae_config.net_bridge,
                "net_interface": case_spec.firmae_config.net_interface,
            },
        }
        mcp_args.extend(["--smoke-endpoint-config", json.dumps(smoke_cfg)])

    mcp_config_path = round_dir / "mcp_config.json"
    repo_root = str(Path(__file__).resolve().parents[2])
    existing_py = os.environ.get("PYTHONPATH", "")
    mcp_pythonpath = f"{repo_root}:{existing_py}" if existing_py else repo_root
    save_json(
        mcp_config_path,
        {
            "mcpServers": {
                "iotpatch": {
                    "command": sys.executable,
                    "args": mcp_args,
                    "env": {"PYTHONPATH": mcp_pythonpath},
                }
            }
        },
    )

    skill_path = cli_cfg.skill_path or _REPO_SKILL
    skill_text = skill_path.read_text(encoding="utf-8") if skill_path.is_file() else ""
    prompt = build_phase1_prompt(
        case_spec, skill_text, round_index=round_index, prior_feedback=prior_feedback
    )
    (round_dir / "phase1_prompt.md").write_text(prompt, encoding="utf-8")

    env = dict(os.environ)
    if cli_cfg.env_file is not None and cli_cfg.env_file.is_file():
        env.update(parse_env_file(cli_cfg.env_file))
    env.update(cli_cfg.extra_env)
    cmd = build_cli_command(cli_cfg, mcp_config_path)

    runner = cli_runner or _default_cli_runner
    started = time.monotonic()
    exit_code = -1
    stdout_text = ""
    stderr_text = ""
    try:
        proc = runner(cmd, prompt, env, cli_cfg.cli_timeout_seconds, round_dir)
        exit_code = int(proc.returncode)
        stdout_text = proc.stdout or ""
        stderr_text = proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        stderr_text = f"CLI timed out after {cli_cfg.cli_timeout_seconds}s: {exc}"
    duration = time.monotonic() - started

    (round_dir / "cli_stdout.txt").write_text(stdout_text, encoding="utf-8")
    (round_dir / "cli_stderr.txt").write_text(stderr_text, encoding="utf-8")

    num_turns = None
    total_cost_usd = None
    session_id = None
    cli_is_error = exit_code != 0
    result_text = stdout_text[:2000]
    try:
        parsed = json.loads(stdout_text)
        if isinstance(parsed, dict):
            num_turns = parsed.get("num_turns")
            total_cost_usd = parsed.get("total_cost_usd")
            session_id = parsed.get("session_id")
            cli_is_error = bool(parsed.get("is_error", exit_code != 0))
            if isinstance(parsed.get("result"), str):
                result_text = parsed["result"][:2000]
    except json.JSONDecodeError:
        pass

    submission = _load_submission(mcp_state_dir)
    artifacts = Phase1RoundArtifacts(
        round_index=round_index,
        exit_code=exit_code,
        duration_seconds=duration,
        num_turns=num_turns if type(num_turns) is int else None,
        total_cost_usd=float(total_cost_usd) if isinstance(total_cost_usd, (int, float)) else None,
        session_id=str(session_id) if isinstance(session_id, str) else None,
        cli_is_error=cli_is_error,
        result_text=result_text,
        submission=submission,
    )
    save_json(round_dir / "phase1_artifacts.json", artifacts.to_dict())
    return artifacts


def _deferred_check(name: str, fail_tag: str, reason: str) -> CheckResult:
    return CheckResult(name, False, fail_tag, (reason,), {"fail_tags": (fail_tag,)})


def _load_c_sources(path: Path) -> dict[int, str]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {int(k, 0) if isinstance(k, str) else int(k): str(v) for k, v in raw.items()}


def run_phase2_independent_verify(
    case_spec: PipelineCaseSpec,
    phase0: Phase0Artifacts,
    submission: SubmissionRecord | None,
    verify_dir: Path,
    *,
    session_factory: Callable[[PipelineCaseSpec, Path], Any] | None = None,
) -> BinaryVerdict:
    """Run fully independent Check 3, coverage, Check 1, Check 2, and causal checks."""
    verify_dir = Path(verify_dir).resolve()
    verify_dir.mkdir(parents=True, exist_ok=True)
    safety_trials: list[SafetyTrialRecord] = []
    normal_trials: list[NormalTrialRecord] = []
    causal: CausalRedeployRecord | None = None

    def save_result(verdict: BinaryVerdict) -> BinaryVerdict:
        # Keep completed trials even when a later probe or reboot failed.
        save_json(verify_dir / "phase2_trials.json", {
            "safety_trials": [trial.to_dict() for trial in safety_trials],
            "normal_trials": [trial.to_dict() for trial in normal_trials],
            "causal_redeploy": causal.to_dict() if causal is not None else None,
        })
        save_json(verify_dir / "verdict.json", verdict.to_dict())
        return verdict

    if submission is None:
        local = LocalPreservationVerdict(
            False, "FAIL_LOCAL_EQUIV", phase0.baseline_sha256, "", (),
            ("No candidate was submitted by Phase 1",),
        )
        verdict = adjudicate_binary_verdict(
            baseline_sha256=phase0.baseline_sha256,
            candidate_sha256="",
            structural_ok=False,
            check1=_deferred_check("check1", "FAIL_GENERATION", "No submitted candidate to test"),
            check2=_deferred_check("check2", "FAIL_GENERATION", "No submitted candidate to test"),
            check3=local,
        )
        return save_result(verdict)

    patch_record = json.loads(submission.patch_record_path.read_text(encoding="utf-8"))
    c_sources = _load_c_sources(submission.c_sources_path) if submission.c_sources_path.is_file() else None
    local = verify_final_elf_preservation(
        baseline_binary=phase0.target_binary,
        candidate_binary=submission.candidate_path,
        patch_record=patch_record,
        c_sources_by_site=c_sources,
        manifest=case_spec.frozen_manifest,
    )
    implanted_sites = [int(item["site"]) for item in patch_record.get("implants", [])]
    coverage: EndpointCoverageVerdict | None = (
        evaluate_endpoint_coverage(
            case_spec.frozen_manifest, implanted_sites, patch_record=patch_record
        )
        if case_spec.frozen_manifest is not None
        else None
    )

    if not local.passed or (coverage is not None and not coverage.passed):
        tag = "FAIL_COVERAGE" if (coverage is not None and not coverage.passed) else "FAIL_LOCAL_EQUIV"
        verdict = adjudicate_binary_verdict(
            baseline_sha256=phase0.baseline_sha256,
            candidate_sha256=local.candidate_sha256,
            structural_ok=True,
            check1=_deferred_check("check1", tag, f"Skipped live VM boot because {tag} failed"),
            check2=_deferred_check("check2", tag, f"Skipped live VM boot because {tag} failed"),
            check3=local,
            coverage_verdict=coverage,
        )
        return save_result(verdict)

    inventory = ExpectedTestInventory(
        safety_case_ids=tuple(probe.case_id for probe in case_spec.safety_probes),
        normal_case_ids=tuple(probe.case_id for probe in case_spec.normal_probes),
        normal_corpus_provenance=case_spec.normal_corpus_provenance,
        require_persistent_nvram_check=case_spec.require_persistent_nvram_check,
    )
    factory = session_factory or _default_session_factory
    sandbox_dir = verify_dir / "sandbox_phase2"

    try:
        with closing(factory(case_spec, sandbox_dir)) as session:
            deployed = session.replace_target_and_reboot(
                case_spec.target_rel,
                submission.candidate_path,
                ready_path=case_spec.ready_path,
                ready_port=case_spec.ready_port,
                ready_timeout=case_spec.ready_timeout,
            )
            _settle_after_ready(case_spec)
            if not deployed.get("live_verified") or deployed.get("sha256") != local.candidate_sha256:
                raise OSError("Live guest digest did not match candidate ELF")

            def candidate_liveness(offset: int) -> ServiceLivenessObservation:
                liveness = session.check_service_alive(
                    probe_path=case_spec.ready_path,
                    port=case_spec.ready_port,
                    process_name=case_spec.process_name,
                    serial_offset=offset,
                )
                return _apply_baseline_liveness(
                    liveness,
                    vuln_class=case_spec.vuln_class,
                    baseline_normal_signals=phase0.baseline_normal_serial_signals,
                )

            for probe in case_spec.safety_probes:
                nvram_before = session.snapshot_nvram()
                offset = session.serial_offset()
                http_obs = _probe_and_settle(session, probe)
                fs_marker = (
                    session.check_markers(case_spec.marker_paths)
                    if case_spec.marker_paths
                    else None
                )
                marker = _combine_markers(fs_marker, http_obs, probe.response_marker_substrings)
                liveness = candidate_liveness(offset)
                nvram_after = session.snapshot_nvram()
                safety_trials.append(
                    SafetyTrialRecord(
                        case_id=probe.case_id,
                        site_vaddr=probe.site_vaddr,
                        http=http_obs,
                        marker=marker,
                        liveness=liveness,
                        nvram_before=nvram_before,
                        nvram_after=nvram_after,
                        expect_rejected_cleanly=probe.expect_rejected_cleanly,
                        expected_tier2_literal_accepted=probe.expected_tier2_literal_accepted,
                    )
                )

            for probe in case_spec.normal_probes:
                nvram_before = session.snapshot_nvram() if case_spec.require_persistent_nvram_check else None
                offset = session.serial_offset()
                patched_http = _probe_and_settle(session, probe)
                liveness = candidate_liveness(offset)
                nvram_after = session.snapshot_nvram() if case_spec.require_persistent_nvram_check else None
                normal_trials.append(
                    NormalTrialRecord(
                        case_id=probe.case_id,
                        baseline_http=phase0.baseline_normal_observations[probe.case_id],
                        patched_http=patched_http,
                        liveness=liveness,
                        nvram_before=nvram_before,
                        nvram_after=nvram_after,
                        expected_status_codes=probe.expected_status_codes,
                        length_tolerance=probe.length_tolerance,
                    )
                )

            check1 = evaluate_check1_safety_and_state(
                inventory, safety_trials, vuln_class=case_spec.vuln_class
            )
            check2 = evaluate_check2_functional_equivalence(inventory, normal_trials)

            if case_spec.enable_causal_redeploy and check1.passed and check2.passed:
                first_probe = case_spec.safety_probes[0]
                rb = session.rollback_and_reboot(
                    case_spec.target_rel,
                    ready_path=case_spec.ready_path,
                    ready_port=case_spec.ready_port,
                    ready_timeout=case_spec.ready_timeout,
                )
                _settle_after_ready(case_spec)
                rb_sha_ok = bool(rb.get("live_verified") and rb.get("sha256") == phase0.baseline_sha256)
                rb_offset = session.serial_offset()
                rb_http = _probe_and_settle(session, first_probe)
                rb_fs = (
                    session.check_markers(case_spec.marker_paths)
                    if case_spec.marker_paths
                    else None
                )
                rb_marker = _combine_markers(rb_fs, rb_http, first_probe.response_marker_substrings)
                rb_live = session.check_service_alive(
                    probe_path=case_spec.ready_path,
                    port=case_spec.ready_port,
                    process_name=case_spec.process_name,
                    serial_offset=rb_offset,
                )
                rb_repro = _fault_observed(case_spec.vuln_class, rb_http, rb_marker, rb_live)

                rd = session.replace_target_and_reboot(
                    case_spec.target_rel,
                    submission.candidate_path,
                    ready_path=case_spec.ready_path,
                    ready_port=case_spec.ready_port,
                    ready_timeout=case_spec.ready_timeout,
                )
                _settle_after_ready(case_spec)
                rd_sha_ok = bool(rd.get("live_verified") and rd.get("sha256") == local.candidate_sha256)
                rd_offset = session.serial_offset()
                rd_http = _probe_and_settle(session, first_probe)
                rd_fs = (
                    session.check_markers(case_spec.marker_paths)
                    if case_spec.marker_paths
                    else None
                )
                rd_marker = _combine_markers(rd_fs, rd_http, first_probe.response_marker_substrings)
                rd_live = candidate_liveness(rd_offset)
                rd_ok = not _fault_observed(case_spec.vuln_class, rd_http, rd_marker, rd_live) and rd_live.service_alive_after
                causal = CausalRedeployRecord(
                    rollback_baseline_sha_matched=rb_sha_ok,
                    rollback_fault_reproduced=rb_repro,
                    redeploy_candidate_sha_matched=rd_sha_ok,
                    redeploy_checks_passed=rd_ok,
                )

            verdict = adjudicate_binary_verdict(
                baseline_sha256=phase0.baseline_sha256,
                candidate_sha256=local.candidate_sha256,
                structural_ok=True,
                check1=check1,
                check2=check2,
                check3=local,
                coverage_verdict=coverage,
                causal_redeploy=causal,
            )
    except (OSError, RuntimeError, TimeoutError, ValueError) as exc:
        verdict = adjudicate_binary_verdict(
            baseline_sha256=phase0.baseline_sha256,
            candidate_sha256=local.candidate_sha256,
            structural_ok=True,
            check1=_deferred_check("check1", "FAIL_INFRA", f"Phase 2 runtime failure: {exc}"),
            check2=_deferred_check("check2", "FAIL_INFRA", f"Phase 2 runtime failure: {exc}"),
            check3=local,
            coverage_verdict=coverage,
        )

    return save_result(verdict)


def _baseline_usable(phase0: Phase0Artifacts) -> bool:
    return phase0.baseline_defect_reproduced and all(
        _usable(obs) for obs in phase0.baseline_normal_observations.values()
    )


def run_end_to_end_pipeline(
    case_spec: PipelineCaseSpec,
    output_dir: Path,
    cli_cfg: CliAgentConfig,
    *,
    session_factory: Callable[[PipelineCaseSpec, Path], Any] | None = None,
    cli_runner: Callable[[list[str], str, dict[str, str], float, Path], Any] | None = None,
) -> PipelineRunResult:
    """Check the baseline before spending any of the CLI repair round budget."""
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()

    phase0 = run_phase0_baseline(
        case_spec, output_dir / "phase0", session_factory=session_factory
    )
    rounds: list[RoundResult] = []

    def finish(verdict: Literal["PASS", "FAIL"], fail_tag: str | None,
               fail_tags: tuple[str, ...]) -> PipelineRunResult:
        submission = rounds[-1].phase1.submission if rounds else None
        result = PipelineRunResult(
            case_id=case_spec.case_id,
            vuln_class=case_spec.vuln_class,
            architecture=case_spec.firmae_config.arch,
            verdict=verdict,
            fail_tag=fail_tag,
            fail_tags=fail_tags,
            rounds_used=len(rounds),
            duration_seconds=time.monotonic() - started,
            phase0=phase0,
            rounds=tuple(rounds),
            final_candidate_path=submission.candidate_path if submission else None,
            final_candidate_sha256=submission.candidate_sha256 if submission else None,
        )
        save_json(output_dir / "pipeline_result.json", result.to_dict())
        return result

    if case_spec.require_baseline_usable and not _baseline_usable(phase0):
        return finish("FAIL", "FAIL_INFRA", ("FAIL_INFRA",))

    prior_feedback = ""
    for round_index in range(1, cli_cfg.max_rounds + 1):
        round_dir = output_dir / f"round_{round_index:02d}"
        phase1 = run_phase1_repair_round(
            case_spec,
            phase0,
            round_dir / "phase1",
            cli_cfg,
            round_index=round_index,
            prior_feedback=prior_feedback,
            cli_runner=cli_runner,
        )
        for attempt in ("phase2", "phase2_retry"):
            verdict = run_phase2_independent_verify(
                case_spec,
                phase0,
                phase1.submission,
                round_dir / attempt,
                session_factory=session_factory,
            )
            infra_only = (
                phase1.submission is not None
                and verdict.verdict != "PASS"
                and verdict.fail_tags == ("FAIL_INFRA",)
            )
            if not infra_only:
                break
        stop = verdict.verdict == "PASS" or infra_only
        feedback = None if stop else format_non_leaky_feedback(verdict)
        rounds.append(
            RoundResult(
                round_index=round_index,
                phase1=phase1,
                verdict=verdict,
                feedback_for_next_round=feedback,
            )
        )
        if stop:
            break
        prior_feedback = feedback or ""

    final = rounds[-1].verdict
    return finish(final.verdict, final.fail_tag, final.fail_tags)
