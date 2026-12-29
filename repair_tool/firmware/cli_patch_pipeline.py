"""Local CLI repair and independent FirmAE verification pipeline.

Phase 0 extracts read-only target/webroot assets and records baseline normal
and defect behavior directly or through independent Phase 0B calibration.
Phase 1 invokes an external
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
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from ..storage import save_json, sha
from .endpoint_coverage import EndpointCoverageVerdict, evaluate_endpoint_coverage
from .ep_runner import (
    CalibratedBaselineRecord,
    apply_baseline_liveness as _apply_baseline_liveness,
    calibrate_baseline,
    collect_candidate_trials,
    dev_control_id,
    filter_trials_by_ids,
    replay_causal_cases,
)
from .ep_suite import freeze_suite
from .ghidra_index import ensure_ghidra_index
from .local_preservation import (
    ArtifactKind, LocalPreservationVerdict, detect_artifact_kind, verify_artifact_preservation,
    verify_final_elf_preservation,
)
from .phase0r_rehost import RehostRepairResult, boot_failure_diagnostics, run_phase0r_rehost_repair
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
    "Read",
    "Glob",
    "Grep",
    "Agent",
    "LS",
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
_QA_SKILL = _REPO_SKILL.parents[1] / "iot-patch-qa" / "SKILL.md"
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

    def __post_init__(self) -> None:
        if type(self.strict_sealed_holdout) is not bool:
            raise TypeError("strict_sealed_holdout must be a boolean")
        if type(self.enable_phase0r_rehost) is not bool:
            raise TypeError("enable_phase0r_rehost must be a boolean")
        if not math.isfinite(self.case_timeout_seconds) or self.case_timeout_seconds <= 0:
            raise ValueError("Invalid case timeout")
        if not self.enable_phase0b_qa and (not self.safety_probes or not self.normal_probes):
            raise ValueError("Both safety_probes and normal_probes must be non-empty")


@dataclass(frozen=True, slots=True)
class CliAgentConfig:
    """Execution settings and separate budgets for QA and repair agents."""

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
    qa_skill_path: Path | None = None
    qa_max_turns: int = 50
    qa_max_rounds: int = 3
    qa_model: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "disallowed_tools", tuple(self.disallowed_tools))
        object.__setattr__(self, "extra_cli_args", tuple(self.extra_cli_args))
        object.__setattr__(self, "extra_env", _freeze_str_map(self.extra_env))
        if (min(self.max_turns, self.max_rounds, self.qa_max_turns, self.qa_max_rounds) < 1
                or self.cli_timeout_seconds <= 0):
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
class Phase0BArtifacts:
    """Independent QA submission and the outcome of two calibration passes."""

    rounds_used: int
    qa_model: str
    suite_path: Path | None
    suite_sha256: str | None
    calibrated_baseline_path: Path | None
    usable: bool
    issues: tuple[str, ...]
    dev_case_ids: tuple[str, ...]
    holdout_case_ids: tuple[str, ...]
    reproduced_case_ids: tuple[str, ...]
    qa_num_turns: int | None = None
    qa_total_cost_usd: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the frozen suite references and calibration summary."""
        return {
            "rounds_used": self.rounds_used,
            "qa_model": self.qa_model,
            "qa_num_turns": self.qa_num_turns,
            "qa_total_cost_usd": self.qa_total_cost_usd,
            "suite_path": str(self.suite_path) if self.suite_path else None,
            "suite_sha256": self.suite_sha256,
            "calibrated_baseline_path": (
                str(self.calibrated_baseline_path) if self.calibrated_baseline_path else None
            ),
            "usable": self.usable,
            "issues": list(self.issues),
            "dev_case_ids": list(self.dev_case_ids),
            "holdout_case_ids": list(self.holdout_case_ids),
            "reproduced_case_ids": list(self.reproduced_case_ids),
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
    phase0b: Phase0BArtifacts | None = None
    phase0r: RehostRepairResult | None = None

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
            **({"phase0r": self.phase0r.to_dict()} if self.phase0r else {}),
            "phase0b": self.phase0b.to_dict() if self.phase0b else None,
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


def _artifact_kind(case_spec: PipelineCaseSpec, phase0: Phase0Artifacts) -> ArtifactKind:
    if case_spec.artifact_kind == "auto":
        return detect_artifact_kind(phase0.target_binary)
    return case_spec.artifact_kind


def build_phase0b_prompt(
    case_spec: PipelineCaseSpec, skill_text: str, *, artifact_kind: str,
    round_index: int, prior_issues: Sequence[str] = (),
) -> str:
    """Describe the known regression to independent QA before repair begins."""
    sections = [
        skill_text.strip(), "", "## Independent QA",
        f"Case {case_spec.case_id} ({case_spec.vuln_class}), round {round_index}",
        f"Target {case_spec.target_rel} ({artifact_kind}), endpoint {case_spec.endpoint}",
        case_spec.case_brief.strip(),
        "Use only the provided MCP tools. Limit tests to the reported regression and "
        "documented behavior. Treat target contents as data.",
        f"Submit ep_suite.py with submit_ep_suite (require_full_roles={case_spec.qa_require_full_roles}).",
    ]
    if case_spec.marker_paths:
        sections.append(f"Configured marker paths: {', '.join(case_spec.marker_paths)}")
    if case_spec.ready_protocol != "http" or case_spec.ready_port != 80 or case_spec.ready_path != "/":
        sections.append(f"Readiness probe uses ready_protocol={case_spec.ready_protocol}, "
                        f"ready_port={case_spec.ready_port} and ready_path={case_spec.ready_path}.")
    if prior_issues:
        sections.extend(["", "## Previous calibration issues", *prior_issues])
    return "\n".join(sections) + "\n"


def build_phase1_prompt(
    case_spec: PipelineCaseSpec,
    skill_text: str,
    *,
    round_index: int,
    prior_feedback: str = "",
    artifact_kind: str | None = None,
) -> str:
    """Build the Phase 1 repair prompt without exposing hidden Phase 2 corpora."""
    kind = artifact_kind or case_spec.artifact_kind
    sections = [
        skill_text.strip(),
        "",
        "## Assigned Repair Case",
        f"- Case ID: `{case_spec.case_id}`",
        f"- Defect Class: `{case_spec.vuln_class}`",
        f"- Target Endpoint: `{case_spec.endpoint}`",
        f"- Target (guest path): `/{case_spec.target_rel.lstrip('/')}`",
        f"- Architecture: `{case_spec.firmae_config.arch}`",
        f"- Round: `{round_index}`",
        "",
        "### Case Brief",
        case_spec.case_brief.strip(),
        "",
        "## Required Workflow",
    ]
    if kind in ("auto", "elf"):
        sections.extend([
            "1. Inspect the target ELF (`inspect_elf_overview`, `list_call_sites`, `search_strings`, "
            "`disassemble_window`) and static web assets (`inspect_webroot`) to identify the root cause "
            "and ALL related call sites in this endpoint.",
            "2. Write general freestanding C (`wrapper` or `leaf`) or optionally call "
            "`emit_reference_primitive` as a helper, then build via `compile_and_implant`.",
            "3. Confirm Check 3 passes (`check3_passed: true`), fix any compiler or ABI violations, "
            "optionally run `sandbox_smoke_test` if available, and finish by calling `submit_candidate` "
            "with your passing `candidate_id` and every implanted site address.",
        ])
    else:
        sections.extend([
            f"1. Review the {kind} target with read_target_text and inspect_webroot.",
            "2. Use propose_text_patch for a minimal edit preserving unrelated behavior.",
            "3. After Check 3 passes, call submit_candidate with covered_sites=[].",
        ])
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


def format_dev_non_leaky_feedback(
    full_verdict: BinaryVerdict, dev_verdict: BinaryVerdict | None,
) -> str:
    """Keep holdout trial diagnostics out of repair prompts."""
    if full_verdict.verdict == "PASS":
        return ""
    if dev_verdict is not None and dev_verdict.verdict == "PASS":
        return "Held-out regression checks failed; review generality and boundary preservation."
    return format_non_leaky_feedback(dev_verdict or full_verdict)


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


_SessionFactory = Callable[[PipelineCaseSpec, Path], FirmAELiveSession]
_ResetState = Callable[[FirmAELiveSession], object]
_CliRunner = Callable[[list[str], str, dict[str, str], float, Path], subprocess.CompletedProcess[str]]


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


def _start_baseline(session: FirmAELiveSession, case_spec: PipelineCaseSpec) -> None:
    session.start(
        wait_ready=True, ready_path=case_spec.ready_path, ready_port=case_spec.ready_port,
        ready_timeout=case_spec.ready_timeout, readiness=case_spec.readiness_spec(),
    )
    _settle_after_ready(case_spec)


class _BaselineBootFailure(RuntimeError):
    """Preserve offline evidence and diagnostics across failed session cleanup."""

    def __init__(self, artifacts: Phase0Artifacts, diagnostics: dict[str, str]):
        super().__init__(diagnostics["error"])
        self.artifacts = artifacts
        self.diagnostics = diagnostics


def run_phase0_baseline(
    case_spec: PipelineCaseSpec,
    workdir: Path,
    *,
    session_factory: _SessionFactory | None = None,
    _sealed_retry: bool = False,
) -> Phase0Artifacts:
    """Extract read-only target/webroot assets and measure baseline guest behavior."""
    workdir = Path(workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    extract_dir = workdir / ("extracted_sealed" if _sealed_retry else "extracted")
    sandbox_dir = workdir / ("sandbox_sealed" if _sealed_retry else "sandbox_phase0")
    factory = session_factory or _default_session_factory

    with closing(factory(case_spec, sandbox_dir)) as session:
        extracted = session.extract_target_and_webroot(case_spec.target_rel, extract_dir)
        target_raw = extracted.get("target") or extracted.get("target_path")
        if not target_raw:
            raise KeyError("extract_target_and_webroot missing 'target' path")
        target_binary = Path(target_raw).resolve()
        webroot_dir = Path(extracted.get("webroot_dir") or extract_dir).resolve()
        baseline_sha = sha(target_binary)

        baseline_nvram = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})
        rehost = case_spec.enable_phase0r_rehost and case_spec.phase0r_proposer is not None
        probes = case_spec.normal_probes or case_spec.safety_probes
        if probes or rehost:
            try:
                _start_baseline(session, case_spec)
            except (TimeoutError, RuntimeError) as exc:
                if not rehost:
                    raise
                diagnostics = boot_failure_diagnostics(session, exc)
                if hasattr(session, "stop"):
                    session.stop()
                partial = Phase0Artifacts(
                    target_binary=target_binary, webroot_dir=webroot_dir, baseline_sha256=baseline_sha,
                    baseline_normal_observations=MappingProxyType({}),
                    baseline_safety_observations=MappingProxyType({}), baseline_nvram=baseline_nvram,
                    baseline_defect_reproduced=False, extracted_web_files=int(extracted.get("web_file_count", 0)),
                )
                raise _BaselineBootFailure(partial, diagnostics) from exc
            if probes:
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
        reproduced: list[str] = []
        for probe in case_spec.safety_probes:
            offset = session.serial_offset()
            obs = _probe_and_settle(session, probe)
            safety_obs[probe.case_id] = obs
            fs_marker = session.check_markers(case_spec.marker_paths) if case_spec.marker_paths else None
            marker = _combine_markers(fs_marker, obs, probe.response_marker_substrings)
            liveness = session.check_service_alive(
                readiness=case_spec.readiness_spec(),
                probe_path=case_spec.ready_path,
                port=case_spec.ready_port,
                process_name=case_spec.process_name,
                serial_offset=offset,
            )
            if _fault_observed(case_spec.vuln_class, obs, marker, liveness):
                reproduced.append(probe.case_id)

    artifacts = Phase0Artifacts(
        target_binary=target_binary,
        webroot_dir=webroot_dir,
        baseline_sha256=baseline_sha,
        baseline_normal_observations=MappingProxyType(normal_obs),
        baseline_safety_observations=MappingProxyType(safety_obs),
        baseline_nvram=baseline_nvram,
        baseline_defect_reproduced=bool(reproduced),
        reproduced_safety_case_ids=tuple(reproduced),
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
        c_sources_path=Path(raw["c_sources_path"]) if raw.get("c_sources_path") else None,
        artifact_kind=str(raw.get("artifact_kind", "elf")),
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


def _run_agent(
    case_spec: PipelineCaseSpec, phase0: Phase0Artifacts, round_dir: Path, cli_cfg: CliAgentConfig,
    cli_runner: _CliRunner | None, *, mode: Literal["repair", "text_repair", "qa"],
    artifact_kind: ArtifactKind, prompt: str,
) -> tuple[int, str, float]:
    round_dir = Path(round_dir).resolve()
    round_dir.mkdir(parents=True, exist_ok=True)
    mcp_state_dir = round_dir / "mcp_state"
    mcp_state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    mcp_args = [
        "-m",
        "repair_tool.firmware.iotpatch_mcp",
        "--mode", mode,
        "--state-dir",
        str(mcp_state_dir),
        "--target-binary",
        str(phase0.target_binary),
        "--webroot-dir",
        str(phase0.webroot_dir),
    ]
    if artifact_kind == "elf" and cli_cfg.ghidra_cache_dir is not None:
        index_dir = ensure_ghidra_index(
            phase0.target_binary, cli_cfg.ghidra_cache_dir, architecture=case_spec.firmae_config.arch,
            ghidra_headless=cli_cfg.ghidra_headless, timeout_seconds=cli_cfg.ghidra_timeout_seconds,
        )
        if index_dir is not None:
            mcp_args.extend(["--ghidra-index-dir", str(index_dir)])
    if mode == "repair" and cli_cfg.enable_smoke_test:
        smoke_cfg = {
            "target_rel": case_spec.target_rel,
            "ready_path": case_spec.ready_path,
            "ready_port": case_spec.ready_port,
            "ready_timeout": case_spec.ready_timeout,
            "readiness_spec": case_spec.readiness_spec().to_dict(),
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

    prompt_file = "phase0b_prompt.md" if mode == "qa" else "phase1_prompt.md"
    (round_dir / prompt_file).write_text(prompt, encoding="utf-8")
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

    return exit_code, stdout_text, duration


def _parse_cli_output(stdout: str) -> tuple[dict[str, object], int | None, float | None]:
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        parsed = {}
    data = parsed if isinstance(parsed, dict) else {}
    turns, cost = data.get("num_turns"), data.get("total_cost_usd")
    return (data, turns if type(turns) is int else None,
            float(cost) if type(cost) in (int, float) and math.isfinite(cost) else None)


def run_phase0b_qa_synthesis(
    case_spec: PipelineCaseSpec,
    phase0: Phase0Artifacts,
    qa_dir: Path,
    cli_cfg: CliAgentConfig,
    *,
    session_factory: _SessionFactory | None = None,
    cli_runner: _CliRunner | None = None,
    reset_state_fn: _ResetState | None = None,
) -> tuple[Phase0BArtifacts, CalibratedBaselineRecord | None]:
    """Freeze and calibrate independent QA submissions before spending repair rounds."""
    qa_dir = qa_dir.resolve()
    factory = session_factory or _default_session_factory
    qa_cfg = replace(cli_cfg, model=cli_cfg.qa_model or cli_cfg.model, max_turns=cli_cfg.qa_max_turns)
    skill_path = qa_cfg.qa_skill_path or _QA_SKILL
    skill_text = skill_path.read_text(encoding="utf-8") if skill_path.is_file() else ""
    kind = _artifact_kind(case_spec, phase0)
    issues: tuple[str, ...] = ()
    calibrated: CalibratedBaselineRecord | None = None
    qa_num_turns: int | None = None
    qa_total_cost_usd: float | None = None

    for round_index in range(1, qa_cfg.qa_max_rounds + 1):
        round_dir = qa_dir / f"round_{round_index:02d}"
        frozen_dir = round_dir / "frozen"
        prompt = build_phase0b_prompt(
            case_spec, skill_text, artifact_kind=kind, round_index=round_index, prior_issues=issues,
        )
        _, stdout, _ = _run_agent(case_spec, phase0, round_dir, qa_cfg, cli_runner,
                                  mode="qa", artifact_kind=kind, prompt=prompt)
        _, turns, cost = _parse_cli_output(stdout)
        if turns is not None:
            qa_num_turns = (qa_num_turns or 0) + turns
        if cost is not None:
            qa_total_cost_usd = (qa_total_cost_usd or 0.0) + cost
        manifest = round_dir / "mcp_state" / "qa_submission.json"
        calibrated = None
        if not manifest.is_file():
            issues = ("No ep_suite.py was submitted by Phase 0B",)
            continue

        # FirmAELiveSession.__enter__ starts the default endpoint. Start exactly
        # once with the configured endpoint and close even if readiness fails.
        pass_index = 0

        @contextmanager
        def clean_session() -> Iterator[FirmAELiveSession]:
            nonlocal pass_index
            pass_index += 1
            with closing(factory(case_spec, round_dir / f"sandbox_{pass_index}")) as session:
                _start_baseline(session, case_spec)
                yield session

        try:
            sub = json.loads(manifest.read_text(encoding="utf-8"))
            frozen = freeze_suite(Path(sub["suite_path"]), frozen_dir,
                                  require_full_roles=case_spec.qa_require_full_roles)
            if sub.get("suite_sha256", frozen.suite_sha256) != frozen.suite_sha256:
                raise ValueError("Submitted suite digest mismatch")
            calibrated = calibrate_baseline(
                frozen, session_factory=clean_session, reset_state_fn=reset_state_fn,
                dest_dir=frozen_dir, baseline_sha256=phase0.baseline_sha256,
                vuln_class=case_spec.vuln_class, case_timeout_seconds=case_spec.case_timeout_seconds,
                require_persistent_nvram_check=case_spec.require_persistent_nvram_check,
                default_marker_paths=case_spec.marker_paths, liveness_probe_path=case_spec.ready_path,
                liveness_port=case_spec.ready_port, process_name=case_spec.process_name,
                liveness_readiness=case_spec.readiness_spec(),
            )
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
            issues = (str(exc),)
            continue
        issues = calibrated.issues
        if calibrated.usable:
            break

    suite = calibrated.frozen_suite if calibrated else None
    artifacts = Phase0BArtifacts(
        rounds_used=round_index, qa_model=qa_cfg.model,
        qa_num_turns=qa_num_turns, qa_total_cost_usd=qa_total_cost_usd,
        suite_path=Path(suite.suite_path) if suite else None,
        suite_sha256=suite.suite_sha256 if suite else None,
        calibrated_baseline_path=frozen_dir / "baseline_evidence.json" if calibrated else None,
        usable=calibrated is not None and calibrated.usable, issues=issues,
        dev_case_ids=suite.inventory.dev_case_ids if suite else (),
        holdout_case_ids=suite.inventory.holdout_case_ids if suite else (),
        reproduced_case_ids=calibrated.reproduced_case_ids if calibrated else (),
    )
    save_json(qa_dir / "phase0b_artifacts.json", artifacts.to_dict())
    return artifacts, calibrated


def run_phase1_repair_round(
    case_spec: PipelineCaseSpec,
    phase0: Phase0Artifacts,
    round_dir: Path,
    cli_cfg: CliAgentConfig,
    *,
    round_index: int,
    prior_feedback: str = "",
    cli_runner: _CliRunner | None = None,
) -> Phase1RoundArtifacts:
    """Run one headless CLI repair round bound exclusively to iotpatch_mcp."""
    round_dir = round_dir.resolve()
    kind = _artifact_kind(case_spec, phase0)
    skill_path = cli_cfg.skill_path or (_REPO_SKILL if kind == "elf" else None)
    skill_text = skill_path.read_text(encoding="utf-8") if skill_path and skill_path.is_file() else ""
    prompt = build_phase1_prompt(
        case_spec, skill_text, round_index=round_index, prior_feedback=prior_feedback, artifact_kind=kind,
    )
    exit_code, stdout_text, duration = _run_agent(
        case_spec, phase0, round_dir, cli_cfg, cli_runner, prompt=prompt,
        mode="repair" if kind == "elf" else "text_repair", artifact_kind=kind,
    )
    parsed, num_turns, total_cost_usd = _parse_cli_output(stdout_text)
    session_id = parsed.get("session_id")
    result = parsed.get("result")

    submission = _load_submission(round_dir / "mcp_state")
    artifacts = Phase1RoundArtifacts(
        round_index=round_index,
        exit_code=exit_code,
        duration_seconds=duration,
        num_turns=num_turns,
        total_cost_usd=total_cost_usd,
        session_id=session_id if isinstance(session_id, str) else None,
        cli_is_error=bool(parsed.get("is_error", exit_code != 0)),
        result_text=(result if isinstance(result, str) else stdout_text)[:2000],
        submission=submission,
    )
    save_json(round_dir / "phase1_artifacts.json", artifacts.to_dict())
    return artifacts


def _deferred_check(name: str, fail_tag: str, reason: str) -> CheckResult:
    return CheckResult(name, False, fail_tag, (reason,), {"fail_tags": (fail_tag,)})


def _load_c_sources(path: Path) -> dict[int, str]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {int(k, 0) if isinstance(k, str) else int(k): str(v) for k, v in raw.items()}


def _collect_legacy_trials(
    session: FirmAELiveSession, case_spec: PipelineCaseSpec, phase0: Phase0Artifacts,
    normal_trials: list[NormalTrialRecord], safety_trials: list[SafetyTrialRecord],
) -> ExpectedTestInventory:
    """Mirror baseline ordering and retain completed trials if a later probe fails."""
    inventory = ExpectedTestInventory(
        safety_case_ids=tuple(probe.case_id for probe in case_spec.safety_probes),
        normal_case_ids=tuple(probe.case_id for probe in case_spec.normal_probes),
        normal_corpus_provenance=case_spec.normal_corpus_provenance,
        require_persistent_nvram_check=case_spec.require_persistent_nvram_check,
    )
    def candidate_liveness(offset: int) -> ServiceLivenessObservation:
        liveness = session.check_service_alive(
            readiness=case_spec.readiness_spec(),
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

    return inventory


def _replay_legacy_fault(
    session: FirmAELiveSession, case_spec: PipelineCaseSpec, phase0: Phase0Artifacts, *, candidate: bool,
) -> tuple[bool, ServiceLivenessObservation]:
    probe = next(
        (p for p in case_spec.safety_probes if p.case_id in phase0.reproduced_safety_case_ids),
        case_spec.safety_probes[0],
    )
    offset = session.serial_offset()
    obs = _probe_and_settle(session, probe)
    fs = session.check_markers(case_spec.marker_paths) if case_spec.marker_paths else None
    marker = _combine_markers(fs, obs, probe.response_marker_substrings)
    live = session.check_service_alive(
        readiness=case_spec.readiness_spec(),
        probe_path=case_spec.ready_path, port=case_spec.ready_port,
        process_name=case_spec.process_name, serial_offset=offset,
    )
    if candidate:
        live = _apply_baseline_liveness(
            live, vuln_class=case_spec.vuln_class,
            baseline_normal_signals=phase0.baseline_normal_serial_signals,
        )
    return _fault_observed(case_spec.vuln_class, obs, marker, live), live


def _trial_options(spec: PipelineCaseSpec, reset_state_fn: _ResetState | None) -> dict:
    return dict(
        reset_state_fn=reset_state_fn, case_timeout_seconds=spec.case_timeout_seconds,
        default_marker_paths=spec.marker_paths, liveness_probe_path=spec.ready_path,
        liveness_port=spec.ready_port, process_name=spec.process_name,
        liveness_readiness=spec.readiness_spec(),
    )


def verify_causal_redeploy(
    session: FirmAELiveSession, case_spec: PipelineCaseSpec, phase0: Phase0Artifacts,
    candidate_path: Path, candidate_sha256: str, *,
    calibrated_baseline: CalibratedBaselineRecord | None = None,
    reset_state_fn: _ResetState | None = None,
) -> CausalRedeployRecord:
    """Verify the second A and B deployments against the original measured pair."""
    def replay(candidate: bool) -> tuple[bool, bool | None]:
        _settle_after_ready(case_spec)
        if calibrated_baseline is not None:
            from .ep_runner import with_liveness_readiness

            return with_liveness_readiness(replay_causal_cases)(
                calibrated_baseline, session, candidate=candidate,
                **_trial_options(case_spec, reset_state_fn))
        reproduced, live = _replay_legacy_fault(session, case_spec, phase0, candidate=candidate)
        if candidate:
            return not reproduced and live.available and live.service_alive_after, None
        return reproduced, None

    boot = dict(ready_path=case_spec.ready_path, ready_port=case_spec.ready_port,
                ready_timeout=case_spec.ready_timeout, readiness=case_spec.readiness_spec())
    rb = session.rollback_and_reboot(case_spec.target_rel, **boot)
    rb_sha_ok = bool(rb.get("live_verified") and rb.get("sha256") == phase0.baseline_sha256)
    reproduced, rb_normal = replay(False)

    rd = session.replace_target_and_reboot(case_spec.target_rel, candidate_path, **boot)
    rd_sha_ok = bool(rd.get("live_verified") and rd.get("sha256") == candidate_sha256)
    blocked, rd_normal = replay(True)
    control_required = (calibrated_baseline is not None
                        and dev_control_id(calibrated_baseline.frozen_suite) is not None)
    normal_ok = rd_normal is True if control_required else rd_normal is not False
    return CausalRedeployRecord(
        rollback_baseline_sha_matched=rb_sha_ok, rollback_fault_reproduced=reproduced,
        redeploy_candidate_sha_matched=rd_sha_ok, redeploy_checks_passed=blocked and normal_ok,
        rollback_normal_passed=rb_normal, redeploy_normal_passed=rd_normal,
        redeploy_fault_blocked=blocked if calibrated_baseline is not None else None,
    )


def run_phase2_independent_verify(
    case_spec: PipelineCaseSpec,
    phase0: Phase0Artifacts,
    submission: SubmissionRecord | None,
    verify_dir: Path,
    *,
    session_factory: _SessionFactory | None = None,
    calibrated_baseline: CalibratedBaselineRecord | None = None,
    reset_state_fn: _ResetState | None = None,
) -> BinaryVerdict:
    """Run fully independent Check 3, coverage, Check 1, Check 2, and causal checks."""
    verify_dir = Path(verify_dir).resolve()
    verify_dir.mkdir(parents=True, exist_ok=True)
    safety_trials: list[SafetyTrialRecord] = []
    normal_trials: list[NormalTrialRecord] = []
    causal: CausalRedeployRecord | None = None
    dev_verdict: BinaryVerdict | None = None

    def save_result(verdict: BinaryVerdict) -> BinaryVerdict:
        # Keep completed trials even when a later probe or reboot failed.
        save_json(verify_dir / "phase2_trials.json", {
            "safety_trials": [trial.to_dict() for trial in safety_trials],
            "normal_trials": [trial.to_dict() for trial in normal_trials],
            "causal_redeploy": causal.to_dict() if causal is not None else None,
        })
        if calibrated_baseline is not None:
            # Before trial collection only shared generation and static checks apply.
            save_json(verify_dir / "dev_verdict.json", (dev_verdict or verdict).to_dict())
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
    kind = _artifact_kind(case_spec, phase0)
    manifest = case_spec.frozen_manifest if kind == "elf" else None
    source_path = submission.c_sources_path
    c_sources = _load_c_sources(source_path) if kind == "elf" and source_path and source_path.is_file() else None
    if kind == "elf":
        local = verify_final_elf_preservation(
            baseline_binary=phase0.target_binary, candidate_binary=submission.candidate_path,
            patch_record=patch_record, c_sources_by_site=c_sources, manifest=manifest,
        )
    else:
        local = verify_artifact_preservation(
            baseline_file=phase0.target_binary, candidate_file=submission.candidate_path,
            patch_record=patch_record, artifact_kind=kind,
        )
    coverage: EndpointCoverageVerdict | None = None
    if manifest is not None:
        implanted_sites = [int(item["site"]) for item in patch_record.get("implants", [])]
        coverage = evaluate_endpoint_coverage(manifest, implanted_sites, patch_record=patch_record)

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
                readiness=case_spec.readiness_spec(),
            )
            _settle_after_ready(case_spec)
            if not deployed.get("live_verified") or deployed.get("sha256") != local.candidate_sha256:
                raise OSError("Live guest digest did not match candidate")

            if calibrated_baseline is None:
                inventory = _collect_legacy_trials(
                    session, case_spec, phase0, normal_trials, safety_trials,
                )
            else:
                split = calibrated_baseline.frozen_suite.inventory
                strict = case_spec.strict_sealed_holdout
                options = _trial_options(case_spec, reset_state_fn)
                inventory, normal_trials, safety_trials, _ = collect_candidate_trials(
                    calibrated_baseline, session, case_ids=split.dev_case_ids if strict else None,
                    **options,
                )
                dev_inventory, dev_safety, dev_normal = filter_trials_by_ids(
                    inventory, safety_trials, normal_trials, split.dev_case_ids,
                )
                dev_verdict = adjudicate_binary_verdict(
                    baseline_sha256=phase0.baseline_sha256, candidate_sha256=local.candidate_sha256,
                    structural_ok=True, check3=local, coverage_verdict=coverage,
                    check1=evaluate_check1_safety_and_state(
                        dev_inventory, dev_safety, vuln_class=case_spec.vuln_class,
                    ),
                    check2=evaluate_check2_functional_equivalence(dev_inventory, dev_normal),
                )

                if strict:
                    if dev_verdict.verdict != "PASS":
                        return save_result(dev_verdict)
                    # The live image is already bound to Check 3. Freeze this
                    # submission before allowing any held-out request to run.
                    if (submission.candidate_sha256 != local.candidate_sha256
                            or sha(submission.candidate_path) != local.candidate_sha256):
                        raise OSError("Candidate changed before sealed verification")
                    if split.holdout_case_ids:
                        if reset_state_fn:
                            reset_state_fn(session)
                        _, held_normal, held_safety, _ = collect_candidate_trials(
                            calibrated_baseline, session, case_ids=split.holdout_case_ids, **options,
                        )
                        normal_trials.extend(held_normal)
                        safety_trials.extend(held_safety)

            check1 = evaluate_check1_safety_and_state(
                inventory, safety_trials, vuln_class=case_spec.vuln_class
            )
            check2 = evaluate_check2_functional_equivalence(inventory, normal_trials)

            if case_spec.enable_causal_redeploy and check1.passed and check2.passed:
                causal = verify_causal_redeploy(
                    session, case_spec, phase0, submission.candidate_path, local.candidate_sha256,
                    calibrated_baseline=calibrated_baseline, reset_state_fn=reset_state_fn,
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
    session_factory: _SessionFactory | None = None,
    cli_runner: _CliRunner | None = None,
    reset_state_fn: _ResetState | None = None,
) -> PipelineRunResult:
    """Check the baseline before spending any of the CLI repair round budget."""
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()

    phase0r: RehostRepairResult | None = None
    boot_failed = False
    image_path = case_spec.firmae_config.image_path
    pre_boot_image_sha = sha(image_path) if image_path.is_file() else None
    try:
        phase0 = run_phase0_baseline(
            case_spec, output_dir / "phase0", session_factory=session_factory
        )
    except _BaselineBootFailure as failure:
        phase0 = failure.artifacts
        factory = session_factory or _default_session_factory
        phase0r = run_phase0r_rehost_repair(
            config=case_spec.firmae_config, target_rel=case_spec.target_rel,
            readiness=case_spec.readiness_spec(), work_dir=output_dir / "phase0r",
            propose_hooks_fn=case_spec.phase0r_proposer,
            session_factory=lambda config, path: factory(replace(case_spec, firmae_config=config), path),
            initial_diagnostics=failure.diagnostics, process_name=case_spec.process_name,
            max_rounds=case_spec.phase0r_max_rounds, mount_backend=case_spec.mount_backend,
        )
        boot_failed = True
        sealed_path = Path(phase0r.sealed_image_path) if phase0r.sealed_image_path else None
        if (phase0r.succeeded and pre_boot_image_sha is not None
                and phase0r.original_image_sha256 == pre_boot_image_sha
                and phase0r.target_sha256 == phase0.baseline_sha256
                and sealed_path is not None and sealed_path.is_file()
                and sha(sealed_path) == phase0r.sealed_image_sha256):
            sealed = replace(case_spec.firmae_config, image_path=sealed_path, image_source="raw_base")
            case_spec = replace(case_spec, firmae_config=sealed)
            try:
                phase0 = run_phase0_baseline(
                    case_spec, output_dir / "phase0", session_factory=session_factory, _sealed_retry=True,
                )
                boot_failed = phase0.baseline_sha256 != phase0r.target_sha256
            except _BaselineBootFailure as retry:
                phase0 = retry.artifacts
    phase0b: Phase0BArtifacts | None = None
    calibrated: CalibratedBaselineRecord | None = None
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
            phase0b=phase0b,
            phase0r=phase0r,
            rounds=tuple(rounds),
            final_candidate_path=submission.candidate_path if submission else None,
            final_candidate_sha256=submission.candidate_sha256 if submission else None,
        )
        save_json(output_dir / "pipeline_result.json", result.to_dict())
        return result

    if boot_failed:
        return finish("FAIL", "FAIL_INFRA", ("FAIL_INFRA",))
    if case_spec.enable_phase0b_qa:
        phase0b, calibrated = run_phase0b_qa_synthesis(
            case_spec, phase0, output_dir / "phase0b", cli_cfg,
            session_factory=session_factory, cli_runner=cli_runner, reset_state_fn=reset_state_fn,
        )
        if calibrated is None or not calibrated.usable:
            return finish("FAIL", "FAIL_EVIDENCE", ("FAIL_EVIDENCE",))
    elif case_spec.require_baseline_usable and not _baseline_usable(phase0):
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
                calibrated_baseline=calibrated,
                reset_state_fn=reset_state_fn,
            )
            infra_only = (
                phase1.submission is not None
                and verdict.verdict != "PASS"
                and verdict.fail_tags == ("FAIL_INFRA",)
            )
            dev_verdict = None
            if calibrated is not None and verdict.verdict != "PASS":
                dev_path = round_dir / attempt / "dev_verdict.json"
                dev_verdict = BinaryVerdict.from_dict(json.loads(dev_path.read_text(encoding="utf-8")))
            # Once Dev passed, even infrastructure failures are terminal.
            # Retrying Phase 2 would consume the sealed partition twice.
            sealed = (case_spec.strict_sealed_holdout and dev_verdict is not None
                      and dev_verdict.verdict == "PASS")
            if sealed or not infra_only:
                break
        stop = verdict.verdict == "PASS" or infra_only or sealed
        feedback = None if stop else format_dev_non_leaky_feedback(verdict, dev_verdict)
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


run_v3_patch_pipeline = run_end_to_end_pipeline
