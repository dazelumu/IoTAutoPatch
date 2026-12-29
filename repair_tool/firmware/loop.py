"""Firmware repair pipeline orchestration.

FirmwareWorkflow drives the full closed loop:
  prepare      - snapshot inputs, start the rehosted session under the
                 session lock, capture the baseline target bytes
  poc-analysis - model reads the PoC source, emits a declarative plan
  reproduce    - the plan executes through the session channel; fault
                 attribution (fatal signal, pid/sha match) confirms it
  localize     - the model investigates via bounded neutral ELF queries and
                 registers the exact code site it independently selects
  generate-tests - model emits declarative tests; the baseline oracle must
                 confirm every declared expectation on the original
  repair-rounds - model proposes edits anchored in evidence; the implant
                 stage cross-compiles and patches; deployment + verification
                 decide; failures roll back and feed back
  finalize     - redeploy re-verification, report (json/html), patch record

Every model output passes a deterministic validator; the software alone
talks to the session and decides.
"""
from __future__ import annotations

import hashlib
import inspect
import copy
from contextlib import ExitStack, contextmanager
from functools import partial
import json
import os
import re
import shutil
import tempfile
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

from .. import __version__
from ..arch.registry import AnalysisView as ElfAnalysis
from ..arch.registry import architecture_backend
from ..config import RepairError, model_secret, public_config
from ..model import ModelClient, redact_data
from ..storage import save_json, sha
from .evidence import (EvidenceLedger, localization_view,
                       register_controller_code_site, register_runtime_exits,
                       FATAL_COPY_CALLEE_NAMES)
from .authorization import (authorized_transaction_actions, capacity_guard_documents,
                            input_boundary_documents,
                            minimal_transaction_covers,
                            select_transaction_cover, transaction_action,
                            validate_capacity_guard_proposal,
                            validate_inplace_normalization_proposal)
from .capacity import (capacity_marker_audit, mapping_for_pointer,
                       wrapper_source_memory_writes)
from .manifest import (ROOTFS_MANIFEST_EXCLUDES, canonical_json_sha256,
                       firmware_manifest_files, rootfs_manifest,
                       rootfs_manifest_changes, safe_manifest_relative,
                       verify_manifest_file_hashes)
from .reporting import render_html as _render_html, software_lineage
from .session.filesystem import (remove_session_tree as _remove_session_tree,
                                 unlink_session_alias,
                                 unix_socket_supported as _unix_socket_supported)
from .trigger import query_address
from .deployment import append_deployment_audit, verify_replacement
from .http_multi_step import execute_steps
from .implant import build_candidate
from .profiles.generic_daemon import resolve_fault_debug_settings
from .plan import plan_prompt, transport_note, validate_plan
from .property_probe import classify_graph_property_probes
from .propose import proposal_prompt, validate_proposal
from .repair_graph import build_repair_graph
from .repair_analogy import retrieve_repair_analogies
from .repair_templates import compile_input_boundary_normalizer
from .repair_templates import compile_multi_site_transaction
from .repair_plan import validate_proposal_plan_binding, validate_repair_plan
from .repair_strategies import build_repair_strategy_ledger
from .protocol import (HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                       HTTP_ASCII_GET_HEAD_PORT80,
                       HTTP_ASCII_HNAP_SOAPACTION_PORT80,
                       HTTP_ASCII_SOAP_MULTI_PORT,
                       HNAP_PATH, HNAP_PATHS)
from .query import DiagnosticAccess, EvidenceSession, load_diagnostic_access
from .profiles.registry import DEFAULT_ADAPTER, DEFAULT_PROFILE, resolve_profile
from .http import http_status
from .rehost import (SessionControl, SessionLock, SessionSupervisor,
                     crash_evidence, deliver_request, observe_exits, restore)
from .reproduce import (
    execute_hnap_fatal_plan, hnap_trigger_fault_record, execute_plan,
    reproduce_and_report,
)
from .tests import delivery_complete
from .tests import (baseline_oracle, split_holdouts, tests_prompt,
                    required_trigger_scenarios, validate_tests)
from .verify import redeploy_and_verify, run_fixed_checks, verify_candidate

import sys
from .capacity_planner import CapacityPlannerMixin
from .coverage import (
    BUFFER_WRITING_CALLEE_TOKENS,
    CLEANUP_OR_LIFECYCLE_CALLEE_TOKENS,
    CONFIRMED_HANDLER_REFERENCE_KINDS,
    CONTROLLER_SEED_MAX_REFERENCES,
    CoverageMixin,
    GP_REFERENCE_KINDS,
    INPUT_LENGTH_CALLEE_NAMES,
    INPUT_LOOKUP_CALLEE_NAMES,
    MARKER_HANDLER_COVERAGE_LIMIT,
    MARKER_HANDLER_WINDOW_WORDS,
    MEMORY_FAULT_SIGNALS,
    XML_ELEMENT_NAME_ANOMALY_BYTES,
    XML_ELEMENT_NAME_FIELD,
)
from .coverage_gates import CoverageGatesMixin
from .localization_helpers import (
    COMMAND_EXECUTION_CALLEE_TOKENS,
    FAULT_CONTEXT_FIELDS,
    FAULT_CONTEXT_HEX_FIELDS,
    O32_WRAPPER_ARGUMENT_NAMES,
    binding_from_confirmed_input,
    binding_request_strings,
    confirmed_input_argument_registers,
    fault_context_for_prompt,
    finish_reason_from_model_error,
    incomplete_indirect_call_page,
    length_recovery_payload,
    registration_decision_payload,
    selected_observed_sites,
)
from .site_probes import (
    PATCH_PROBE_LAYERS,
    RUNTIME_PATCH_MODES,
    STATE_STORE_CALLEE_NAMES,
    SiteProbesMixin,
)
MAX_PLAN_ATTEMPTS = 3
MAX_LOCALIZE_EXTRA_TURNS = 4
MAX_REPAIR_PROPOSAL_CYCLES = 3
FIRMWARE_MANIFEST_SCHEMA = 3
INPLACE_NORMALIZATION_MAX_BOUND = 4096
from .localize_seed import LocalizeSeedMixin
from .localize_stage import LocalizeStageMixin
from .repair_proposals import RepairProposalsMixin
from .repair_stage import RepairStageMixin
from .source_boundary import SourceBoundaryMixin
FEEDBACK_EXIT_FIELDS = {
    "pid", "label", "program", "sha256", "exit_code", "signal",
    "signal_name", "intentional", "source", "observed_at", "phase",
    "identity_confirmed", "launch_id",
}


_binding_request_strings = binding_request_strings
_binding_from_confirmed_input = binding_from_confirmed_input
_confirmed_input_argument_registers = confirmed_input_argument_registers
_finish_reason_from_model_error = finish_reason_from_model_error
_fault_context_for_prompt = fault_context_for_prompt
_length_recovery_payload = length_recovery_payload
_registration_decision_payload = registration_decision_payload
_selected_observed_sites = selected_observed_sites
_incomplete_indirect_call_page = incomplete_indirect_call_page


class FirmwareWorkflow(
        CapacityPlannerMixin, SiteProbesMixin, CoverageMixin, CoverageGatesMixin,
        SourceBoundaryMixin, LocalizeSeedMixin, LocalizeStageMixin,
        RepairProposalsMixin, RepairStageMixin):
    """One firmware repair task; one session; one report."""

    _query_address = staticmethod(query_address)

    @classmethod
    def _loop_attr(cls, name: str, default):
        """Resolve a possibly monkeypatched symbol from the workflow module."""
        module = sys.modules.get(cls.__module__)
        return getattr(module, name, default) if module is not None else default

    def __init__(self, cfg: dict, model_factory=ModelClient, *, managed_manifest=None):
        self.managed_manifest = managed_manifest
        self.cfg = cfg
        fw = cfg["firmware"]
        self.root = Path(cfg["output"]["directory"]) / (
            time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8])
        self.root.mkdir(parents=True, exist_ok=True)
        self.model_factory = model_factory
        self.model = None
        self.profile = resolve_profile(cfg["firmware"]["adapter"])
        self.architecture_backend = architecture_backend(
            self.profile.architecture)
        self.plan = None
        self.reproduction: dict | None = None
        self.tests: list[dict] = []
        self.holdout: list[dict] = []
        self.ledger = None
        self.analysis = None
        self.diagnostics_access: DiagnosticAccess | None = None
        self.localization_valid = False
        self.session_dir = self.root / "session"
        self.native_session_dir: Path | None = None
        self.baseline_bytes = self.root / "baseline" / Path(fw["target"]).name
        self.lock = None
        self.launcher = None
        self.control = None
        self.report = {"run_id": self.root.name, "version": __version__,
                       "kind": "firmware", "status": "running", "stages": [],
                       "rounds": [], "warnings": [],
                       "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        self.report["software_lineage"] = software_lineage()
        self.started = time.monotonic()
        self.deadline = self.started + fw["total_timeout_seconds"]
        self._semantically_rejected_sites: set[int] = set()
        self._runtime_retired_sites: set[int] = set()
        self._runtime_block_only_retired_sites: set[int] = set()
        self._runtime_structured_retired_sites: set[int] = set()
        self._runtime_not_observed_sites: set[int] = set()
        self._runtime_probe_only_sites: set[int] = set()
        self._runtime_probe_inconclusive_sites: set[int] = set()
        self._runtime_site_failures: dict[int, list[dict]] = {}
        self._patch_site_capability_sites: set[int] = set()
        self._localization_conflicts: dict[tuple[int, str, str], int] = {}
        self._relocalization_internal_context: dict | None = None
        self._wrapper_same_site_refinements = 0
        self._inplace_normalization_refinement_sites: set[int] = set()
        self._last_candidate_fault_context: dict | None = None
        self._controller_repair_plans_by_site: dict[int, dict] = {}
        self._repair_planning_events: list[dict] = []
        self._source_boundary_probe_state: dict[str, dict] = {}
        self._source_boundary_controller_failures: dict[int, int] = {}
        self._source_boundary_attempted_sites: set[int] = set()
        self._controller_transaction_plans: list[dict] = []

    # -- plumbing ---------------------------------------------------------
    def event(self, stage: str, **details) -> None:
        """Append a timestamped stage event to the run report."""
        self.report["stage"] = stage
        self.report["stages"].append({
            "stage": stage,
            "time": time.time(),
            **details,
        })
        save_json(self.root / "report.json", self.report)
        print(f"[{self.root.name}] {stage}", flush=True)

    def _record_repair_strategy_event(self, *, event_id: str, strategy: str,
                                      outcome: str, site: int | None = None,
                                      reason: str | None = None,
                                      evidence: list[str] | None = None,
                                      missing_evidence: list[str] | None = None,
                                      missing_primitives: list[str]
                                      | None = None) -> None:
        """Append one bounded strategy-lifecycle event and persist its ledger."""
        self._repair_planning_events.append({
            "event_id": event_id,
            "strategy": strategy,
            "outcome": outcome,
            "site": site,
            "reason": reason,
            "evidence": list(evidence or []),
            "missing_evidence": list(missing_evidence or []),
            "missing_primitives": list(missing_primitives or []),
        })
        try:
            ledger = build_repair_strategy_ledger(self._repair_planning_events)
        except RepairError:
            # Invalid lifecycle sequences are controller bugs, not model
            # evidence. Preserve the raw events and expose the validation error
            # without destroying the run's primary evidence.
            save_json(self.root / "repair-planning" / "strategy-events.json",
                      self._repair_planning_events)
            raise
        save_json(self.root / "repair-planning" / "strategy-events.json",
                  self._repair_planning_events)
        save_json(self.root / "repair-planning" / "strategy-ledger.json",
                  ledger)
        self.report["repair_strategy_ledger"] = ledger

    def check_deadline(self) -> None:
        """Raise RepairError when the overall firmware time budget has expired."""
        if time.monotonic() > self.deadline:
            raise RepairError("infrastructure_failed",
                              "firmware.total_timeout_seconds exceeded")

    def ask(self, stage: str, payload: dict, directory: Path, *,
            deadline: float | None = None,
            max_output_tokens: int | None = None,
            reasoning_effort: str | None = None) -> dict:
        """One model call with the shared client; saves prompt+response."""
        self.check_deadline()
        if reasoning_effort is None:
            reasoning_effort = self.cfg["model"].get("reasoning_effort")
        effective_deadline = min(self.deadline, deadline) \
            if deadline is not None else self.deadline
        parameters = tuple(inspect.signature(
            self.model.ask).parameters.values())
        accepts_kwargs = any(parameter.kind == inspect.Parameter.VAR_KEYWORD
                             for parameter in parameters)
        names = {parameter.name for parameter in parameters}
        kwargs = {}
        if accepts_kwargs or "deadline" in names:
            kwargs["deadline"] = effective_deadline
        if max_output_tokens is not None \
                and (accepts_kwargs or "max_output_tokens" in names):
            kwargs["max_output_tokens"] = max_output_tokens
        if reasoning_effort is not None \
                and (accepts_kwargs or "reasoning_effort" in names):
            kwargs["reasoning_effort"] = reasoning_effort
        # Compatibility for explicit test doubles and third-party factories;
        # the production ModelClient accepts both bounded controls.
        try:
            return self.model.ask(stage, payload, directory, **kwargs)
        except RepairError as exc:
            if deadline is not None and deadline < self.deadline \
                    and time.monotonic() >= deadline \
                    and exc.status == "infrastructure_failed":
                raise RepairError(
                    "stage_timeout",
                    f"{stage} exceeded its firmware stage time budget") from exc
            raise

    def _stage_deadline(self, setting: str) -> float:
        return min(self.deadline, time.monotonic()
                   + float(self.cfg["repair"][setting]))

    def _diagnostic_access(self) -> DiagnosticAccess | None:
        """Import configured reports once and expose them read-only."""
        if self.diagnostics_access is not None:
            return self.diagnostics_access
        target_sha256 = self.ledger_for_target().target_sha
        self.diagnostics_access = load_diagnostic_access(
            self.cfg, root=self.root / "diagnostics", run_id=self.root.name,
            target_sha256=target_sha256)
        return self.diagnostics_access

    def feedback(self, stage: str, exc: Exception, attempts: list,
                 data=None) -> dict:
        """Summarize stage failures while keeping controller diagnostics local."""
        status = getattr(exc, "status", "error")
        # Validation failures tell the model how to fix the contract. Other
        # failures are controller/runtime verdicts; internals stay local.
        error = str(exc) if status == "model_output_invalid" else (
            "The submitted model output was invalid")
        attempts.append({"category": status, "error": error})
        return {"stage": stage, "error": error,
                "previous_attempts": attempts[-2:]}

    # -- stages -----------------------------------------------------------
    def _apply_gdbstub_observation_budget(self) -> None:
        """Keep a fatal request alive long enough for a gdb stop."""
        config = self.profile.supervisor_config or {}
        enabled, port = resolve_fault_debug_settings(config)
        if enabled or port:
            self.cfg["firmware"]["poc_request_timeout"] = max(
                float(self.cfg["firmware"]["poc_request_timeout"]), 30.0)

    def _augment_missing_fault_context(self, attempt: int) -> None:
        """Run one bounded CPU-snapshot replay after a confirmed crash.

        A lightweight boot preserves vendor timing, but some fatal exits only
        expose a signal and no register context.  Restarting the same private
        rootfs with QEMU CPU tracing constrained to the target ELF gives the
        model a neutral PC/RA snapshot.  This is deliberately a one-shot
        diagnostic replay, not a default boot mode; the service is restored to
        lightweight mode before repair continues.
        """
        summary_path = (
            self.root / "reproduce" / str(attempt) / "fault-summary.json")
        reproduction_path = (
            self.root / "reproduce" / str(attempt) / "reproduction.json")
        if not summary_path.is_file():
            return
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        normalized = self._normalized_fault_summary(summary)
        if normalized.get("outcome") != "fatal_exit" \
                or isinstance(summary.get("debug_context"), dict):
            return
        profile_name = str(getattr(self.profile, "name", "") or "")
        profile_aliases = tuple(getattr(self.profile, "aliases", ()) or ())
        is_default = (profile_name == DEFAULT_ADAPTER or DEFAULT_ADAPTER in profile_aliases
                      or profile_name.startswith(f"{DEFAULT_PROFILE.brand}/{DEFAULT_ADAPTER}"))
        if getattr(self.profile, "source", "") != "auto" and not is_default:
            return
        fw = getattr(self, "cfg", {}).get("firmware", {})
        proc_target = getattr(self.profile, "process_target", "") or fw.get("target")
        if fw.get("target") != proc_target:
            return

        diagnostic_dir = self.root / "reproduce" / "fault-context-replay"
        baseline_sha = self.reproduction.get("target_start", {}).get("sha256")
        old_timeout = getattr(self.control, "timeout", None)
        diagnostic = {
            "schema": "fault-context-replay-v1",
            "mode": "qemu-cpu-snapshot-target-elf",
            "requested": True,
        }
        unsupported = False
        try:
            self.event("fault-context-replay")
            self.control.restart_debug(
                self.lock.id if self.lock else None,
                fault_debug=True, fault_debug_port=0)
            if old_timeout is not None:
                self.control.timeout = max(float(old_timeout), 90.0)
            replay = reproduce_and_report(
                self.control, self.plan, diagnostic_dir,
                exit_timeout=max(
                    float(self.cfg["firmware"]["poc_request_timeout"]), 90.0),
                transaction=self.lock.id if self.lock else None,
                deadline=self.deadline)
            replay_summary_path = diagnostic_dir / "fault-summary.json"
            try:
                replay_summary = json.loads(
                    replay_summary_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                replay_summary = {}
            context = self._neutral_fault_context(
                replay_summary.get("debug_context"))
            diagnostic.update({
                "confirmed": bool(replay.get("confirmed")),
                "outcome": replay.get("outcome"),
                "context_collected": context is not None,
            })
            if context is not None:
                summary["debug_context"] = context
                summary["diagnostic_replay"] = {
                    "mode": diagnostic["mode"],
                    "confirmed": diagnostic["confirmed"],
                }
                self.reproduction["debug_context"] = context
                for item in reversed(self.reproduction.get("detail", [])):
                    if item.get("status") == "fault_confirmed":
                        item.setdefault("exit_record", {})[
                            "debug_context"] = context
                        break
                save_json(reproduction_path, self.reproduction)
                save_json(summary_path, summary)
                self.event("fault-context-replayed",
                           context_collected=True)
        except (RepairError, OSError, ValueError) as exc:
            unsupported = "unknown command restart_debug" in str(exc)
            diagnostic.update({
                "confirmed": False,
                "error": str(exc)[:1000],
            })
            self.report.setdefault("warnings", []).append({
                "stage": "fault-context-replay",
                "category": getattr(exc, "status", "diagnostic_failed"),
                "error": str(exc)[:1000],
            })
            save_json(self.root / "report.json", self.report)
        finally:
            if old_timeout is not None:
                self.control.timeout = old_timeout
            if not unsupported:
                try:
                    self.control.restart_debug(
                        self.lock.id if self.lock else None,
                        fault_debug=False, fault_debug_port=0)
                    if baseline_sha is not None \
                            and self.control.target_sha() != baseline_sha:
                        raise RepairError(
                            "integrity_failed",
                            "Fault-context diagnostic changed the target bytes")
                except (RepairError, OSError, ValueError) as exc:
                    diagnostic["restore_error"] = str(exc)[:1000]
                    save_json(diagnostic_dir / "diagnostic-replay.json",
                              diagnostic)
                    raise
        save_json(diagnostic_dir / "diagnostic-replay.json", diagnostic)

    def prepare(self) -> None:
        """Prepare the input snapshots and establish the baseline for this run."""
        fw = self.cfg["firmware"]
        self.event("prepare")
        self._apply_gdbstub_observation_budget()
        save_json(self.root / "config.json", public_config(self.cfg))
        # PoC source snapshot (read-only analysis input).
        poc = Path(self.cfg["poc"]["path"])
        if not poc.is_file():
            raise RepairError("preparation_failed", f"PoC not found: {poc}")
        poc_copy = self.root / "inputs" / "poc" / poc.name
        poc_copy.parent.mkdir(parents=True, exist_ok=True)
        poc_copy.write_bytes(poc.read_bytes())
        save_json(self.root / "baseline" / "rootfs-manifest.json",
                  rootfs_manifest(Path(fw["rootfs"])))
        # Rehosted session (private rootfs copy; original untouched).
        # Unix sockets need a native filesystem: WSL drvfs mounts
        # (/mnt/c, /mnt/d, NTFS) return EOPNOTSUPP on bind. When the output
        # directory lives on such a mount, stage the SESSION under a native
        # temp dir and link it from the run directory for inspectability.
        if not _unix_socket_supported(self.root):
            native = Path(tempfile.mkdtemp(prefix="repair-session-"))
            self.session_dir = native
            self.native_session_dir = native
            try:
                (self.root / "session").symlink_to(native, target_is_directory=True)
            except OSError:
                pass        # inspectability only; run without the link
            save_json(self.root / "session-location.json",
                      {"session_dir": str(native),
                       "note": "run directory is on a filesystem without "
                               "Unix socket support; session staged natively"})
        self.launcher = SessionSupervisor(
            Path(fw["rootfs"]), self.session_dir, adapter=fw["adapter"],
            fault_debug_port=(
                int(fw.get("fault_debug_port"))
                if fw.get("fault_debug_port") else None),
            qemu_user_dir=self.cfg.get("repair", {}).get(
                "firmware_qemu_user_dir"))
        self.launcher.start(deadline=self.deadline)
        self.lock = SessionLock(self.session_dir)
        self.lock.acquire("firmware-repair")
        self.control = SessionControl(self.session_dir)
        self.control.deadline = self.deadline
        target0 = self.control.current_target()
        self.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
        self.baseline_bytes.write_bytes(
            (self.session_dir / "rootfs" / fw["target"]).read_bytes())
        save_json(self.root / "baseline" / "identity.json", target0)
        self.model = self.model_factory(self.cfg, self.root)
        self.event("session-ready")

    def analyze_poc(self) -> None:
        """Ask the model for a reproduction plan (validation feedback loop
        for malformed plans only; execution feedback lives in the joint
        analyze_and_reproduce loop)."""
        self.event("poc-analysis")
        poc_text = (self.root / "inputs" / "poc" / Path(
            self.cfg["poc"]["path"]).name).read_text(errors="replace")
        if len(poc_text) > 20000:
            poc_text = poc_text[:20000] + "\n... (truncated)"
        payload = plan_prompt(poc_text, transport_note())
        attempts = []
        poc_reasoning_effort = self.cfg["repair"].get(
            "firmware_poc_reasoning_effort")
        for attempt in range(1, MAX_PLAN_ATTEMPTS + 1):
            data = None
            try:
                data = self.ask("poc-analysis", payload,
                                self.root / "poc-analysis" / str(attempt),
                                max_output_tokens=int(self.cfg["repair"].get(
                                    "firmware_conclusion_max_output_tokens",
                                    24576)),
                                reasoning_effort=poc_reasoning_effort)
                self.plan = validate_plan(data)
                save_json(self.root / "poc-analysis" / "plan.json", self.plan)
                return
            except RepairError as exc:
                if exc.status == "infrastructure_failed":
                    raise
                feedback = self.feedback("poc-analysis", exc, attempts, data)
                payload = {**payload, "feedback": feedback}
        raise RepairError("reproduction_failed",
                          "Model could not produce a valid reproduction plan")

    def analyze_and_reproduce(self) -> None:
        """Joint plan-execute loop with OBSERVATION feedback: when the plan
        fails on the real service (wrong boundary guess, controls crashing,
        triggers not crashing), the model receives the concrete observations
        and re-plans. This is the autonomy the reproduction stage needs --
        one-shot guessing of exact overflow boundaries is not realistic."""
        fw = self.cfg["firmware"]
        poc_input_path = (self.root / "inputs" / "poc" / Path(
            self.cfg["poc"]["path"]).name)
        poc_text = poc_input_path.read_text(errors="replace")
        authoritative = self._authoritative_poc_plan(poc_text, poc_input_path)
        if authoritative is not None:
            # A declarative PoC build_plan is ground truth; adopt directly.
            self.plan = authoritative
            save_json(self.root / "poc-analysis" / "plan.json", self.plan)
            save_json(self.root / "poc-analysis" / "controller-plan.json",
                      {"schema": "controller-declared-poc-plan-v1",
                       "plan": self.plan,
                       "reason": "PoC build_plan validated; model "
                                 "transcription skipped"})
            self.event("reproduce")
            for attempt in range(2):
                try:
                    self.reproduction = reproduce_and_report(
                        self.control, self.plan,
                        self.root / "reproduce" / f"{attempt + 1}",
                        exit_timeout=float(fw["poc_request_timeout"]),
                        transaction=self.lock.id, deadline=self.deadline)
                    break
                except RepairError as exc:
                    if exc.status != "reproduction_failed" or attempt == 1:
                        raise
                    self._restart_on_baseline()
            self._augment_missing_fault_context(1)
            exits = self.control.target_exits()
            register_runtime_exits(self.ledger_for_target(), exits)
            baseline_sha = self.reproduction["target_start"]["sha256"]
            self._restart_on_baseline(expected_sha=baseline_sha)
            return
        if len(poc_text) > 20000:
            poc_text = poc_text[:20000] + "\n... (truncated)"
        payload = plan_prompt(poc_text, transport_note())
        attempts: list = []
        max_joint_attempts = 4
        poc_reasoning_effort = self.cfg["repair"].get(
            "firmware_poc_reasoning_effort")
        for attempt in range(1, max_joint_attempts + 1):
            self.event("poc-analysis" if attempt == 1 else
                       f"replan-{attempt - 1}")
            data = None
            try:
                data = self.ask("poc-analysis", payload,
                                self.root / "poc-analysis" / str(attempt),
                                max_output_tokens=int(self.cfg["repair"].get(
                                    "firmware_conclusion_max_output_tokens",
                                    24576)),
                                reasoning_effort=poc_reasoning_effort)
                self.plan = validate_plan(data)
                save_json(self.root / "poc-analysis" / "plan.json", self.plan)
            except RepairError as exc:
                if exc.status == "infrastructure_failed":
                    raise
                fallback = self._simple_repeated_request_plan(poc_text)
                if fallback is not None:
                    self.plan = fallback
                    save_json(self.root / "poc-analysis" / "plan.json",
                              self.plan)
                    save_json(
                        self.root / "poc-analysis" /
                        f"controller-plan-{attempt}.json",
                        {"schema": "controller-repeated-request-plan-v1",
                         "plan": self.plan,
                         "reason": "model retyped or framed the repeated input"})
                else:
                    feedback = self.feedback(
                        "poc-analysis", exc, attempts, data)
                    payload = {**payload, "feedback": feedback}
                    continue
            # Execute the plan against the real service.
            self.event("reproduce")
            try:
                self.reproduction = reproduce_and_report(
                    self.control, self.plan,
                    self.root / "reproduce" / str(attempt),
                    exit_timeout=float(fw["poc_request_timeout"]),
                    transaction=self.lock.id,
                deadline=self.deadline,
                length_differential=bool(self.cfg["repair"].get(
                    "firmware_length_differential", False)),
                length_probe_limit=int(self.cfg["repair"].get(
                    "firmware_length_probe_limit", 8)))
            except RepairError as exc:
                # Observation feedback: what actually happened vs the plan.
                observation = self._reproduction_observation()
                attempts.append({"category": exc.status, "error": str(exc)[:1500],
                                 "observation": observation,
                                 "details": exc.details if isinstance(
                                     getattr(exc, "details", None), dict) else {}})
                save_json(self.root / "reproduce" / "reproduction-attempts.json",
                          attempts)
                feedback = {"stage": "reproduce", "error": str(exc)[:1500],
                            "observation": observation,
                            "details": attempts[-1]["details"],
                            "previous_attempts": attempts[-2:]}
                payload = {**payload, "feedback": feedback}
                # Leave a live service for the next attempt.
                self._restart_on_baseline()
                continue
            # Success: register evidence and leave a live service.
            self._augment_missing_fault_context(attempt)
            exits = self.control.target_exits()
            register_runtime_exits(self.ledger_for_target(), exits)
            baseline_sha = self.reproduction["target_start"]["sha256"]
            self._restart_on_baseline(expected_sha=baseline_sha)
            return
        error = RepairError(
            "reproduction_failed",
            "Model could not reproduce the fault from the PoC "
            f"after {max_joint_attempts} plan/execute attempts")
        error.details = {"attempts": attempts}
        raise error

    @staticmethod
    def _authoritative_poc_plan(poc_text: str,
                                poc_path: Path | None = None) -> dict | None:
        """Return the PoC's declarative build_plan when it validates as-is.

        Only a complete JSON document with a ``build_plan`` object whose
        request objects pass the same structural validation as a model plan,
        or a Python PoC defining ``build_plan()``, is authoritative.  Anything
        else falls through to the model path.
        """
        try:
            document = json.loads(poc_text)
        except ValueError:
            document = FirmwareWorkflow._python_build_plan_document(
                poc_text, poc_path)
            if document is None:
                return None
        if not isinstance(document, dict):
            return None
        build_plan = document.get("build_plan")
        if not isinstance(build_plan, dict) or "requests" not in build_plan:
            return None
        plan = {key: value for key, value in build_plan.items()
                if key in {"protocol", "analysis", "requests", "confirmations",
                           "confirmation", "outcome", "marker"}}
        if not isinstance(plan.get("analysis"), str) or not plan["analysis"].strip():
            intent = document.get("intent")
            summary = (f"Declared PoC build_plan for {document.get('cve') or 'target'}"
                       if document.get("cve") else "Declared PoC build_plan")
            if isinstance(intent, dict):
                summary += (
                    f": {intent.get('method', '')} {intent.get('path', '')} "
                    f"({intent.get('protocol_family', '')})".rstrip())
            plan["analysis"] = summary[:4000]
        try:
            return validate_plan(plan)
        except RepairError:
            return None

    @staticmethod
    def _python_build_plan_document(poc_text: str,
                                    poc_path: Path | None) -> dict | None:
        """Materialize ``build_plan()`` from a declarative Python PoC.

        A Python PoC is the documented team format: a ``build_plan()`` that
        returns the declarative request plan and never touches the network.
        Without this path such a PoC falls through to model transcription,
        and the model retypes a long repeated element name as a short marker
        (an 800-byte name came back as 22 bytes), so the trigger never
        overflows.  The file is the operator's own case input, the same trust
        boundary as any PoC the tool is told to run.
        """
        if "def build_plan" not in poc_text or poc_path is None:
            return None
        if not poc_path.is_file():
            return None
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "repair_declared_poc", poc_path)
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
            build_plan = getattr(module, "build_plan", None)
            if not callable(build_plan):
                return None
            plan = build_plan()
        except (ArithmeticError, AssertionError, AttributeError, ImportError, LookupError, NameError,
                OSError, RepairError, RuntimeError, SyntaxError, TypeError, ValueError):
            return None
        if not isinstance(plan, dict):
            return None
        return {"build_plan": plan}

    @staticmethod
    def _simple_repeated_request_plan(poc_text: str) -> dict | None:
        """Parse an unambiguous literal repeated-byte raw HTTP PoC.

        Models routinely retype long repeated inputs or accidentally include
        HTTP framing in the declarative path. When the PoC itself contains a
        literal `b"METHOD /" + b"X" * N` construction, the controller can own
        that exact fact and generate a benign same-method control.
        """
        match = re.search(
            r'b"(GET|HEAD) ([^"]*)"\s*\+\s*b"([^"]+)"\s*\*\s*(\d+)',
            poc_text)
        if match is None:
            return None
        method, prefix, text, count_text = match.groups()
        try:
            count = int(count_text)
        except ValueError:
            return None
        if (count < 256 or not prefix.endswith("/")
                or len(text) != 1 or not text.isascii()
                or not text.isprintable()):
            return None
        control_count = max(1, min(64, count // 20))
        requests = [
            {"id": "control_short_uri",
             "method": method,
             "path": prefix + text * control_count,
             "expect": "response"},
            {"id": "trigger_long_uri",
             "method": method,
             "path": prefix + text * count,
             "expect": "fatal_exit"},
        ]
        return {
            "analysis": (
                f"Controller parsed the PoC's literal {method} request with "
 f"{count} repeated {text!r} bytes."),
            "requests": requests,
            "confirmations": ["trigger_long_uri"],
        }

    def validate_baseline_checks(self) -> None:
        """Reject stale operator checks before any localization/model repair."""
        self.event("baseline-fixed-checks")
        baseline_sha = sha(self.baseline_bytes)
        if not self._baseline_target_is_live(baseline_sha):
            self._restart_on_baseline(expected_sha=baseline_sha)
        try:
            result = run_fixed_checks(
                self.control, self.cfg["firmware"]["checks"],
                self.root / "baseline" / "fixed-checks",
                exit_timeout=float(
                    self.cfg["firmware"]["poc_request_timeout"]),
                deadline=self.deadline,
                default_protocol=self.cfg["firmware"].get(
                    "protocol", HTTP_ASCII_GET_HEAD_PORT80))
        except RepairError as exc:
            if exc.status == "functional_failed":
                raise RepairError(
                    "baseline_checks_failed",
                    "Operator fixed checks do not pass on the original "
                    "firmware baseline") from exc
            raise
        self.report["baseline_checks"] = result
        save_json(self.root / "report.json", self.report)

    def fault_summary(self) -> dict:
        """Latest reproduction fault summary across replan attempts (also
        accepts the pre-replan layout reproduce/fault-summary.json)."""
        legacy = self.root / "reproduce" / "fault-summary.json"
        if legacy.is_file():
            summary = json.loads(legacy.read_text())
            return self._normalized_fault_summary(summary)
        base = self.root / "reproduce"
        try:
            attempt_dirs = [p for p in base.iterdir() if p.is_dir()]
        except OSError:
            attempt_dirs = []
        for attempt_dir in sorted(attempt_dirs, reverse=True):
            path = attempt_dir / "fault-summary.json"
            if path.is_file():
                summary = json.loads(path.read_text())
                return self._normalized_fault_summary(summary)
        raise RepairError("preparation_failed",
                          "No fault summary; reproduction never confirmed")

    @staticmethod
    def _normalized_fault_summary(summary: dict) -> dict:
        """Normalize legacy fatal summaries before outcome-based gating.

        Older reproduction reports recorded a confirmed memory fault as a
        signal without an explicit outcome.  Runtime probes and repair gates
        consume ``fatal_exit``, so derive only that classification here and
        leave the persisted historical report unchanged.
        """
        if not isinstance(summary, dict) or summary.get("outcome"):
            return summary
        exit_record = summary.get("exit_record")
        signals = {
            summary.get("signal"),
            exit_record.get("signal_name")
            if isinstance(exit_record, dict) else None,
            exit_record.get("signal")
            if isinstance(exit_record, dict) else None,
        }
        if signals & MEMORY_FAULT_SIGNALS:
            summary = dict(summary)
            summary["outcome"] = "fatal_exit"
        return summary

    @staticmethod
    def _neutral_fault_context(context) -> dict | None:
        """Keep only neutral runtime facts; never expose local log paths."""
        if not isinstance(context, dict) or not context:
            return None
        clean = {key: context[key] for key in FAULT_CONTEXT_FIELDS
                 if key in context}
        return clean or None

    @classmethod
    def _neutral_launch_exit(cls, record: dict) -> dict:
        """Sanitize one pre-readiness launch exit for the local report."""
        clean = {key: record.get(key) for key in (
            "pid", "program", "signal", "signal_name", "exit_code", "phase",
            "launch_id", "identity_confirmed", "intentional",
        ) if record.get(key) is not None}
        context = cls._neutral_fault_context(record.get("debug_context"))
        if context is not None:
            clean["debug_context"] = context
        return clean

    def _runtime_exit_cursor(self) -> int | None:
        """Snapshot the exit stream immediately before candidate deployment."""
        if self.control is None:
            return None
        try:
            return len(self.control.target_exits())
        except (RepairError, OSError):
            return None

    def _candidate_runtime_exits(self, cursor: int | None,
                                 candidate_sha: str | None, *,
                                 limit: int = 4) -> list[dict]:
        """Candidate-only exits since deployment, safe for model feedback."""
        if self.control is None or cursor is None or not candidate_sha:
            return []
        try:
            records = self.control.target_exits()[cursor:]
        except (RepairError, OSError):
            return []
        matching = [record for record in records
                    if record.get("sha256") == candidate_sha
                    and record.get("intentional") is not True]
        clean = []
        for record in matching[-limit:]:
            item = {key: record[key] for key in FEEDBACK_EXIT_FIELDS
                    if key in record}
            context = self._neutral_fault_context(record.get("debug_context"))
            if context is not None:
                item["debug_context"] = context
            clean.append(item)
        return clean

    @staticmethod
    def _fault_context_from_exits(records: list[dict]) -> dict | None:
        for record in reversed(records):
            context = FirmwareWorkflow._neutral_fault_context(
                record.get("debug_context"))
            if isinstance(context, dict) and context:
                return context
        return None

    def _candidate_launch_evidence(self, exc: RepairError,
                                   candidate_sha: str | None) -> dict | None:
        """Extract a candidate's pre-ready exit from structured RPC failure.

        The supervisor keeps these exits separate from registered target exits
        because PID/listener identity was not ready yet.  The expected digest
        still binds the launch attempt to the bytes submitted by this round.
        Only the model-safe exit fields and neutral register snapshot cross the
        feedback boundary.
        """
        failure = getattr(exc, "failure", None)
        if not isinstance(failure, dict) or not candidate_sha:
            return None
        stack = [failure]
        while stack:
            item = stack.pop()
            attempts = item.get("attempts")
            if isinstance(attempts, list):
                stack.extend(attempt for attempt in attempts
                             if isinstance(attempt, dict))
            exit_record = item.get("exit")
            if not isinstance(exit_record, dict):
                continue
            expected_sha = item.get("expected_sha256")
            observed_sha = exit_record.get("sha256")
            if candidate_sha not in {expected_sha, observed_sha}:
                continue
            if exit_record.get("intentional") is True:
                continue
            clean = {key: exit_record[key] for key in FEEDBACK_EXIT_FIELDS
                     if key in exit_record}
            clean["sha256"] = candidate_sha
            clean["phase"] = "starting"
            clean["identity_confirmed"] = False
            context = self._neutral_fault_context(
                exit_record.get("debug_context"))
            if context is not None:
                clean["debug_context"] = context
            return clean
        return None


    def _reproduction_observation(self) -> dict:
        """Concrete per-request observations for replan feedback (survived,
        crashed, or unattributable) without leaking model-side speculation."""
        base = self.root / "reproduce"
        paths = []
        try:
            # Newest replan attempt first, then the legacy flat layout.
            paths.extend(sorted((p for p in base.iterdir() if p.is_dir()),
                                reverse=True))
        except OSError:
            pass
        paths.append(base / "reproduction.json")
        for directory in paths:
            path = directory / "reproduction.json" if directory.is_dir() \
                else directory
            if path.is_file():
                try:
                    detail = json.loads(path.read_text())
                except ValueError:
                    continue
                return {"requests": detail.get("requests", []),
                        "missing": detail.get("missing", []),
                        "control_failures": detail.get("control_failures", [])}
        return {}

    def _restart_on_baseline(self, expected_sha: str | None = None) -> None:
        if self.control is None:
            return
        try:
            self._restart_baseline_once(expected_sha)
        except RepairError as first_exc:
            failure = getattr(first_exc, "failure", None)
            if not (isinstance(failure, dict)
                    and failure.get("kind") == "target_start_failed"):
                raise
            # A pre-candidate baseline launch can hit a transient rehost
            # startup race. Retry exactly once and retain the first evidence.
            # Candidate replace/restart paths deliberately do not use this
            # helper: a pre-ready candidate exit is candidate behavior and
            # must remain available to failure triage/relocalization.
            first_exit = failure.get("exit")
            self.report.setdefault("warnings", []).append({
                "stage": "baseline-restart",
                "category": "target_start_failed",
                "attempt": 1,
                "retried": True,
                "reason": failure.get("reason"),
                "launch_id": failure.get("launch_id"),
                "expected_sha256": failure.get("expected_sha256"),
                **({"exit": self._neutral_launch_exit(first_exit)}
                   if isinstance(first_exit, dict) else {}),
            })
            save_json(self.root / "report.json", self.report)
            self._restart_baseline_once(expected_sha)

    def _restart_baseline_once(self, expected_sha: str | None) -> None:
        self.control.restart(transaction=self.lock.id if self.lock else None)
        if expected_sha is not None and self.control.target_sha() != expected_sha:
            raise RepairError("integrity_failed",
                              "Service restart after reproduction changed "
                              "the target bytes")

    def _baseline_target_is_live(self, expected_sha: str) -> bool:
        """Whether a readiness-registered baseline instance can be reused."""
        if self.control is None:
            return False
        try:
            return self.control.current_target().get("sha256") == expected_sha
        except (RepairError, OSError):
            return False

    def reproduce(self) -> None:
        """One plan execution against the live service (kept as a stage
        helper; the run lifecycle uses analyze_and_reproduce for the
        observation-feedback loop)."""
        self.event("reproduce")
        fw = self.cfg["firmware"]
        self.reproduction = reproduce_and_report(
            self.control, self.plan, self.root / "reproduce",
            exit_timeout=float(fw["poc_request_timeout"]),
            transaction=self.lock.id,
            deadline=self.deadline)
        # Register the confirmed runtime exits as evidence.
        exits = self.control.target_exits()
        register_runtime_exits(self.ledger_for_target(), exits)
        # The confirmed fault killed the service; restart on the SAME bytes
        # so later stages (test baseline oracle) run against a live service.
        baseline_sha = self.reproduction["target_start"]["sha256"]
        self._restart_on_baseline(expected_sha=baseline_sha)

    def ledger_for_target(self) -> EvidenceLedger:
        """Return the run ledger bound to the current target identity."""
        fw = self.cfg["firmware"]
        # Once prepare() archives the baseline, evidence registration always
        # refers to those immutable bytes.  A candidate may be live while the
        # controller records observations, but it must never become the anchor
        # ledger for a later model proposal.
        target = (self.baseline_bytes if self.baseline_bytes.is_file()
                  else self.session_dir / "rootfs" / fw["target"])
        if self.ledger is None:
            self.ledger = EvidenceLedger(self.root / "evidence", target)
        return self.ledger

    def generate_tests(self) -> None:
        """Collect validated test definitions and save the baseline assessment."""
        self.event("generate-tests")
        fw = self.cfg["firmware"]
        note = (f"Operator fixed checks: {len(fw['checks'])} configured "
                "(never model-generated)")
        payload = tests_prompt(self.reproduction, note, self.plan)
        trigger_scenarios = required_trigger_scenarios(
            self.reproduction, self.plan)
        test_reasoning_effort = self.cfg["repair"].get(
            "firmware_test_reasoning_effort")
        attempts = []
        baseline_observations = []
        test_attempts = max(
            1, int(self.cfg["repair"].get("firmware_test_max_attempts", 4)))
        for attempt in range(1, test_attempts + 1):
            data = None
            try:
                data = self.ask("generate-tests", payload,
                                self.root / "test-generation" / str(attempt),
                                max_output_tokens=int(self.cfg["repair"].get(
                                    "firmware_conclusion_max_output_tokens",
                                    24576)),
                                reasoning_effort=test_reasoning_effort)
                canonicalized = self._canonicalize_repeated_trigger(
                    data, trigger_scenarios)
                if canonicalized:
                    save_json(
                        self.root / "test-generation" / str(attempt) /
                        "trigger-canonicalization.json",
                        {"schema": "trigger-canonicalization-v1",
                         "changes": canonicalized})
                tests = validate_tests(
                    data, required_trigger_scenarios=trigger_scenarios)
                public_tests, holdout_tests = split_holdouts(tests)
                canonical_tests = public_tests + holdout_tests
                # Baseline oracle on the ORIGINAL firmware.
                baseline_dir = (self.root / "test-generation" / str(attempt) /
                                "baseline")
                try:
                    baseline_oracle(
                        self.control, canonical_tests, baseline_dir,
                        exit_timeout=float(fw["poc_request_timeout"]),
                        baseline_sha=sha(self.baseline_bytes),
                        transaction=self.lock.id,
                        deadline=self.deadline,
                        reproduction=self.reproduction)
                except RepairError as exc:
                    if exc.status != "baseline_oracle_failed":
                        raise
                    initial_path = baseline_dir / "baseline-oracle.json"
                    if not initial_path.is_file():
                        raise
                    save_json(baseline_dir / "initial-baseline-oracle.json",
                              json.loads(initial_path.read_text()))
                    changes = self._normalize_baseline_http_expectations(
                        canonical_tests,
                        json.loads(initial_path.read_text()))
                    if not changes:
                        raise
                    save_json(baseline_dir / "normalized-tests.json", {
                        "schema": "baseline-test-normalization-v1",
                        "changes": changes,
                    })
                    baseline_oracle(
                        self.control, canonical_tests, baseline_dir,
                        exit_timeout=float(fw["poc_request_timeout"]),
                        baseline_sha=sha(self.baseline_bytes),
                        transaction=self.lock.id,
                        deadline=self.deadline,
                        reproduction=self.reproduction)
                self.tests, self.holdout = public_tests, holdout_tests
                # One canonical order is used by the baseline oracle, final
                # verification, archive and offline lineage verification.
                save_json(self.root / "generated-tests.json", canonical_tests)
                return
            except RepairError as exc:
                if exc.status == "infrastructure_failed":
                    raise
                feedback = self.feedback("generate-tests", exc, attempts, data)
                last_error = f"{exc.status}: {str(exc)}"
                # Concrete per-test baseline observations (actual status
                # codes, actual exits) so the model can re-derive correct
                # expectations instead of guessing statuses/lengths.
                oracle_path = (self.root / "test-generation" / str(attempt) /
                               "baseline" / "baseline-oracle.json")
                if oracle_path.is_file():
                    try:
                        oracle = json.loads(oracle_path.read_text())
                        observations = [
                            {"id": r["id"], "kind": r.get("kind"),
                             "expect": r.get("expect"),
                             "observed_http_status": r.get("http_status"),
                             "observed_passed": r.get("passed"),
                             "reason": r.get("reason")}
                            for r in oracle.get("results", [])]
                        baseline_observations.extend(observations)
                        feedback["baseline_observations"] = observations
                        if any(item.get("expect") == "pass"
                               and item.get("reason") == "marker_not_created"
                               for item in observations):
                            feedback["test_design_rule"] = (
                                "A pass test cannot replay the confirmed "
                                "malicious marker trigger. Make the final "
                                "control input valid; marker creation belongs "
                                "only to a vulnerability marker test")
                    except ValueError:
                        pass
                if baseline_observations:
                    feedback["historical_baseline_observations"] = (
                        baseline_observations[-12:])
                    feedback["baseline_observation_rule"] = (
                        "Historical observations remain binding across "
                        "attempts. If an independent PASS test observed a "
                        "complete HTTP response status that differed from "
                        "its assertion, retry with that exact observed "
                        "status or choose a different test whose baseline "
                        "behavior is known; never guess 200.")
                payload = {**payload, "feedback": feedback}
        raise RepairError(
            "contract_information_required",
            "Model tests failed validation or baseline oracle repeatedly; "
            f"last error: {last_error}")


    def finalize(self, built: dict, round_dir: Path) -> None:
        """Publish the accepted candidate and its verified lineage after final checks."""
        self.event("final-verification")
        fw = self.cfg["firmware"]
        verification = redeploy_and_verify(
            self.control, baseline=self.baseline_bytes,
            candidate=built["candidate"], checks=fw["checks"], plan=self.plan,
            tests=self.tests + self.holdout, logs=self.root / "final-verify",
            target_rel=fw["target"], transaction=self.lock.id,
            exit_timeout=float(fw["poc_request_timeout"]),
            deadline=self.deadline,
            default_protocol=fw.get("protocol",
                                    HTTP_ASCII_GET_HEAD_PORT80),
            equivalence_evidence=({**self._last_equivalence_evidence, "skip_mutation": True} if isinstance(getattr(self, "_last_equivalence_evidence", None), dict) else None),
            patch_record=built["record"],
            progress=lambda stage: self.event(f"final-verification:{stage}"))
        record = built["record"]
        baseline_sha = sha(self.baseline_bytes)
        if record.get("target_sha256") != baseline_sha:
            raise RepairError(
                "integrity_failed",
                "Candidate record is not bound to the archived baseline")
        artifacts = record.get("artifacts", [])
        artifact_hashes = [item.get("sha256") for item in artifacts
                           if isinstance(item, dict)
                           and isinstance(item.get("sha256"), str)]
        legacy_object = round_dir / "build" / "repair.o"
        if not artifact_hashes and legacy_object.exists():
            artifact_hashes = [sha(legacy_object)]
        code_sha256: str | list[str] | None
        if len(artifact_hashes) == 1:
            code_sha256 = artifact_hashes[0]  # single-edit report compatibility
        else:
            code_sha256 = artifact_hashes or None
        last_eq = getattr(self, "_last_equivalence_evidence", None)
        persisted_eq = (
            {k: v for k, v in last_eq.items()
             if k in ("capacity", "capacity_status", "sibling_fields",
                      "trigger_field") and v is not None}
            if isinstance(last_eq, dict) else None)
        self.report.update({
            "status": "validated_candidate",
            "patch_record": {
                "sites": [e["site"] for e in record["edits"]],
                "implants": [{"site": i["site"], "vaddr": i["vaddr"],
                              "size": i["size"]} for i in record["implants"]],
                "artifacts": artifacts,
                "code_sha256": code_sha256,
                "candidate_sha256": record["candidate_sha256"],
                "baseline_sha256": baseline_sha,
                **({"equivalence_evidence": persisted_eq}
                   if persisted_eq else {})},
            "final_verification": {
                "fixed_checks": verification["fixed"]["passed"],
                "replay_stable": verification["replay"]["stable_identity"],
                "tests": verification["tests"]}})
        save_json(self.root / "final" / "candidate.json", {
            "baseline_sha256": baseline_sha,
            "candidate_sha256": record["candidate_sha256"],
            "candidate_path": str(built["candidate"]),
            "patch_record": self.report["patch_record"],
            **({"equivalence_evidence": persisted_eq}
               if persisted_eq else {})})
        shutil_copy_candidate(built["candidate"], self.root / "final" /
                              Path(self.cfg["firmware"]["target"]).name)
        rootfs_manifest_path = self.root / "baseline" / "rootfs-manifest.json"
        if not rootfs_manifest_path.is_file():
            save_json(rootfs_manifest_path,
                      rootfs_manifest(Path(fw["rootfs"])))
        rootfs_manifest_data = _read_integrity_json(
            rootfs_manifest_path, "rootfs manifest")
        manifest = {
            "schema": FIRMWARE_MANIFEST_SCHEMA,
            "baseline_sha256": baseline_sha,
            "candidate_sha256": record["candidate_sha256"],
            "target_rel": fw["target"],
            "plan_sha256": canonical_json_sha256(self.plan),
            "tests_sha256": canonical_json_sha256(self.tests + self.holdout),
            "checks_sha256": canonical_json_sha256(fw["checks"]),
            "rootfs_manifest_sha256": canonical_json_sha256(
                rootfs_manifest_data),
            "accepted_round": round_dir.relative_to(self.root).as_posix(),
            "file_sha256": firmware_manifest_files(
                self.root, round_dir, record, self.cfg),
        }
        save_json(self.root / "final" / "manifest.json", manifest)
        # Early report artefacts (finish() rewrites the final versions).
        save_json(self.root / "report.json",
                  redact_data(self.report, model_secret(self.cfg)))
        (self.root / "final" / "report.html").write_text(
            _render_html(self.report), encoding="utf-8")

    # -- lifecycle --------------------------------------------------------
    def run(self) -> dict:
        """Run the configured stages and return the terminal report."""
        try:
            self.prepare()
            self.analyze_and_reproduce()
            self.validate_baseline_checks()
            self.localize()
            self.generate_tests()
            self.repair_rounds()
        except KeyboardInterrupt:
            self.report.update({"status": "interrupted",
                                "error": "User interrupted"})
        except RepairError as exc:
            self.report.update({"status": exc.status, "error": str(exc)})
            failure = getattr(exc, "failure", None)
            if isinstance(failure, dict):
                self.report["failure"] = failure
        except Exception as exc:  # The run entry point persists a final report for unexpected stage errors.
            self.report.update({"status": "infrastructure_failed",
                                "error": f"{type(exc).__name__}: {exc}"})
        finally:
            self.finish()
        return self.report

    def finish(self) -> None:
        """Close the session, restore an unaccepted candidate and persist final evidence."""
        fw = self.cfg["firmware"]
        # Safety net: any path leaving the session without an accepted
        # candidate must restore the baseline bytes.
        if self.report.get("status") != "validated_candidate" and self.control:
            # The repair budget is over, but rollback is a safety operation;
            # allow cleanup to run beyond the decision deadline.
            self.control.deadline = None
            try:
                restore(self.control, self.baseline_bytes, fw["target"],
                        transaction=self.lock.id if self.lock else None)
            except RepairError as exc:
                original_status = self.report.get("status")
                self.report.setdefault("warnings", []).append({
                    "rollback_status": "failed",
                    "rollback_error": str(exc)[:4000],
                })
                # The stage error is the primary diagnosis. Overwriting it
                # with rollback_failed hid the actual failure (for example,
                # "no live target") in long localization runs.
                if original_status in {None, "running"}:
                    self.report["status"] = "rollback_failed"
        if self.lock:
            self.lock.release()
        if self.launcher:
            self.launcher.stop()
        if self.session_dir is not None:
            session_report = self.session_dir / "report.json"
            if session_report.is_file():
                shutil.copy2(session_report,
                             self.root / "session-report.json")
            # Prepare failures explicitly direct the operator to supervisor.log.
            # Native temporary sessions are removed below, so preserve their
            # launch/exit evidence in the run directory first.
            for evidence_name in ("supervisor.log", "target-exits.jsonl"):
                evidence = self.session_dir / evidence_name
                if evidence.is_file():
                    shutil.copy2(evidence, self.root / evidence_name)
            # QEMU fault traces live in the private runtime bind and can
            # grow during long service activity.  Stop the supervisor first,
            # then remove them before the run artifacts are finalized.
            shutil.rmtree(self.session_dir / "runtime" / "log",
                          ignore_errors=True)
        if self.native_session_dir is not None:
            native = self.native_session_dir
            try:
                _remove_session_tree(native)
            except OSError as exc:
                self.report.setdefault("warnings", []).append({
                    "session_cleanup": "failed",
                    "session_dir": str(native),
                    "error": str(exc)[:4000],
                })
            session_link = self.root / "session"
            try:
                unlink_session_alias(session_link, native)
            except OSError as exc:
                self.report.setdefault("warnings", []).append({
                    "session_link_cleanup": "failed",
                    "session_link": str(session_link),
                    "error": str(exc)[:4000],
                })
        self.report["seconds"] = round(time.monotonic() - self.started, 3)
        self.report["model_calls"] = self.model.calls if self.model else []
        secret = model_secret(self.cfg)
        report = redact_data(self.report, secret)
        save_json(self.root / "report.json", report)
        final = self.root / "final"
        final.mkdir(exist_ok=True)
        save_json(final / "report.json", report)
        (final / "report.html").write_text(_render_html(report), encoding="utf-8")
        print(f"Result: {report['status']}\nReport: {final / 'report.html'}",
              flush=True)


def shutil_copy_candidate(source: Path, destination: Path) -> None:
    """Create the destination directory and copy the candidate with file metadata."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def _read_integrity_json(path: Path, label: str):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError) as exc:
        raise RepairError("integrity_failed",
                          f"Cannot read {label}: {path.name}") from exc


def run_firmware_patch_site_hit_probe(cfg: dict, *, site: int,
                                      expected_hex: str | None,
                                      plan_path: Path) -> dict:
    """Probe one exact site with a previously confirmed reproduction plan."""
    try:
        plan = validate_plan(json.loads(
            Path(plan_path).read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        raise RepairError(
            "preparation_failed",
            f"Cannot read confirmed plan: {Path(plan_path).name}") from exc
    flow = FirmwareWorkflow(cfg)
    try:
        flow.prepare()
        if expected_hex is None:
            backend = architecture_backend(flow.architecture_backend.name)
            with backend.analyze_elf(flow.baseline_bytes) as analysis:
                expected_hex = analysis.indirect_call_at(site)["bytes_hex"]
        flow.plan = plan
        flow.event("probe-reproduce")
        flow.reproduction = reproduce_and_report(
            flow.control, flow.plan, flow.root / "reproduce" / "001",
            exit_timeout=float(cfg["firmware"]["poc_request_timeout"]),
            transaction=flow.lock.id, deadline=flow.deadline)
        baseline_sha = flow.reproduction["target_start"]["sha256"]
        flow._restart_on_baseline(expected_sha=baseline_sha)
        flow.event("patch-site-hit-probe")
        observation = flow._patch_site_hit_probe(
            {"site": site, "expected_hex": expected_hex, "evidence": []},
            flow.root / "patch-site-hit-probe")
        flow.report.update({
            "status": "patch_site_hit_probe_completed",
            "patch_site_hit_probe": observation,
        })
        return observation
    finally:
        flow.finish()


def _historical_evidence_path_for_plan(plan_path: Path) -> Path | None:
    """Find the evidence ledger belonging to the run that produced a plan."""
    current = Path(plan_path).resolve().parent
    for _ in range(4):
        candidate = current / "evidence" / "evidence-ledger.json"
        if candidate.is_file():
            return candidate
        if current.parent == current:
            break
        current = current.parent
    return None


def _import_historical_evidence(flow: FirmwareWorkflow, evidence_path: Path) -> dict:
    """Import target-bound historical evidence for a controller-only probe.

    The offline source probe intentionally consumes model-owned investigation
    facts from an earlier confirmed run, but never replays a model request.
    Original evidence ids are preserved so nested evidence references remain
    valid.  Anything anchored to another target (including candidate probes)
    is rejected rather than mixed into the current baseline decision.
    """
    ledger = flow.ledger_for_target()
    try:
        raw = json.loads(Path(evidence_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RepairError(
            "preparation_failed",
            "Cannot read historical evidence ledger for source probe") from exc
    if not isinstance(raw, list):
        raise RepairError(
            "preparation_failed",
            "Historical source-probe evidence ledger must be a JSON list")
    imported: list[dict] = []
    seen_ids: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise RepairError(
                "preparation_failed",
                "Historical source-probe evidence entries must be objects")
        evidence_id = item.get("id")
        if (not isinstance(evidence_id, str)
                or not re.fullmatch(r"e[1-9][0-9]*", evidence_id)
                or evidence_id in seen_ids):
            raise RepairError(
                "preparation_failed",
                "Historical source-probe evidence ids are invalid or duplicated")
        target_sha = item.get("target_sha256")
        if target_sha != ledger.target_sha:
            continue
        seen_ids.add(evidence_id)
        imported.append(copy.deepcopy(item))
    source_queries = sum(
        isinstance(item.get("query"), dict)
        and item["query"].get("op") == "request_source_dataflow"
        for item in imported)
    if source_queries == 0:
        raise RepairError(
            "preparation_failed",
            "Historical evidence has no baseline request_source_dataflow answer "
            f"matching target SHA256 {ledger.target_sha}")
    ledger.entries = imported
    ledger.save()
    return {
        "source": str(Path(evidence_path)),
        "source_run_id": Path(evidence_path).parent.parent.name,
        "entries_imported": len(imported),
        "request_source_dataflows": source_queries,
        "target_sha256": ledger.target_sha,
        "model_calls_performed": 0,
    }


def run_firmware_source_boundary_probe(
        cfg: dict, *, plan_path: Path,
        evidence_path: Path | None = None) -> dict:
    """Run controller-only source-boundary probes for one confirmed plan."""
    try:
        plan = validate_plan(json.loads(
            Path(plan_path).read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        raise RepairError(
            "preparation_failed",
            f"Cannot read confirmed plan: {Path(plan_path).name}") from exc
    flow = FirmwareWorkflow(cfg)
    try:
        flow.prepare()
        flow.plan = plan
        flow.event("probe-reproduce")
        flow.reproduction = reproduce_and_report(
            flow.control, flow.plan, flow.root / "reproduce" / "001",
            exit_timeout=float(cfg["firmware"]["poc_request_timeout"]),
            transaction=flow.lock.id, deadline=flow.deadline)
        baseline_sha = flow.reproduction["target_start"]["sha256"]
        flow._restart_on_baseline(expected_sha=baseline_sha)
        evidence = (Path(evidence_path) if evidence_path is not None
                    else _historical_evidence_path_for_plan(plan_path))
        if evidence is None:
            report = {
                "schema": "firmware-source-boundary-probe-v1",
                "status": "historical_evidence_unavailable",
                "controller_plan": None,
                "probe_states": {},
                "error": (
                    "No evidence/evidence-ledger.json was found beside the "
                    "plan's source run; pass --evidence explicitly"),
            }
            flow.report.update(report)
            (flow.root / "final").mkdir(parents=True, exist_ok=True)
            save_json(flow.root / "final" / "report.json", report)
            return report
        imported_evidence = _import_historical_evidence(flow, evidence)
        flow.event("source-boundary-probe")
        result = flow._maybe_controller_source_transaction_plan(
            flow.root / "controller-planning", None, None)
        report = {
            "schema": "firmware-source-boundary-probe-v1",
            "status": (
                "plan_generated" if result is not None
                else "no_controller_plan_generated"),
            "historical_evidence": imported_evidence,
            "controller_plan": result,
            "probe_states": flow._source_boundary_probe_state,
        }
        flow.report.update(report)
        (flow.root / "final").mkdir(parents=True, exist_ok=True)
        save_json(flow.root / "final" / "report.json", report)
        return report
    finally:
        flow.finish()


def _cleanup_with_warning(warnings: list[str], label: str, action: Callable[[], None]) -> None:
    try:
        action()
    except Exception as exc:  # Cleanup callbacks must preserve the primary error and run later callbacks.
        warnings.append(f"{label} failed: {exc}")


def _report_cleanup_warnings(logs: Path, warnings: list[str], _exc_type,
                             error: BaseException | None, _traceback) -> None:
    if not warnings:
        return
    try:
        save_json(logs / "cleanup.json", {"warnings": warnings})
    except OSError as exc:
        warnings.append(f"cleanup report write failed: {exc}")
    if error is not None:
        error.add_note("; ".join(warnings))


@contextmanager
def _verification_session(root: Path, verification_id: str, fw: dict,
                          qemu_user_dir: str | None, warnings: list[str]
                          ) -> Iterator[tuple[Path, SessionSupervisor]]:
    logs = root / "verification" / verification_id
    link = root / "verification-sessions" / verification_id
    with ExitStack() as cleanup:
        cleanup.push(partial(_report_cleanup_warnings, logs, warnings))
        native = not _unix_socket_supported(root)
        if native:
            session = Path(tempfile.mkdtemp(prefix="repair-verification-"))
        else:
            session = link
            session.mkdir(mode=0o700, parents=True)
        cleanup.callback(_cleanup_with_warning, warnings, "session cleanup",
                         partial(_remove_session_tree, session))
        if native:
            try:
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(session, target_is_directory=True)
            except OSError:
                pass  # The location report also identifies the private session.
            else:
                cleanup.callback(_cleanup_with_warning, warnings, "session link cleanup",
                                 partial(unlink_session_alias, link, session))
            save_json(logs / "session-location.json", {
                "session_dir": str(session),
                "unix_socket_supported": False,
                "note": "The run directory cannot bind AF_UNIX; "
                        "verification used a native temporary session",
            })
        launcher = SessionSupervisor(Path(fw["rootfs"]), session, adapter=fw["adapter"],
                                     qemu_user_dir=qemu_user_dir)
        cleanup.callback(_cleanup_with_warning, warnings, "launcher stop", launcher.stop)
        yield session, launcher


def verify_firmware_run(root: Path, *,
                        event: Callable[[str], None] | None = None) -> dict:
    """Offline re-verification of an accepted firmware run (repair verify)."""
    root = Path(root).resolve()
    report = _read_integrity_json(root / "report.json", "run report")
    if report.get("kind") != "firmware":
        raise RepairError("preparation_failed", "Not a firmware run")
    if report.get("status") != "validated_candidate":
        raise RepairError("preparation_failed",
                          "Run has no accepted candidate to verify")
    candidate = root / "final" / "candidate.json"
    record = _read_integrity_json(candidate, "candidate record")
    manifest_path = root / "final" / "manifest.json"
    manifest = (_read_integrity_json(manifest_path, "run lineage manifest")
                if manifest_path.is_file() else None)
    stored_config = _read_integrity_json(root / "config.json", "run config")
    fw = stored_config.get("firmware")
    if not isinstance(fw, dict):
        raise RepairError("integrity_failed",
                          "Stored run config has no firmware section")
    try:
        from .case import validate_checks
        validate_checks(fw.get("checks"),
                        protocol=fw.get("protocol",
                                        HTTP_ASCII_GET_HEAD_PORT80))
    except RepairError as exc:
        raise RepairError("integrity_failed",
                          "Stored fixed checks failed validation") from exc
    # finalize() archives the accepted binary under the target's file name.
    candidate_bin = root / "final" / Path(fw["target"]).name
    candidate_path = record.get("candidate_path")
    if not candidate_bin.is_file() and isinstance(candidate_path, str) \
            and Path(candidate_path).is_file():
        candidate_bin = Path(candidate_path)
    if not candidate_bin.is_file():
        raise RepairError("integrity_failed", "Candidate binary missing")
    if not isinstance(record.get("candidate_sha256"), str) \
            or sha(candidate_bin) != record["candidate_sha256"]:
        raise RepairError("integrity_failed", "Candidate sha256 mismatch")
    try:
        plan = validate_plan(_read_integrity_json(
            root / "poc-analysis" / "plan.json", "reproduction plan"))
    except RepairError as exc:
        if exc.status == "integrity_failed":
            raise
        raise RepairError("integrity_failed",
                          "Stored reproduction plan failed validation") from exc
    stored_tests = _read_integrity_json(
        root / "generated-tests.json", "generated tests")
    try:
        # generated-tests.json stores the sanitized list rather than the
        # original model envelope. Re-run the complete validator so altered
        # requests, expectations, duplicate ids and missing test classes are
        # all rejected during offline verification.
        validated_tests = validate_tests({"tests": stored_tests}, stage="verify")
    except RepairError as exc:
        raise RepairError("integrity_failed",
                          "Stored generated tests failed validation") from exc
    public_tests, holdout_tests = split_holdouts(validated_tests)
    tests = public_tests + holdout_tests
    baseline_path = record_baseline_bytes(root, record)
    if not isinstance(record.get("baseline_sha256"), str) \
            or sha(baseline_path) != record["baseline_sha256"]:
        raise RepairError("integrity_failed",
                          "Archived baseline sha256 mismatch")
    lineage = {
        "baseline_sha256": record["baseline_sha256"],
        "candidate_sha256": sha(candidate_bin),
        "target_rel": fw["target"],
        "plan_sha256": canonical_json_sha256(plan),
        "tests_sha256": canonical_json_sha256(tests),
        "checks_sha256": canonical_json_sha256(fw["checks"]),
    }
    lineage_status = "legacy_manifest_missing"
    patch_record: dict | None = None
    if manifest is not None:
        schema = manifest.get("schema")
        if schema == 1:
            differences = [key for key, value in lineage.items()
                           if key != "tests_sha256"
                           and manifest.get(key) != value]
            accepted_test_hashes = {
                canonical_json_sha256(validated_tests),
                canonical_json_sha256(tests),
            }
            if manifest.get("tests_sha256") not in accepted_test_hashes:
                differences.append("tests_sha256")
            if differences:
                raise RepairError(
                    "integrity_failed",
                    f"Run lineage mismatch: {differences}")
            lineage_status = "legacy_schema_1"
        elif schema in {2, FIRMWARE_MANIFEST_SCHEMA}:
            required_manifest_fields = {
                "schema", "baseline_sha256", "candidate_sha256",
                "target_rel", "plan_sha256", "tests_sha256",
                "checks_sha256", "accepted_round", "file_sha256",
            }
            if schema == FIRMWARE_MANIFEST_SCHEMA:
                required_manifest_fields.add("rootfs_manifest_sha256")
            if set(manifest) != required_manifest_fields:
                raise RepairError("integrity_failed",
                                  "Run lineage manifest fields are invalid")
            differences = [key for key, value in lineage.items()
                           if manifest.get(key) != value]
            if differences:
                raise RepairError(
                    "integrity_failed",
                    f"Run lineage mismatch: {differences}")
            accepted_round = manifest.get("accepted_round")
            if not isinstance(accepted_round, str) or not accepted_round:
                raise RepairError("integrity_failed",
                                  "Accepted round path is invalid")
            round_dir = (root / accepted_round).resolve()
            try:
                round_dir.relative_to(root)
            except ValueError as exc:
                raise RepairError("integrity_failed",
                                  "Accepted round is outside the run") from exc
            patch_record = _read_integrity_json(
                round_dir / "patch-record.json", "patch record")
            current_files = firmware_manifest_files(
                root, round_dir, patch_record, stored_config,
                include_rootfs_manifest=(
                    schema == FIRMWARE_MANIFEST_SCHEMA))
            verify_manifest_file_hashes(
                root, manifest, set(current_files))
            if schema == FIRMWARE_MANIFEST_SCHEMA:
                archived_rootfs = _read_integrity_json(
                    root / "baseline" / "rootfs-manifest.json",
                    "rootfs manifest")
                if canonical_json_sha256(archived_rootfs) != \
                        manifest["rootfs_manifest_sha256"]:
                    raise RepairError(
                        "integrity_failed",
                        "Archived rootfs manifest digest changed")
                current_rootfs = rootfs_manifest(Path(fw["rootfs"]))
                changes = rootfs_manifest_changes(
                    archived_rootfs, current_rootfs)
                if changes:
                    raise RepairError(
                        "integrity_failed",
                        "Firmware rootfs changed since acceptance: "
                        + ", ".join(changes))
                lineage_status = "schema_3_rootfs_bound"
            else:
                lineage_status = "schema_2_bound"
        else:
            raise RepairError("integrity_failed",
                              f"Unsupported run lineage schema: {schema!r}")
    # Every invocation gets a new session and sockets. A fixed directory can
    # retain admin.sock after an interrupted verification and report readiness
    # for a process that belongs to an older invocation.
    verification_id = (time.strftime("%Y%m%d-%H%M%S") + "-" +
                       uuid.uuid4().hex[:8])
    cleanup_errors: list[str] = []
    verification_logs = root / "verification" / verification_id
    qemu_user_dir = stored_config.get("repair", {}).get("firmware_qemu_user_dir")
    with _verification_session(root, verification_id, fw, qemu_user_dir,
                               cleanup_errors) as (session, launcher):
        deadline = time.monotonic() + float(fw.get("total_timeout_seconds", 1800))
        if event is not None:
            event("session-start")
        launcher.start(deadline=deadline)
        control = SessionControl(session)
        control.deadline = deadline
        if control.target_sha() != record["baseline_sha256"]:
            raise RepairError("integrity_failed",
                              "Fresh session target differs from run baseline")
        if event is not None:
            event("session-ready")
        # The fresh session boots the FACTORY bytes; deploy the archived
        # candidate before judging it (acceptance-grade replay).
        from .equivalence_cases import equivalence_evidence_from_run
        from .verify import redeploy_and_verify
        eq_evidence = equivalence_evidence_from_run(root, fw, patch_record)
        verification = redeploy_and_verify(
            control, baseline=baseline_path,
            candidate=candidate_bin, checks=fw["checks"], plan=plan,
            tests=tests,
            logs=verification_logs,
            target_rel=fw["target"],
            exit_timeout=float(fw.get("poc_request_timeout", 10)),
            deadline=deadline,
            default_protocol=fw.get("protocol",
                                    HTTP_ASCII_GET_HEAD_PORT80),
            equivalence_evidence=eq_evidence, patch_record=patch_record,
            progress=(None if event is None
                      else lambda stage: event(f"verification:{stage}")))
        verification["lineage_status"] = lineage_status
    if cleanup_errors:
        verification["cleanup_warnings"] = cleanup_errors
        verification["status"] = "verified_with_cleanup_warnings"
    else:
        verification["status"] = (
            "verified_legacy_unbound" if manifest is None else "verified")
    return verification


def record_baseline_bytes(root: Path, record: dict) -> Path:
    """Baseline bytes for the fresh verification session.

    The run archived its session baseline under baseline/<target-name>;
    fall back to the factory rootfs target when that copy is unavailable."""
    fw = json.loads((root / "config.json").read_text(encoding="utf-8"))["firmware"]
    archived = root / "baseline" / Path(fw["target"]).name
    if archived.is_file():
        if sha(archived) != record.get("baseline_sha256"):
            raise RepairError("integrity_failed",
                              "Archived baseline sha256 mismatch")
        return archived
    factory = Path(fw["rootfs"]) / fw["target"]
    if factory.is_file():
        if sha(factory) != record.get("baseline_sha256"):
            raise RepairError("integrity_failed",
                              "Factory baseline sha256 mismatch")
        return factory
    raise RepairError("integrity_failed", "Baseline bytes unavailable")
