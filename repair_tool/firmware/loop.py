"""Deterministic firmware repair session host and offline verifier.

``FirmwareWorkflow`` owns session lifecycle, PoC reproduction, baseline checks,
test generation, candidate building/deployment, rollback/redeploy sealing, and
offline run re-verification (``repair verify``). Autonomous causal reasoning,
endpoint trigger-path discovery, Managed Rule selection, and iterative 3D
verification are orchestrated by ``agent_workflow.AgenticFirmwareWorkflow``.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
import copy
from functools import partial
import inspect
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
import uuid

from .. import __version__
from ..arch.registry import architecture_backend
from ..config import RepairError, model_secret, public_config
from ..model import ModelClient, redact_data
from ..storage import save_json, sha
from .baseline_checks import ensure_and_run_baseline_checks
from .equivalence_cases import callee_sites_for_patched_callers, enrich_equivalence_evidence
from .evidence import EvidenceLedger, register_runtime_exits
from .implant import build_candidate
from .manifest import (
    canonical_json_sha256,
    firmware_manifest_files,
    rootfs_manifest,
    rootfs_manifest_changes,
    verify_manifest_file_hashes,
)
from .plan import plan_prompt, transport_note, validate_plan
from .protocol import HTTP_ASCII_GET_HEAD_PORT80
from .reporting import render_html as _render_html, software_lineage
from .rehost import SessionControl, SessionLock, SessionSupervisor, restore
from .reproduce import reproduce_and_report
from .profiles.generic_daemon import resolve_fault_debug_settings
from .profiles.registry import resolve_profile
from .session.filesystem import (
    remove_session_tree as _remove_session_tree,
    unlink_session_alias,
    unix_socket_supported as _unix_socket_supported,
)
from .site_probe import SiteProbeMixin, parse_site_address
from .tests import (
    baseline_oracle,
    required_trigger_scenarios,
    split_holdouts,
    tests_prompt,
    validate_tests,
)
from .verify import redeploy_and_verify, run_fixed_checks, verify_candidate
from .vuln_signature import write_run_vuln_signature

FIRMWARE_MANIFEST_SCHEMA = 3
_UNIX_SOCKET_MAX_BYTES = 103
MEMORY_FAULT_SIGNALS = frozenset({"SIGSEGV", "SIGABRT", "SIGBUS", "SIGILL", "SIGFPE"})
FAULT_CONTEXT_FIELDS = (
    "pc", "pc_hex", "ra", "ra_hex", "sp", "sp_hex", "fp", "fp_hex",
    "fault_address", "fault_address_hex", "signal", "signal_name",
    "exit_code", "registers", "arch", "target_offset", "target_offset_hex",
)
FEEDBACK_EXIT_FIELDS = frozenset({
    "pid", "label", "program", "sha256", "exit_code", "signal",
    "signal_name", "intentional", "source", "observed_at", "phase",
    "identity_confirmed", "launch_id",
})


class FirmwareWorkflow(SiteProbeMixin):
    """Deterministic firmware session host shared by AgenticFirmwareWorkflow and CLI tools."""

    _query_address = staticmethod(parse_site_address)

    @classmethod
    def _loop_attr(cls, name: str, default):
        """Resolve a possibly monkeypatched symbol from the workflow module."""
        module = sys.modules.get(cls.__module__)
        return getattr(module, name, default) if module is not None else default

    def __init__(self, cfg: dict, model_factory=ModelClient):
        """Initialize paths, profile backend, and runtime handles for one firmware run."""
        self.cfg = cfg
        fw = cfg["firmware"]
        self.root = Path(cfg["output"]["directory"]) / (
            time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
        )
        self.root.mkdir(parents=True, exist_ok=True)
        self.model_factory = model_factory
        self.model = None
        self.profile = resolve_profile(cfg["firmware"]["adapter"])
        self.architecture_backend = architecture_backend(self.profile.architecture)
        self.plan: dict | None = None
        self.reproduction: dict | None = None
        self.tests: list[dict] = []
        self.holdout: list[dict] = []
        self.ledger: EvidenceLedger | None = None
        self.session_dir = self.root / "session"
        self.native_session_dir: Path | None = None
        self.baseline_bytes = self.root / "baseline" / Path(fw["target"]).name
        self.baseline_elf = self.baseline_bytes
        self.lock: SessionLock | None = None
        self.launcher: SessionSupervisor | None = None
        self.control: SessionControl | None = None
        self.report: dict = {
            "run_id": self.root.name,
            "version": __version__,
            "kind": "firmware",
            "status": "running",
            "stages": [],
            "rounds": [],
            "warnings": [],
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "software_lineage": software_lineage(),
        }
        self.started = time.monotonic()
        self.deadline = self.started + fw["total_timeout_seconds"]
        self._last_equivalence_evidence: dict | None = None

    def event(self, stage: str, **details) -> None:
        """Append a timestamped stage event to the run report."""
        self.report["stage"] = stage
        self.report["stages"].append({"stage": stage, "time": time.time(), **details})
        save_json(self.root / "report.json", self.report)
        print(f"[{self.root.name}] {stage}", flush=True)

    def check_deadline(self) -> None:
        """Raise RepairError when the overall firmware time budget has expired."""
        if time.monotonic() > self.deadline:
            raise RepairError("infrastructure_failed", "firmware.total_timeout_seconds exceeded")

    def ask(
        self,
        stage: str,
        payload: dict,
        directory: Path,
        *,
        deadline: float | None = None,
        max_output_tokens: int | None = None,
        reasoning_effort: str | None = None,
    ) -> dict:
        """Send one structured model call with shared deadlines and persistence."""
        self.check_deadline()
        if reasoning_effort is None:
            reasoning_effort = self.cfg["model"].get("reasoning_effort")
        effective_deadline = min(self.deadline, deadline) if deadline is not None else self.deadline
        parameters = tuple(inspect.signature(self.model.ask).parameters.values())
        accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in parameters)
        names = {p.name for p in parameters}
        kwargs: dict = {}
        if accepts_kwargs or "deadline" in names:
            kwargs["deadline"] = effective_deadline
        if max_output_tokens is not None and (accepts_kwargs or "max_output_tokens" in names):
            kwargs["max_output_tokens"] = max_output_tokens
        if reasoning_effort is not None and (accepts_kwargs or "reasoning_effort" in names):
            kwargs["reasoning_effort"] = reasoning_effort
        try:
            return self.model.ask(stage, payload, directory, **kwargs)
        except RepairError as exc:
            if (
                deadline is not None
                and deadline < self.deadline
                and time.monotonic() >= deadline
                and exc.status == "infrastructure_failed"
            ):
                raise RepairError("stage_timeout", f"{stage} exceeded its firmware stage time budget") from exc
            raise

    def _stage_deadline(self, setting: str) -> float:
        return min(self.deadline, time.monotonic() + float(self.cfg["repair"][setting]))

    def feedback(self, stage: str, exc: Exception, attempts: list, data=None) -> dict:
        """Summarize stage failures while keeping controller diagnostics local."""
        del data
        status = getattr(exc, "status", "error")
        error = str(exc) if status == "model_output_invalid" else "The submitted model output was invalid"
        attempts.append({"category": status, "error": error})
        return {"stage": stage, "error": error, "previous_attempts": attempts[-2:]}

    def _apply_gdbstub_observation_budget(self) -> None:
        config = self.profile.supervisor_config or {}
        enabled, port = resolve_fault_debug_settings(config)
        if enabled or port:
            self.cfg["firmware"]["poc_request_timeout"] = max(
                float(self.cfg["firmware"]["poc_request_timeout"]), 30.0
            )

    def _augment_missing_fault_context(self, attempt: int) -> None:
        summary_path = self.root / "reproduce" / str(attempt) / "fault-summary.json"
        reproduction_path = self.root / "reproduce" / str(attempt) / "reproduction.json"
        if not summary_path.is_file():
            return
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        normalized = self._normalized_fault_summary(summary)
        if normalized.get("outcome") != "fatal_exit" or isinstance(summary.get("debug_context"), dict):
            return
        profile_name = str(getattr(self.profile, "name", "") or "")
        profile_aliases = tuple(getattr(self.profile, "aliases", ()) or ())
        is_dir825 = (
            profile_name == "dir825"
            or "dir825" in profile_aliases
            or profile_name.startswith("dlink/dir825")
        )
        if getattr(self.profile, "source", "") != "auto" and not is_dir825:
            return
        fw = getattr(self, "cfg", {}).get("firmware", {})
        proc_target = getattr(self.profile, "process_target", "") or fw.get("target")
        if fw.get("target") != proc_target:
            return

        diagnostic_dir = self.root / "reproduce" / "fault-context-replay"
        baseline_sha = self.reproduction.get("target_start", {}).get("sha256")
        old_timeout = getattr(self.control, "timeout", None)
        diagnostic: dict = {
            "schema": "fault-context-replay-v1",
            "mode": "qemu-cpu-snapshot-target-elf",
            "requested": True,
        }
        unsupported = False
        try:
            self.event("fault-context-replay")
            self.control.restart_debug(self.lock.id if self.lock else None, fault_debug=True, fault_debug_port=0)
            if old_timeout is not None:
                self.control.timeout = max(float(old_timeout), 90.0)
            replay = reproduce_and_report(
                self.control,
                self.plan,
                diagnostic_dir,
                exit_timeout=max(float(self.cfg["firmware"]["poc_request_timeout"]), 90.0),
                transaction=self.lock.id if self.lock else None,
                deadline=self.deadline,
            )
            replay_summary_path = diagnostic_dir / "fault-summary.json"
            try:
                replay_summary = json.loads(replay_summary_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                replay_summary = {}
            context = self._neutral_fault_context(replay_summary.get("debug_context"))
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
                        item.setdefault("exit_record", {})["debug_context"] = context
                        break
                save_json(reproduction_path, self.reproduction)
                save_json(summary_path, summary)
                self.event("fault-context-replayed", context_collected=True)
        except (RepairError, OSError, ValueError) as exc:
            unsupported = "unknown command restart_debug" in str(exc)
            diagnostic.update({"confirmed": False, "error": str(exc)[:1000]})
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
                        self.lock.id if self.lock else None, fault_debug=False, fault_debug_port=0
                    )
                    if baseline_sha is not None and self.control.target_sha() != baseline_sha:
                        raise RepairError("integrity_failed", "Fault-context diagnostic changed the target bytes")
                except (RepairError, OSError, ValueError) as exc:
                    diagnostic["restore_error"] = str(exc)[:1000]
                    save_json(diagnostic_dir / "diagnostic-replay.json", diagnostic)
                    raise
        save_json(diagnostic_dir / "diagnostic-replay.json", diagnostic)

    def prepare(self) -> None:
        """Prepare input snapshots and start the isolated rehosted firmware session."""
        fw = self.cfg["firmware"]
        self.event("prepare")
        self._apply_gdbstub_observation_budget()
        save_json(self.root / "config.json", public_config(self.cfg))
        poc = Path(self.cfg["poc"]["path"])
        if not poc.is_file():
            raise RepairError("preparation_failed", f"PoC not found: {poc}")
        poc_copy = self.root / "inputs" / "poc" / poc.name
        poc_copy.parent.mkdir(parents=True, exist_ok=True)
        poc_copy.write_bytes(poc.read_bytes())
        save_json(self.root / "baseline" / "rootfs-manifest.json", rootfs_manifest(Path(fw["rootfs"])))
        socket_too_long = len(os.fsencode(self.session_dir / "admin.sock")) > _UNIX_SOCKET_MAX_BYTES
        if socket_too_long or not _unix_socket_supported(self.root):
            native = Path(tempfile.mkdtemp(prefix="repair-session-"))
            self.session_dir = native
            self.native_session_dir = native
            try:
                (self.root / "session").symlink_to(native, target_is_directory=True)
            except OSError:
                pass
            save_json(self.root / "session-location.json", {
                "session_dir": str(native),
                "note": (
                    "AF_UNIX path length exceeded sun_path limit; session staged natively"
                    if socket_too_long
                    else "run directory lacks AF_UNIX support; session staged natively"
                ),
            })
        self.launcher = SessionSupervisor(
            Path(fw["rootfs"]),
            self.session_dir,
            adapter=fw["adapter"],
            fault_debug_port=(int(fw.get("fault_debug_port")) if fw.get("fault_debug_port") else None),
            qemu_user_dir=self.cfg.get("repair", {}).get("firmware_qemu_user_dir"),
            **({"base_rootfs": fw["base_rootfs"]} if fw.get("base_rootfs") else {}),
        )
        self.launcher.start(deadline=self.deadline)
        self.lock = SessionLock(self.session_dir)
        self.lock.acquire("firmware-repair")
        self.control = SessionControl(self.session_dir)
        self.control.deadline = self.deadline
        target0 = self.control.current_target()
        self.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
        self.baseline_bytes.write_bytes((self.session_dir / "rootfs" / fw["target"]).read_bytes())
        save_json(self.root / "baseline" / "identity.json", target0)
        self.model = self.model_factory(self.cfg, self.root)
        self.event("session-ready")

    def analyze_and_reproduce(self) -> None:
        """Analyze the PoC (declarative fast path or model plan-execute loop) and confirm reproduction."""
        fw = self.cfg["firmware"]
        poc_input_path = self.root / "inputs" / "poc" / Path(self.cfg["poc"]["path"]).name
        poc_text = poc_input_path.read_text(errors="replace")
        authoritative = self._authoritative_poc_plan(poc_text, poc_input_path)
        if authoritative is not None:
            self.plan = authoritative
            save_json(self.root / "poc-analysis" / "plan.json", self.plan)
            save_json(self.root / "poc-analysis" / "controller-plan.json", {
                "schema": "controller-declared-poc-plan-v1",
                "plan": self.plan,
                "reason": "PoC build_plan validated; model transcription skipped",
            })
            self.event("reproduce")
            for attempt in range(2):
                try:
                    self.reproduction = reproduce_and_report(
                        self.control,
                        self.plan,
                        self.root / "reproduce" / f"{attempt + 1}",
                        exit_timeout=float(fw["poc_request_timeout"]),
                        transaction=self.lock.id,
                        deadline=self.deadline,
                    )
                    break
                except RepairError as exc:
                    if exc.status != "reproduction_failed" or attempt == 1:
                        raise
                    self._restart_on_baseline()
            self._augment_missing_fault_context(1)
            register_runtime_exits(self.ledger_for_target(), self.control.target_exits())
            self._restart_on_baseline(expected_sha=self.reproduction["target_start"]["sha256"])
            return

        if len(poc_text) > 20000:
            poc_text = poc_text[:20000] + "\n... (truncated)"
        payload = plan_prompt(poc_text, transport_note())
        attempts: list = []
        max_joint_attempts = 4
        poc_reasoning_effort = self.cfg["repair"].get("firmware_poc_reasoning_effort")
        for attempt in range(1, max_joint_attempts + 1):
            self.event("poc-analysis" if attempt == 1 else f"replan-{attempt - 1}")
            data = None
            try:
                data = self.ask(
                    "poc-analysis",
                    payload,
                    self.root / "poc-analysis" / str(attempt),
                    max_output_tokens=int(self.cfg["repair"].get("firmware_conclusion_max_output_tokens", 24576)),
                    reasoning_effort=poc_reasoning_effort,
                )
                self.plan = validate_plan(data)
                save_json(self.root / "poc-analysis" / "plan.json", self.plan)
            except RepairError as exc:
                if exc.status == "infrastructure_failed":
                    raise
                fallback = self._simple_repeated_request_plan(poc_text)
                if fallback is not None:
                    self.plan = fallback
                    save_json(self.root / "poc-analysis" / "plan.json", self.plan)
                    save_json(self.root / "poc-analysis" / f"controller-plan-{attempt}.json", {
                        "schema": "controller-repeated-request-plan-v1",
                        "plan": self.plan,
                        "reason": "model retyped or framed the repeated input",
                    })
                else:
                    payload = {**payload, "feedback": self.feedback("poc-analysis", exc, attempts, data)}
                    continue
            self.event("reproduce")
            try:
                self.reproduction = reproduce_and_report(
                    self.control,
                    self.plan,
                    self.root / "reproduce" / str(attempt),
                    exit_timeout=float(fw["poc_request_timeout"]),
                    transaction=self.lock.id,
                    deadline=self.deadline,
                    length_differential=bool(self.cfg["repair"].get("firmware_length_differential", False)),
                    length_probe_limit=int(self.cfg["repair"].get("firmware_length_probe_limit", 8)),
                )
            except RepairError as exc:
                observation = self._reproduction_observation()
                attempts.append({
                    "category": exc.status,
                    "error": str(exc)[:1500],
                    "observation": observation,
                    "details": exc.details if isinstance(getattr(exc, "details", None), dict) else {},
                })
                save_json(self.root / "reproduce" / "reproduction-attempts.json", attempts)
                payload = {
                    **payload,
                    "feedback": {
                        "stage": "reproduce",
                        "error": str(exc)[:1500],
                        "observation": observation,
                        "details": attempts[-1]["details"],
                        "previous_attempts": attempts[-2:],
                    },
                }
                self._restart_on_baseline()
                continue
            self._augment_missing_fault_context(attempt)
            register_runtime_exits(self.ledger_for_target(), self.control.target_exits())
            self._restart_on_baseline(expected_sha=self.reproduction["target_start"]["sha256"])
            return
        error = RepairError(
            "reproduction_failed",
            f"Model could not reproduce the fault from the PoC after {max_joint_attempts} plan/execute attempts",
        )
        error.details = {"attempts": attempts}
        raise error

    @staticmethod
    def _authoritative_poc_plan(poc_text: str, poc_path: Path | None = None) -> dict | None:
        try:
            document = json.loads(poc_text)
        except ValueError:
            document = FirmwareWorkflow._python_build_plan_document(poc_text, poc_path)
            if document is None:
                return None
        if not isinstance(document, dict):
            return None
        build_plan = document.get("build_plan")
        if not isinstance(build_plan, dict) or "requests" not in build_plan:
            return None
        plan = {
            key: value for key, value in build_plan.items()
            if key in {"protocol", "analysis", "requests", "confirmations", "confirmation", "outcome", "marker"}
        }
        if not isinstance(plan.get("analysis"), str) or not plan["analysis"].strip():
            intent = document.get("intent")
            summary = f"Declared PoC build_plan for {document.get('cve') or 'target'}" if document.get("cve") else "Declared PoC build_plan"
            if isinstance(intent, dict):
                summary += f": {intent.get('method', '')} {intent.get('path', '')} ({intent.get('protocol_family', '')})".rstrip()
            plan["analysis"] = summary[:4000]
        try:
            return validate_plan(plan)
        except RepairError:
            return None

    @staticmethod
    def _python_build_plan_document(poc_text: str, poc_path: Path | None) -> dict | None:
        if "def build_plan" not in poc_text or poc_path is None or not poc_path.is_file():
            return None
        import importlib.util

        spec = importlib.util.spec_from_file_location("repair_declared_poc", poc_path)
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
            build_plan = getattr(module, "build_plan", None)
            if not callable(build_plan):
                return None
            plan = build_plan()
        except Exception:  # Case-provided declarative helper may raise arbitrary errors.
            return None
        return {"build_plan": plan} if isinstance(plan, dict) else None

    @staticmethod
    def _simple_repeated_request_plan(poc_text: str) -> dict | None:
        match = re.search(r'b"(GET|HEAD) ([^"]*)"\s*\+\s*b"([^"]+)"\s*\*\s*(\d+)', poc_text)
        if match is None:
            return None
        method, prefix, text, count_text = match.groups()
        try:
            count = int(count_text)
        except ValueError:
            return None
        if count < 256 or not prefix.endswith("/") or len(text) != 1 or not text.isascii() or not text.isprintable():
            return None
        control_count = max(1, min(64, count // 20))
        return {
            "analysis": f"Controller parsed the PoC's literal {method} request with {count} repeated {text!r} bytes.",
            "requests": [
                {"id": "control_short_uri", "method": method, "path": prefix + text * control_count, "expect": "response"},
                {"id": "trigger_long_uri", "method": method, "path": prefix + text * count, "expect": "fatal_exit"},
            ],
            "confirmations": ["trigger_long_uri"],
        }

    def validate_baseline_checks(self) -> None:
        """Synthesize missing checks deterministically, then validate on the original baseline."""
        self.event("baseline-fixed-checks")
        baseline_sha = sha(self.baseline_bytes)
        if not self._baseline_target_is_live(baseline_sha):
            self._restart_on_baseline(expected_sha=baseline_sha)
        result = ensure_and_run_baseline_checks(
            self.control,
            self.cfg,
            root=self.root,
            logs=self.root / "baseline" / "fixed-checks",
            plan=self.plan,
            report=self.report,
            deadline=self.deadline,
            fixed_checks_runner=run_fixed_checks,
        )
        self.report["baseline_checks"] = result
        save_json(self.root / "report.json", self.report)

    def fault_summary(self) -> dict:
        """Return the latest confirmed reproduction fault summary."""
        legacy = self.root / "reproduce" / "fault-summary.json"
        if legacy.is_file():
            return self._normalized_fault_summary(json.loads(legacy.read_text(encoding="utf-8")))
        base = self.root / "reproduce"
        try:
            attempt_dirs = [p for p in base.iterdir() if p.is_dir()]
        except OSError:
            attempt_dirs = []
        for attempt_dir in sorted(attempt_dirs, reverse=True):
            path = attempt_dir / "fault-summary.json"
            if path.is_file():
                return self._normalized_fault_summary(json.loads(path.read_text(encoding="utf-8")))
        raise RepairError("preparation_failed", "No fault summary; reproduction never confirmed")

    @staticmethod
    def _normalized_fault_summary(summary: dict) -> dict:
        if not isinstance(summary, dict) or summary.get("outcome"):
            return summary
        exit_record = summary.get("exit_record")
        signals = {
            summary.get("signal"),
            exit_record.get("signal_name") if isinstance(exit_record, dict) else None,
            exit_record.get("signal") if isinstance(exit_record, dict) else None,
        }
        if signals & MEMORY_FAULT_SIGNALS:
            summary = dict(summary)
            summary["outcome"] = "fatal_exit"
        return summary

    @staticmethod
    def _neutral_fault_context(context) -> dict | None:
        if not isinstance(context, dict) or not context:
            return None
        clean = {key: context[key] for key in FAULT_CONTEXT_FIELDS if key in context}
        return clean or None

    @classmethod
    def _neutral_launch_exit(cls, record: dict) -> dict:
        clean = {
            key: record.get(key)
            for key in ("pid", "program", "signal", "signal_name", "exit_code", "phase", "launch_id", "identity_confirmed", "intentional")
            if record.get(key) is not None
        }
        context = cls._neutral_fault_context(record.get("debug_context"))
        if context is not None:
            clean["debug_context"] = context
        return clean

    def _reproduction_observation(self) -> dict:
        base = self.root / "reproduce"
        paths: list[Path] = []
        try:
            paths.extend(sorted((p for p in base.iterdir() if p.is_dir()), reverse=True))
        except OSError:
            pass
        paths.append(base / "reproduction.json")
        for directory in paths:
            path = directory / "reproduction.json" if directory.is_dir() else directory
            if path.is_file():
                try:
                    detail = json.loads(path.read_text(encoding="utf-8"))
                except ValueError:
                    continue
                return {
                    "requests": detail.get("requests", []),
                    "missing": detail.get("missing", []),
                    "control_failures": detail.get("control_failures", []),
                }
        return {}

    def _restart_on_baseline(self, expected_sha: str | None = None) -> None:
        if self.control is None:
            return
        try:
            self._restart_baseline_once(expected_sha)
        except RepairError as first_exc:
            failure = getattr(first_exc, "failure", None)
            if not (isinstance(failure, dict) and failure.get("kind") == "target_start_failed"):
                raise
            first_exit = failure.get("exit")
            self.report.setdefault("warnings", []).append({
                "stage": "baseline-restart",
                "category": "target_start_failed",
                "attempt": 1,
                "retried": True,
                "reason": failure.get("reason"),
                "launch_id": failure.get("launch_id"),
                "expected_sha256": failure.get("expected_sha256"),
                **({"exit": self._neutral_launch_exit(first_exit)} if isinstance(first_exit, dict) else {}),
            })
            save_json(self.root / "report.json", self.report)
            self._restart_baseline_once(expected_sha)

    def _restart_baseline_once(self, expected_sha: str | None) -> None:
        self.control.restart(transaction=self.lock.id if self.lock else None)
        if expected_sha is not None and self.control.target_sha() != expected_sha:
            raise RepairError("integrity_failed", "Service restart after reproduction changed the target bytes")

    def _baseline_target_is_live(self, expected_sha: str) -> bool:
        if self.control is None:
            return False
        try:
            return self.control.current_target().get("sha256") == expected_sha
        except (RepairError, OSError):
            return False

    def ledger_for_target(self) -> EvidenceLedger:
        """Return the append-only evidence ledger bound to the baseline target bytes."""
        fw = self.cfg["firmware"]
        target = self.baseline_bytes if self.baseline_bytes.is_file() else self.session_dir / "rootfs" / fw["target"]
        if self.ledger is None:
            self.ledger = EvidenceLedger(self.root / "evidence", target)
        return self.ledger

    @staticmethod
    def _normalize_baseline_http_expectations(tests: list[dict], oracle: dict) -> list[dict]:
        by_id = {test["id"]: test for test in tests}
        changes: list[dict] = []
        for result in oracle.get("results", []):
            test = by_id.get(result.get("id"))
            if test is None or test.get("kind") not in {"regression", "independent"}:
                continue
            if test.get("expect") != "pass" or "steps" in test or test.get("response") is None:
                continue
            status = result.get("http_status")
            expected = test["response"].get("statuses", [])
            if (
                result.get("reason") != "HTTP response assertion failed"
                or result.get("passed") is not False
                or type(status) is not int
                or status in expected
            ):
                continue
            test["response"]["statuses"] = [status]
            changes.append({
                "id": test["id"],
                "kind": test["kind"],
                "from_statuses": list(expected),
                "to_status": status,
                "evidence": "complete HTTP baseline response",
            })
        return changes

    @staticmethod
    def _canonicalize_repeated_trigger(data: dict, scenarios: list[dict]) -> list[dict]:
        tests = data.get("tests") if isinstance(data, dict) else None
        if (
            not isinstance(tests, list)
            or len(scenarios) != 1
            or not isinstance(scenarios[0], dict)
            or scenarios[0].get("steps") is not None
        ):
            return []
        scenario = scenarios[0]
        required = scenario.get("request")
        if not isinstance(required, dict) or "path" not in required:
            return []
        vulnerability = [t for t in tests if isinstance(t, dict) and t.get("kind") == "vulnerability"]
        if len(vulnerability) != 1 or vulnerability[0].get("expect") != "fatal_exit":
            return []
        test = vulnerability[0]
        actual = test.get("request")
        if set(required) != {"method", "path"}:
            if (
                test.get("steps") is not None
                or not isinstance(actual, dict)
                or set(actual) != set(required)
                or any(actual.get(k) != required.get(k) for k in required if k != "xml_body")
                or test.get("protocol", HTTP_ASCII_GET_HEAD_PORT80) != scenario.get("protocol", HTTP_ASCII_GET_HEAD_PORT80)
            ):
                return []
            changed = actual.get("xml_body") != required.get("xml_body")
            test["request"] = dict(required)
            return [{
                "id": test.get("id"),
                "reason": "model retyped a long structured body",
                "from_body_chars": len(str(actual.get("xml_body", ""))),
                "to_body_chars": len(str(required.get("xml_body", ""))),
            }] if changed else []
        if (
            test.get("steps") is not None
            or not isinstance(actual, dict)
            or set(actual) != set(required)
            or actual == required
            or actual.get("method") != required.get("method")
            or test.get("protocol", HTTP_ASCII_GET_HEAD_PORT80) != scenario.get("protocol", HTTP_ASCII_GET_HEAD_PORT80)
        ):
            return []
        actual_path = actual.get("path")
        if isinstance(actual_path, str) and (actual_path == "<confirmed>" or actual_path.startswith("<confirmed")):
            test["request"] = dict(required)
            return [{
                "id": test.get("id"),
                "reason": "controller substituted confirmed long URI placeholder",
                "to_path_chars": len(str(required.get("path", ""))),
            }]

        def _repeated_path(path: object) -> tuple[str, int] | None:
            if not isinstance(path, str) or not path.startswith("/"):
                return None
            chars = path[1:]
            if not chars or len(set(chars)) != 1 or not chars.isascii() or not chars.isprintable() or chars.isspace():
                return None
            return chars[0], len(chars)

        left = _repeated_path(required.get("path"))
        right = _repeated_path(actual.get("path"))
        if left is None or right is None or left[0] != right[0]:
            return []
        if not 0.8 <= (right[1] / left[1]) <= 1.25:
            return []
        test["request"] = dict(required)
        return [{
            "id": test.get("id"),
            "reason": "model retyped a repeated long URI",
            "from_path_pattern": {"character": right[0], "length": right[1]},
            "to_path_pattern": {"character": left[0], "length": left[1]},
        }]

    def generate_tests(self) -> None:
        """Generate, validate, and baseline-confirm regression/vulnerability/independent tests."""
        self.event("generate-tests")
        fw = self.cfg["firmware"]
        note = (
            f"Controller fixed checks: {len(fw['checks'])} auto-recorded (never model-generated)"
            if "synthesized_baseline_checks" in self.report
            else f"Operator fixed checks: {len(fw['checks'])} configured (never model-generated)"
        )
        payload = tests_prompt(self.reproduction, note, self.plan)
        trigger_scenarios = required_trigger_scenarios(self.reproduction, self.plan)
        test_reasoning_effort = self.cfg["repair"].get("firmware_test_reasoning_effort")
        attempts: list = []
        baseline_observations: list[dict] = []
        test_attempts = max(1, int(self.cfg["repair"].get("firmware_test_max_attempts", 4)))
        last_error = ""
        for attempt in range(1, test_attempts + 1):
            data = None
            try:
                data = self.ask(
                    "generate-tests",
                    payload,
                    self.root / "test-generation" / str(attempt),
                    max_output_tokens=int(self.cfg["repair"].get("firmware_conclusion_max_output_tokens", 24576)),
                    reasoning_effort=test_reasoning_effort,
                )
                canonicalized = self._canonicalize_repeated_trigger(data, trigger_scenarios)
                if canonicalized:
                    save_json(
                        self.root / "test-generation" / str(attempt) / "trigger-canonicalization.json",
                        {"schema": "trigger-canonicalization-v1", "changes": canonicalized},
                    )
                tests = validate_tests(data, required_trigger_scenarios=trigger_scenarios)
                public_tests, holdout_tests = split_holdouts(tests)
                canonical_tests = public_tests + holdout_tests
                baseline_dir = self.root / "test-generation" / str(attempt) / "baseline"
                try:
                    baseline_oracle(
                        self.control,
                        canonical_tests,
                        baseline_dir,
                        exit_timeout=float(fw["poc_request_timeout"]),
                        baseline_sha=sha(self.baseline_bytes),
                        transaction=self.lock.id,
                        deadline=self.deadline,
                        reproduction=self.reproduction,
                    )
                except RepairError as exc:
                    if exc.status != "baseline_oracle_failed":
                        raise
                    initial_path = baseline_dir / "baseline-oracle.json"
                    if not initial_path.is_file():
                        raise
                    initial_oracle = json.loads(initial_path.read_text(encoding="utf-8"))
                    save_json(baseline_dir / "initial-baseline-oracle.json", initial_oracle)
                    changes = self._normalize_baseline_http_expectations(canonical_tests, initial_oracle)
                    if not changes:
                        raise
                    save_json(baseline_dir / "normalized-tests.json", {
                        "schema": "baseline-test-normalization-v1",
                        "changes": changes,
                    })
                    baseline_oracle(
                        self.control,
                        canonical_tests,
                        baseline_dir,
                        exit_timeout=float(fw["poc_request_timeout"]),
                        baseline_sha=sha(self.baseline_bytes),
                        transaction=self.lock.id,
                        deadline=self.deadline,
                        reproduction=self.reproduction,
                    )
                self.tests, self.holdout = public_tests, holdout_tests
                save_json(self.root / "generated-tests.json", canonical_tests)
                return
            except RepairError as exc:
                if exc.status == "infrastructure_failed":
                    raise
                feedback = self.feedback("generate-tests", exc, attempts, data)
                last_error = f"{exc.status}: {exc}"
                oracle_path = self.root / "test-generation" / str(attempt) / "baseline" / "baseline-oracle.json"
                if oracle_path.is_file():
                    try:
                        oracle = json.loads(oracle_path.read_text(encoding="utf-8"))
                        observations = [
                            {
                                "id": r["id"],
                                "kind": r.get("kind"),
                                "expect": r.get("expect"),
                                "observed_http_status": r.get("http_status"),
                                "observed_passed": r.get("passed"),
                                "reason": r.get("reason"),
                            }
                            for r in oracle.get("results", [])
                        ]
                        baseline_observations.extend(observations)
                        feedback["baseline_observations"] = observations
                    except ValueError:
                        pass
                if baseline_observations:
                    feedback["historical_baseline_observations"] = baseline_observations[-12:]
                payload = {**payload, "feedback": feedback}
        raise RepairError(
            "contract_information_required",
            f"Model tests failed validation or baseline oracle repeatedly; last error: {last_error}",
        )

    def implant(self, proposal: dict, round_dir: Path, *, deadline: float | None = None) -> dict:
        """Cross-compile and implant validated edits into a candidate ELF under *round_dir*."""
        fw = self.cfg["firmware"]
        stage_deadline = self._stage_deadline("firmware_repair_timeout_seconds") if deadline is None else min(self.deadline, deadline)
        clock = self._loop_attr("time", time)
        if clock.monotonic() >= stage_deadline:
            raise RepairError("stage_timeout", "repair exceeded its firmware stage time budget")
        target = self.session_dir / "rootfs" / fw["target"]
        expected_baseline_sha = sha(self.baseline_bytes)
        if sha(target) != expected_baseline_sha:
            raise RepairError("integrity_failed", "Live target no longer matches the archived baseline before candidate construction")
        save_json(round_dir / "proposal.json", proposal)
        try:
            built = self._loop_attr("build_candidate", build_candidate)(
                target, proposal["edits"], round_dir / "build", deadline=stage_deadline
            )
        except RepairError as exc:
            if exc.status == "infrastructure_failed" and clock.monotonic() >= stage_deadline:
                raise RepairError("stage_timeout", "repair exceeded its firmware stage time budget") from exc
            raise
        if built["record"].get("target_sha256") != expected_baseline_sha or sha(target) != expected_baseline_sha:
            raise RepairError("integrity_failed", "Live target changed during candidate construction")
        save_json(round_dir / "patch-record.json", built["record"])
        return built

    def _call_arguments_frame_capacity(self, answer: dict) -> int | None:
        if answer.get("op") not in {None, "call_arguments"} or not isinstance(answer.get("arguments"), list):
            return None
        output = next((
            arg for arg in answer["arguments"]
            if isinstance(arg, dict) and arg.get("name") in {"$a0", "r0", "x0", "rdi"} and arg.get("kind") in {"call_output_buffer", "register_offset"}
        ), None)
        if output is None:
            return None
        produced = output.get("produced_by")
        if isinstance(produced, dict) and str(produced.get("callee") or "").lower() == "memset":
            for arg in produced.get("arguments", []):
                if isinstance(arg, dict) and arg.get("register") == 6 and type(arg.get("value")) is int and arg["value"] > 0:
                    return int(arg["value"])
        try:
            with self.architecture_backend.analyze_elf(self.baseline_bytes) as analysis:
                capacity = analysis._stack_destination_capacity(answer)
        except (RepairError, OSError, ValueError):
            return None
        if (
            isinstance(capacity, dict)
            and capacity.get("decision") == "destination_stack_frame_established"
            and type(capacity.get("bytes")) is int
            and capacity["bytes"] > 0
        ):
            return int(capacity["bytes"])
        return None

    def _static_destination_capacity(self) -> int | None:
        try:
            entries = self.ledger_for_target().entries
        except (RepairError, AttributeError, OSError):
            return None
        patched = {
            parse_site_address(edit.get("site"))
            for edit in (getattr(self, "localization", None) or {}).get("selected_sites", [])
            if isinstance(edit, dict)
        } - {None}
        for site_filter in (patched, callee_sites_for_patched_callers(entries, patched)):
            if patched and not site_filter:
                continue
            for entry in reversed(entries):
                if (
                    not isinstance(entry, dict)
                    or entry.get("kind") not in {"model_query", "controller_query"}
                    or entry.get("status") not in {None, "answered"}
                    or not isinstance(entry.get("query"), dict)
                    or entry["query"].get("op") not in {"call_arguments", "argument_flow"}
                ):
                    continue
                site = parse_site_address(entry["query"].get("address") or entry["query"].get("site"))
                if site_filter and site not in site_filter:
                    continue
                answer = entry.get("answer")
                if not isinstance(answer, dict):
                    continue
                frame_cap = self._call_arguments_frame_capacity(answer)
                if frame_cap is not None:
                    return frame_cap
                for capacity in (
                    *(arg.get("capacity") for arg in answer.get("arguments", []) if isinstance(arg, dict)),
                    answer.get("destination_capacity"),
                    answer.get("capacity"),
                ):
                    if (
                        isinstance(capacity, dict)
                        and capacity.get("decision") == "destination_stack_frame_established"
                        and type(capacity.get("bytes")) is int
                        and capacity["bytes"] > 0
                    ):
                        return capacity["bytes"]
        return None

    def _argument_flow_sibling_fields(self) -> list[str]:
        siblings: list[str] = []
        try:
            entries = self.ledger_for_target().entries
        except (RepairError, AttributeError, OSError):
            return siblings
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("query"), dict):
                continue
            query = entry["query"]
            if query.get("op") in {"argument_flow", "request_source_dataflow"}:
                field = query.get("field") or query.get("text")
                if isinstance(field, str) and field and field not in siblings:
                    siblings.append(field)
        return siblings

    def _collect_equivalence_evidence(
        self,
        built: dict,
        fw: dict,
        *,
        site_contracts: dict[int, dict] | None = None,
    ) -> dict | None:
        eq_cfg = fw.get("equivalence_validation")
        if eq_cfg is False or (isinstance(eq_cfg, dict) and not eq_cfg.get("enabled", True)):
            return None
        evidence: dict = dict(eq_cfg) if isinstance(eq_cfg, dict) else {}
        evidence.pop("enabled", None)
        capacity = evidence.get("capacity")
        capacity_status = evidence.get("capacity_status")
        if capacity is None and isinstance(site_contracts, dict) and site_contracts:
            edited_sites = [
                int(e["site"]) for e in (built.get("record", {}).get("edits") or [])
                if isinstance(e, dict) and isinstance(e.get("site"), int)
            ]
            matched_contracts = [site_contracts[s] for s in edited_sites if s in site_contracts]
            pool = matched_contracts if matched_contracts else list(site_contracts.values())
            caps: list[int] = []
            authoritative = False
            for contract in pool:
                if not isinstance(contract, dict):
                    continue
                cap_val = contract.get("static_destination_capacity") or contract.get("destination_capacity")
                if isinstance(cap_val, int) and not isinstance(cap_val, bool) and cap_val > 0:
                    caps.append(cap_val)
                    if contract.get("capacity_authoritative"):
                        authoritative = True
            if caps:
                capacity = min(caps)
                capacity_status = "established" if authoritative else "established_static"
        if capacity is None:
            for edit in built.get("record", {}).get("edits", []):
                claim = edit.get("capacity_claim") if isinstance(edit, dict) else None
                if isinstance(claim, dict):
                    limit = claim.get("safe_write_limit") or claim.get("capacity_bytes")
                    if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0:
                        capacity = limit
                        capacity_status = "established"
                        break
        if capacity is None:
            capacity = self._static_destination_capacity()
            if capacity is not None:
                capacity_status = "established_static"
        if capacity is None:
            capacity_status = "not_established"
        evidence["capacity"] = capacity
        evidence["capacity_status"] = capacity_status
        if not evidence.get("sibling_fields"):
            evidence["sibling_fields"] = self._argument_flow_sibling_fields()
        rec = built.get("record", {})
        repro = getattr(self, "reproduction", None)
        ld = repro.get("length_differential") if isinstance(repro, dict) else None
        return enrich_equivalence_evidence(
            evidence,
            plan=getattr(self, "plan", None),
            edits=rec.get("edits") if isinstance(rec, dict) else None,
            artifacts=rec.get("artifacts") if isinstance(rec, dict) else None,
            length_differential=ld if isinstance(ld, dict) else None,
        )

    def deploy_and_verify(
        self,
        built: dict,
        round_dir: Path,
        *,
        site_contracts: dict[int, dict] | None = None,
    ) -> dict:
        """Deploy *built* into the session and execute functional, replay, test, and equivalence checks."""
        fw = self.cfg["firmware"]
        transaction = self.lock.id
        self.deploy_verified_target(
            built["candidate"],
            built["record"]["candidate_sha256"],
            phase="deploy_repair_candidate",
            layer="candidate",
            audit_path=round_dir / "probe-audit.jsonl",
        )
        logs = round_dir / "verify"
        full_observation = float(fw["poc_request_timeout"])
        eq_evidence = self._collect_equivalence_evidence(built, fw, site_contracts=site_contracts)
        if isinstance(eq_evidence, dict):
            self._last_equivalence_evidence = copy.deepcopy(eq_evidence)
        extra_kwargs: dict = {"patch_record": built["record"]}
        if eq_evidence is not None:
            extra_kwargs.update({
                "equivalence_evidence": eq_evidence,
                "baseline": self.baseline_bytes,
                "candidate": built["candidate"],
                "target_rel": fw["target"],
            })
        verification = self._loop_attr("verify_candidate", verify_candidate)(
            self.control,
            checks=fw["checks"],
            plan=self.plan,
            tests=self.tests,
            logs=logs,
            exit_timeout=full_observation,
            transaction=transaction,
            deadline=self.deadline,
            default_protocol=fw.get("protocol", HTTP_ASCII_GET_HEAD_PORT80),
            **extra_kwargs,
        )
        verification_summary: dict = {
            "fixed": verification["fixed"]["passed"],
            "replay_stable": verification["replay"]["stable_identity"],
            "tests": verification["tests"],
        }
        if "equivalence" in verification:
            verification_summary["equivalence"] = verification["equivalence"]
        return {
            "candidate_sha256": built["record"]["candidate_sha256"],
            "observation_seconds": full_observation,
            "verification": verification_summary,
        }

    def finalize(self, built: dict, round_dir: Path) -> None:
        """Execute rollback/redeploy verification and seal the accepted candidate lineage."""
        self.event("final-verification")
        fw = self.cfg["firmware"]
        last_eq = getattr(self, "_last_equivalence_evidence", None)
        verification = redeploy_and_verify(
            self.control,
            baseline=self.baseline_bytes,
            candidate=built["candidate"],
            checks=fw["checks"],
            plan=self.plan,
            tests=self.tests + self.holdout,
            logs=self.root / "final-verify",
            target_rel=fw["target"],
            transaction=self.lock.id,
            exit_timeout=float(fw["poc_request_timeout"]),
            deadline=self.deadline,
            default_protocol=fw.get("protocol", HTTP_ASCII_GET_HEAD_PORT80),
            equivalence_evidence=({**last_eq, "skip_mutation": True} if isinstance(last_eq, dict) else None),
            patch_record=built["record"],
            progress=lambda stage: self.event(f"final-verification:{stage}"),
        )
        record = built["record"]
        baseline_sha = sha(self.baseline_bytes)
        if record.get("target_sha256") != baseline_sha:
            raise RepairError("integrity_failed", "Candidate record is not bound to the archived baseline")
        artifacts = record.get("artifacts", [])
        artifact_hashes = [i.get("sha256") for i in artifacts if isinstance(i, dict) and isinstance(i.get("sha256"), str)]
        code_sha256: str | list[str] | None = (
            artifact_hashes[0] if len(artifact_hashes) == 1 else (artifact_hashes or None)
        )
        persisted_eq = (
            {k: v for k, v in last_eq.items() if k in ("capacity", "capacity_status", "sibling_fields", "trigger_field") and v is not None}
            if isinstance(last_eq, dict) else None
        )
        self.report.update({
            "status": "validated_candidate",
            "patch_record": {
                "sites": [e["site"] for e in record["edits"]],
                "implants": [{"site": i["site"], "vaddr": i["vaddr"], "size": i["size"]} for i in record["implants"]],
                "artifacts": artifacts,
                "code_sha256": code_sha256,
                "candidate_sha256": record["candidate_sha256"],
                "baseline_sha256": baseline_sha,
                **({"equivalence_evidence": persisted_eq} if persisted_eq else {}),
            },
            "final_verification": {
                "fixed_checks": verification["fixed"]["passed"],
                "replay_stable": verification["replay"]["stable_identity"],
                "tests": verification["tests"],
            },
        })
        save_json(self.root / "final" / "candidate.json", {
            "baseline_sha256": baseline_sha,
            "candidate_sha256": record["candidate_sha256"],
            "candidate_path": str(built["candidate"]),
            "patch_record": self.report["patch_record"],
            **({"equivalence_evidence": persisted_eq} if persisted_eq else {}),
        })
        shutil_copy_candidate(built["candidate"], self.root / "final" / Path(fw["target"]).name)
        rootfs_manifest_path = self.root / "baseline" / "rootfs-manifest.json"
        if not rootfs_manifest_path.is_file():
            save_json(rootfs_manifest_path, rootfs_manifest(Path(fw["rootfs"])))
        rootfs_manifest_data = _read_integrity_json(rootfs_manifest_path, "rootfs manifest")
        manifest = {
            "schema": FIRMWARE_MANIFEST_SCHEMA,
            "baseline_sha256": baseline_sha,
            "candidate_sha256": record["candidate_sha256"],
            "target_rel": fw["target"],
            "plan_sha256": canonical_json_sha256(self.plan),
            "tests_sha256": canonical_json_sha256(self.tests + self.holdout),
            "checks_sha256": canonical_json_sha256(fw["checks"]),
            "rootfs_manifest_sha256": canonical_json_sha256(rootfs_manifest_data),
            "accepted_round": round_dir.relative_to(self.root).as_posix(),
            "file_sha256": firmware_manifest_files(self.root, round_dir, record, self.cfg),
        }
        save_json(self.root / "final" / "manifest.json", manifest)
        save_json(self.root / "report.json", redact_data(self.report, model_secret(self.cfg)))
        (self.root / "final" / "report.html").write_text(_render_html(self.report), encoding="utf-8")

    def finish(self) -> None:
        """Close the session, restore an unaccepted candidate, and persist final artifacts."""
        fw = self.cfg["firmware"]
        if self.report.get("status") != "validated_candidate" and self.control:
            self.control.deadline = None
            try:
                restore(self.control, self.baseline_bytes, fw["target"], transaction=self.lock.id if self.lock else None)
            except RepairError as exc:
                original_status = self.report.get("status")
                self.report.setdefault("warnings", []).append({
                    "rollback_status": "failed",
                    "rollback_error": str(exc)[:4000],
                })
                if original_status in {None, "running"}:
                    self.report["status"] = "rollback_failed"
        if self.lock:
            self.lock.release()
        if self.launcher:
            self.launcher.stop()
        if self.session_dir is not None:
            session_report = self.session_dir / "report.json"
            if session_report.is_file():
                shutil.copy2(session_report, self.root / "session-report.json")
            for evidence_name in ("supervisor.log", "target-exits.jsonl"):
                evidence = self.session_dir / evidence_name
                if evidence.is_file():
                    shutil.copy2(evidence, self.root / evidence_name)
            shutil.rmtree(self.session_dir / "runtime" / "log", ignore_errors=True)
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
            try:
                unlink_session_alias(self.root / "session", native)
            except OSError as exc:
                self.report.setdefault("warnings", []).append({
                    "session_link_cleanup": "failed",
                    "session_link": str(self.root / "session"),
                    "error": str(exc)[:4000],
                })
        self.report["seconds"] = round(time.monotonic() - self.started, 3)
        self.report["model_calls"] = self.model.calls if self.model else []
        report = redact_data(self.report, model_secret(self.cfg))
        save_json(self.root / "report.json", report)
        final = self.root / "final"
        final.mkdir(exist_ok=True)
        save_json(final / "report.json", report)
        (final / "report.html").write_text(_render_html(report), encoding="utf-8")
        if report.get("status") == "validated_candidate":
            write_run_vuln_signature(self.root)
        print(f"Result: {report['status']}\nReport: {final / 'report.html'}", flush=True)


def shutil_copy_candidate(source: Path, destination: Path) -> None:
    """Create destination parents and copy the accepted candidate binary with metadata."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def _read_integrity_json(path: Path, label: str):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError) as exc:
        raise RepairError("integrity_failed", f"Cannot read {label}: {path.name}") from exc


def run_firmware_patch_site_hit_probe(
    cfg: dict,
    *,
    site: int,
    expected_hex: str | None,
    plan_path: Path,
) -> dict:
    """Probe one exact call site using a previously confirmed reproduction plan."""
    try:
        plan = validate_plan(json.loads(Path(plan_path).read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        raise RepairError("preparation_failed", f"Cannot read confirmed plan: {Path(plan_path).name}") from exc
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
            flow.control,
            flow.plan,
            flow.root / "reproduce" / "001",
            exit_timeout=float(cfg["firmware"]["poc_request_timeout"]),
            transaction=flow.lock.id,
            deadline=flow.deadline,
        )
        flow._restart_on_baseline(expected_sha=flow.reproduction["target_start"]["sha256"])
        observation = flow.patch_site_hit_probe(
            {"site": site, "expected_hex": expected_hex, "evidence": []},
            flow.root / "patch-site-hit-probe",
        )
        flow.report.update({
            "status": "patch_site_hit_probe_completed",
            "patch_site_hit_probe": observation,
        })
        return observation
    finally:
        flow.finish()


def _cleanup_with_warning(warnings: list[str], label: str, action: Callable[[], None]) -> None:
    try:
        action()
    except Exception as exc:  # Cleanup must retain primary errors and finish later callbacks.
        warnings.append(f"{label} failed: {exc}")


def _report_cleanup_warnings(logs: Path, warnings: list[str], _exc_type, error: BaseException | None, _traceback) -> None:
    if not warnings:
        return
    try:
        save_json(logs / "cleanup.json", {"warnings": warnings})
    except OSError as exc:
        warnings.append(f"cleanup report write failed: {exc}")
    if error is not None:
        error.add_note("; ".join(warnings))


@contextmanager
def _verification_session(
    root: Path,
    verification_id: str,
    fw: dict,
    qemu_user_dir: str | None,
    warnings: list[str],
) -> Iterator[tuple[Path, SessionSupervisor]]:
    logs = root / "verification" / verification_id
    link = root / "verification-sessions" / verification_id
    with ExitStack() as cleanup:
        cleanup.push(partial(_report_cleanup_warnings, logs, warnings))
        socket_too_long = len(os.fsencode(link / "admin.sock")) > _UNIX_SOCKET_MAX_BYTES
        native = socket_too_long or not _unix_socket_supported(root)
        if native:
            session = Path(tempfile.mkdtemp(prefix="repair-verification-"))
        else:
            session = link
            session.mkdir(mode=0o700, parents=True)
        cleanup.callback(_cleanup_with_warning, warnings, "session cleanup", partial(_remove_session_tree, session))
        if native:
            try:
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(session, target_is_directory=True)
            except OSError:
                pass
            else:
                cleanup.callback(_cleanup_with_warning, warnings, "session link cleanup", partial(unlink_session_alias, link, session))
            save_json(logs / "session-location.json", {
                "session_dir": str(session),
                "unix_socket_supported": not socket_too_long,
                "note": (
                    "AF_UNIX path length exceeded sun_path limit; verification used a native temporary session"
                    if socket_too_long
                    else "Run directory lacks AF_UNIX; verification used a native temporary session"
                ),
            })
        launcher = SessionSupervisor(
            Path(fw["rootfs"]),
            session,
            adapter=fw["adapter"],
            qemu_user_dir=qemu_user_dir,
            **({"base_rootfs": fw["base_rootfs"]} if fw.get("base_rootfs") else {}),
        )
        cleanup.callback(_cleanup_with_warning, warnings, "launcher stop", launcher.stop)
        yield session, launcher


def verify_firmware_run(root: Path, *, event: Callable[[str], None] | None = None) -> dict:
    """Independently re-verify an accepted firmware run in a fresh session (``repair verify``)."""
    root = Path(root).resolve()
    report = _read_integrity_json(root / "report.json", "run report")
    if report.get("kind") != "firmware":
        raise RepairError("preparation_failed", "Not a firmware run")
    if report.get("status") != "validated_candidate":
        raise RepairError("preparation_failed", "Run has no accepted candidate to verify")
    record = _read_integrity_json(root / "final" / "candidate.json", "candidate record")
    manifest_path = root / "final" / "manifest.json"
    manifest = _read_integrity_json(manifest_path, "run lineage manifest") if manifest_path.is_file() else None
    stored_config = _read_integrity_json(root / "config.json", "run config")
    fw = stored_config.get("firmware")
    if not isinstance(fw, dict):
        raise RepairError("integrity_failed", "Stored run config has no firmware section")
    try:
        from .case import validate_checks
        validate_checks(fw.get("checks"), protocol=fw.get("protocol", HTTP_ASCII_GET_HEAD_PORT80))
    except RepairError as exc:
        raise RepairError("integrity_failed", "Stored fixed checks failed validation") from exc
    candidate_bin = root / "final" / Path(fw["target"]).name
    candidate_path = record.get("candidate_path")
    if not candidate_bin.is_file() and isinstance(candidate_path, str) and Path(candidate_path).is_file():
        candidate_bin = Path(candidate_path)
    if not candidate_bin.is_file():
        raise RepairError("integrity_failed", "Candidate binary missing")
    if not isinstance(record.get("candidate_sha256"), str) or sha(candidate_bin) != record["candidate_sha256"]:
        raise RepairError("integrity_failed", "Candidate sha256 mismatch")
    try:
        plan = validate_plan(_read_integrity_json(root / "poc-analysis" / "plan.json", "reproduction plan"))
    except RepairError as exc:
        if exc.status == "integrity_failed":
            raise
        raise RepairError("integrity_failed", "Stored reproduction plan failed validation") from exc
    stored_tests = _read_integrity_json(root / "generated-tests.json", "generated tests")
    try:
        validated_tests = validate_tests({"tests": stored_tests}, stage="verify")
    except RepairError as exc:
        raise RepairError("integrity_failed", "Stored generated tests failed validation") from exc
    public_tests, holdout_tests = split_holdouts(validated_tests)
    tests = public_tests + holdout_tests
    baseline_path = record_baseline_bytes(root, record)
    if not isinstance(record.get("baseline_sha256"), str) or sha(baseline_path) != record["baseline_sha256"]:
        raise RepairError("integrity_failed", "Archived baseline sha256 mismatch")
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
            differences = [k for k, v in lineage.items() if k != "tests_sha256" and manifest.get(k) != v]
            if manifest.get("tests_sha256") not in {canonical_json_sha256(validated_tests), canonical_json_sha256(tests)}:
                differences.append("tests_sha256")
            if differences:
                raise RepairError("integrity_failed", f"Run lineage mismatch: {differences}")
            lineage_status = "legacy_schema_1"
        elif schema in {2, FIRMWARE_MANIFEST_SCHEMA}:
            required_fields = {
                "schema", "baseline_sha256", "candidate_sha256", "target_rel",
                "plan_sha256", "tests_sha256", "checks_sha256", "accepted_round", "file_sha256",
            }
            if schema == FIRMWARE_MANIFEST_SCHEMA:
                required_fields.add("rootfs_manifest_sha256")
            if set(manifest) != required_fields:
                raise RepairError("integrity_failed", "Run lineage manifest fields are invalid")
            differences = [k for k, v in lineage.items() if manifest.get(k) != v]
            if differences:
                raise RepairError("integrity_failed", f"Run lineage mismatch: {differences}")
            accepted_round = manifest.get("accepted_round")
            if not isinstance(accepted_round, str) or not accepted_round:
                raise RepairError("integrity_failed", "Accepted round path is invalid")
            round_dir = (root / accepted_round).resolve()
            try:
                round_dir.relative_to(root)
            except ValueError as exc:
                raise RepairError("integrity_failed", "Accepted round is outside the run") from exc
            patch_record = _read_integrity_json(round_dir / "patch-record.json", "patch record")
            current_files = firmware_manifest_files(
                root, round_dir, patch_record, stored_config, include_rootfs_manifest=(schema == FIRMWARE_MANIFEST_SCHEMA)
            )
            verify_manifest_file_hashes(root, manifest, set(current_files))
            if schema == FIRMWARE_MANIFEST_SCHEMA:
                archived_rootfs = _read_integrity_json(root / "baseline" / "rootfs-manifest.json", "rootfs manifest")
                if canonical_json_sha256(archived_rootfs) != manifest["rootfs_manifest_sha256"]:
                    raise RepairError("integrity_failed", "Archived rootfs manifest digest changed")
                changes = rootfs_manifest_changes(archived_rootfs, rootfs_manifest(Path(fw["rootfs"])))
                if changes:
                    raise RepairError("integrity_failed", "Firmware rootfs changed since acceptance: " + ", ".join(changes))
                lineage_status = "schema_3_rootfs_bound"
            else:
                lineage_status = "schema_2_bound"
        else:
            raise RepairError("integrity_failed", f"Unsupported run lineage schema: {schema!r}")

    verification_id = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
    cleanup_errors: list[str] = []
    verification_logs = root / "verification" / verification_id
    qemu_user_dir = stored_config.get("repair", {}).get("firmware_qemu_user_dir")
    with _verification_session(root, verification_id, fw, qemu_user_dir, cleanup_errors) as (session, launcher):
        deadline = time.monotonic() + float(fw.get("total_timeout_seconds", 1800))
        if event is not None:
            event("session-start")
        launcher.start(deadline=deadline)
        control = SessionControl(session)
        control.deadline = deadline
        if control.target_sha() != record["baseline_sha256"]:
            raise RepairError("integrity_failed", "Fresh session target differs from run baseline")
        if event is not None:
            event("session-ready")
        from .equivalence_cases import equivalence_evidence_from_run
        eq_evidence = equivalence_evidence_from_run(root, fw, patch_record)
        verification = redeploy_and_verify(
            control,
            baseline=baseline_path,
            candidate=candidate_bin,
            checks=fw["checks"],
            plan=plan,
            tests=tests,
            logs=verification_logs,
            target_rel=fw["target"],
            exit_timeout=float(fw.get("poc_request_timeout", 10)),
            deadline=deadline,
            default_protocol=fw.get("protocol", HTTP_ASCII_GET_HEAD_PORT80),
            equivalence_evidence=eq_evidence,
            patch_record=patch_record,
            progress=(None if event is None else lambda stage: event(f"verification:{stage}")),
        )
        verification["lineage_status"] = lineage_status
    if cleanup_errors:
        verification["cleanup_warnings"] = cleanup_errors
        verification["status"] = "verified_with_cleanup_warnings"
    else:
        verification["status"] = "verified_legacy_unbound" if manifest is None else "verified"
    return verification


def record_baseline_bytes(root: Path, record: dict) -> Path:
    """Resolve and SHA-check the archived baseline bytes for offline verification."""
    fw = json.loads((root / "config.json").read_text(encoding="utf-8"))["firmware"]
    archived = root / "baseline" / Path(fw["target"]).name
    if archived.is_file():
        if sha(archived) != record.get("baseline_sha256"):
            raise RepairError("integrity_failed", "Archived baseline sha256 mismatch")
        return archived
    factory = Path(fw["rootfs"]) / fw["target"]
    if factory.is_file():
        if sha(factory) != record.get("baseline_sha256"):
            raise RepairError("integrity_failed", "Factory baseline sha256 mismatch")
        return factory
    raise RepairError("integrity_failed", "Baseline bytes unavailable")
