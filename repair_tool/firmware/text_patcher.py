"""Bounded non-ELF script and configuration repair for rehosted firmware.

Supports two verification backends under the unified repair/verify contract:
- ``adapter: text-policy``: regex security-policy checks (e.g. webserver daemon configs)
- Registered runtime adapters: full SessionSupervisor private-rootfs execution,
  baseline fault reproduction, operator fixed checks, rollback, and redeploy.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import runpy
import shutil
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .. import __version__
from ..config import public_config
from ..errors import RepairError
from ..model import ModelClient
from ..storage import save_json, sha
from .baseline_checks import ensure_and_run_baseline_checks
from .equivalence import run_equivalence_validation
from .plan import plan_prompt, transport_note, validate_plan
from .rehost import SessionControl, SessionSupervisor
from .reporting import render_html, software_lineage
from .reproduce import reproduce_and_report
from .session.filesystem import remove_session_tree
from .verify import replay_plan, run_fixed_checks


def evaluate_text_policy(text: str, policy: dict) -> dict:
    """Evaluate forbidden/required regex policy rules against text content."""
    violations: list[dict] = []
    for pattern in policy.get("must_not_match", ()):
        if re.search(pattern, text):
            violations.append({"rule": "must_not_match", "pattern": pattern})
    for pattern in policy.get("must_match", ()):
        if not re.search(pattern, text):
            violations.append({"rule": "must_match", "pattern": pattern})
    return {"passed": not violations, "violations": violations}


def apply_text_edits(original: str, edits: object, *, max_changed_lines: int = 200) -> str:
    """Apply validated unique-match search/replace edits and bound line diff."""
    if not isinstance(edits, list) or not edits:
        raise RepairError("model_output_invalid", "Proposal must provide 1..8 non-empty edits")
    if len(edits) > 8:
        raise RepairError("model_output_invalid", "At most 8 edits allowed per proposal")
    updated = original
    for idx, item in enumerate(edits):
        if not isinstance(item, dict) or set(item) - {"old", "new", "reason"}:
            raise RepairError("model_output_invalid", f"Edit {idx + 1} has unsupported keys")
        old, new = item.get("old"), item.get("new")
        if not isinstance(old, str) or not old or not isinstance(new, str):
            raise RepairError("model_output_invalid", f"Edit {idx + 1} needs nonempty 'old' and str 'new'")
        count = updated.count(old)
        if count != 1:
            raise RepairError(
                "model_output_invalid",
                f"Edit {idx + 1} matched {count} times; 'old' must match exactly once")
        updated = updated.replace(old, new, 1)
    if updated == original:
        raise RepairError("model_output_invalid", "Proposed edits made no textual changes")
    diff_lines = sum(
        1 for line in difflib.unified_diff(
            original.splitlines(), updated.splitlines(), n=0, lineterm="")
        if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
    )
    if diff_lines > max_changed_lines:
        raise RepairError(
            "model_output_invalid",
            f"Changed line count {diff_lines} exceeds limit {max_changed_lines}")
    return updated


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogateescape")).hexdigest()


def _resolve_plan(cfg: dict, model: ModelClient, poc_path: Path, run_root: Path,
                  deadline: float | None) -> dict:
    poc_text = poc_path.read_text(encoding="utf-8", errors="replace")
    doc: dict | None = None
    try:
        loaded = json.loads(poc_text)
        if isinstance(loaded, dict):
            doc = loaded
    except ValueError:
        if poc_path.suffix == ".py" and "def build_plan" in poc_text:
            try:
                ns = runpy.run_path(str(poc_path))
                fn = ns.get("build_plan")
                if callable(fn):
                    res = fn()
                    if isinstance(res, dict):
                        doc = res if "build_plan" in res else {"build_plan": res}
            except (OSError, RuntimeError, ValueError, TypeError, SyntaxError):
                doc = None
    if isinstance(doc, dict) and isinstance(doc.get("build_plan"), dict):
        bp = doc["build_plan"]
        plan_obj = {k: v for k, v in bp.items()
                    if k in {"protocol", "analysis", "requests", "confirmations",
                             "confirmation", "outcome", "marker"}}
        if not isinstance(plan_obj.get("analysis"), str) or not plan_obj["analysis"].strip():
            plan_obj["analysis"] = f"Declared PoC build_plan for {doc.get('cve') or 'text_file'}"
        return validate_plan(plan_obj)
    trimmed = poc_text[:20000] + ("\n... (truncated)" if len(poc_text) > 20000 else "")
    prompt = plan_prompt(trimmed, transport_note())
    for attempt in range(1, 4):
        try:
            data = model.ask("poc-analysis", prompt, run_root / "poc-analysis" / str(attempt),
                             deadline=deadline)
            return validate_plan(data)
        except RepairError as exc:
            if exc.status == "infrastructure_failed":
                raise
            prompt = {**prompt, "feedback": str(exc)}
    raise RepairError("reproduction_failed", "Model could not produce a valid reproduction plan")


@contextmanager
def _managed_runtime_session(work_rootfs: Path, session_dir: Path, cfg: dict,
                             deadline: float | None):
    fw = cfg["firmware"]
    tmp_sess = Path(tempfile.mkdtemp(prefix="repair-text-sess-"))
    sup = SessionSupervisor(
        work_rootfs, tmp_sess, adapter=fw["adapter"],
        activity_timeout=float(fw["total_timeout_seconds"]),
        qemu_user_dir=cfg["repair"].get("firmware_qemu_user_dir"),
        **({"base_rootfs": fw["base_rootfs"]} if fw.get("base_rootfs") else {}))
    sup.start(deadline=deadline)
    try:
        ctrl = SessionControl(tmp_sess, timeout=max(35.0, float(fw["poc_request_timeout"]) + 20.0))
        ctrl.deadline = deadline
        yield sup, ctrl
    finally:
        sup.stop()
        log_src = tmp_sess / "supervisor.log"
        if log_src.is_file():
            session_dir.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(log_src, session_dir.parent / f"{session_dir.name}-supervisor.log")
        remove_session_tree(tmp_sess)


def _verify_runtime_candidate(work_rootfs: Path, rel_target: str, candidate_text: str,
                            baseline_text: str, cfg: dict, plan: dict,
                            stage_root: Path, deadline: float | None,
                            event_cb=None) -> dict:
    fw = cfg["firmware"]
    timeout = float(fw["poc_request_timeout"])
    proto = fw["protocol"]
    target_path = work_rootfs / rel_target

    def _emit(name: str) -> None:
        if event_cb:
            event_cb(name)

    _emit("verification:rollback-bytes")
    target_path.write_text(baseline_text, encoding="utf-8", errors="surrogateescape")
    with _managed_runtime_session(work_rootfs, stage_root / "sess-baseline", cfg, deadline) as (_s, ctrl):
        _emit("verification:rollback-fixed-checks")
        base_checks = run_fixed_checks(ctrl, fw["checks"], stage_root / "base-checks",
                                       exit_timeout=timeout, deadline=deadline, default_protocol=proto)
        if not base_checks["passed"]:
            raise RepairError("verification_failed", "Baseline failed operator fixed checks during verify")
        _emit("verification:baseline-reproduction")
        repro = reproduce_and_report(ctrl, plan, stage_root / "base-repro",
                                     exit_timeout=timeout, deadline=deadline)
        if not repro.get("confirmed"):
            raise RepairError("verification_failed", "Rollback baseline no longer reproduces fault")

    _emit("verification:candidate-redeploy")
    target_path.write_text(candidate_text, encoding="utf-8", errors="surrogateescape")
    with _managed_runtime_session(work_rootfs, stage_root / "sess-candidate", cfg, deadline) as (_s, ctrl):
        _emit("verification:candidate-verification")
        cand_checks = run_fixed_checks(ctrl, fw["checks"], stage_root / "cand-checks",
                                       exit_timeout=timeout, deadline=deadline, default_protocol=proto)
        if not cand_checks["passed"]:
            raise RepairError("verification_failed", "Candidate failed operator fixed checks")
        cand_replay = replay_plan(ctrl, plan, stage_root / "cand-replay",
                                  exit_timeout=timeout, deadline=deadline)
        if cand_replay.get("violations") or not cand_replay.get("stable_identity", True):
            raise RepairError("verification_failed", "Candidate failed fault-elimination replay")
        eq_cfg = fw.get("equivalence_validation")
        eq_report = None
        if isinstance(eq_cfg, dict) and eq_cfg.get("enabled", True):
            eq_report = run_equivalence_validation(
                ctrl,
                plan=plan,
                logs=stage_root / "equivalence",
                trigger_field=eq_cfg.get("trigger_field"),
                capacity=eq_cfg.get("capacity"),
                capacity_status=eq_cfg.get("capacity_status"),
                sibling_fields=eq_cfg.get("sibling_fields", []),
                length_tolerance=float(eq_cfg.get("length_tolerance", 0.10)),
                baseline_repeats=int(eq_cfg.get("baseline_repeats", 3)),
                mutation_budget_seconds=min(90.0, float(eq_cfg.get("mutation_budget_seconds", 300))),
                mutation_max_requests=min(60, int(eq_cfg.get("mutation_max_requests", 200))),
                mutation_batch_size=int(eq_cfg.get("mutation_batch_size", 20)),
                exit_timeout=timeout,
                deadline=deadline,
            )
            if eq_report.get("status") not in {"passed", "skipped_incomplete_evidence"}:
                raise RepairError("verification_failed",
                                  eq_report.get("reason") or "Equivalence validation failed")
    return {"baseline_checks": base_checks, "candidate_checks": cand_checks,
            "candidate_replay": cand_replay, "equivalence": eq_report}


def _text_prompt_payload(target: str, text: str, feedback: str | None,
                         *, policy_violations: list[dict] | None = None,
                         fault_summary: dict | None = None, poc_text: str | None = None) -> dict:
    payload: dict = {
        "task": "repair_text_target",
        "instruction": (
            "Repair ONLY the security vulnerability in the firmware text/config file below with "
            "the smallest safe change that preserves intended functionality. Output ONE JSON object: "
            '{"edits": [{"old": "<exact unique substring>", "new": "<replacement>", "reason": "..."}], '
            '"explanation": "<summary>"}. Every "old" substring must appear exactly once in target_text. '
            "Embedded firmware templates (e.g. custom <? ... ?> ephp/phpcgi, SSI, micro-ASP) often lack "
            "standard PHP/POSIX library functions such as htmlspecialchars or preg_replace; do not call "
            "functions absent from target_text—prefer exact allowlist checks, numeric/character guards, "
            "or primitives already present in target_text."),
        "target_path": target,
        "target_text": text,
    }
    if policy_violations is not None:
        payload["policy_violations"] = policy_violations
    if fault_summary is not None:
        payload["confirmed_fault"] = fault_summary
    if poc_text:
        payload["poc_evidence"] = poc_text[:12000]
    if feedback:
        payload["previous_attempt_feedback"] = feedback
    return payload


def _finish_text_report(root: Path, report: dict, started: float) -> dict:
    report["seconds"] = round(time.monotonic() - started, 3)
    save_json(root / "report.json", report)
    save_json(root / "final" / "report.json", report)
    (root / "final" / "report.html").write_text(render_html(report, source=False), encoding="utf-8")
    if report.get("status") == "validated_candidate":
        from .vuln_signature import write_run_vuln_signature
        write_run_vuln_signature(root)
    return report


def run_text_firmware_repair(cfg: dict, *, model_factory=ModelClient) -> dict:
    """Repair and closed-loop verify a non-ELF script/config target in firmware."""
    started = time.monotonic()
    fw = cfg["firmware"]
    deadline = started + float(fw["total_timeout_seconds"])
    root = Path(cfg["output"]["directory"]) / (time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8])
    root.mkdir(parents=True)
    rootfs = Path(fw["rootfs"])
    rel_target = fw["target"]
    baseline_text = (rootfs / rel_target).read_text(encoding="utf-8", errors="surrogateescape")
    baseline_sha = _sha256_text(baseline_text)
    (root / "inputs").mkdir(parents=True, exist_ok=True)
    save_json(root / "config.json", public_config(cfg))
    (root / "baseline" / "target.txt").parent.mkdir(parents=True, exist_ok=True)
    (root / "baseline" / "target.txt").write_text(baseline_text, encoding="utf-8", errors="surrogateescape")

    poc_text: str | None = None
    poc_copy: Path | None = None
    if cfg["poc"]["path"]:
        src_poc = Path(cfg["poc"]["path"])
        poc_copy = root / "inputs" / "poc" / src_poc.name
        poc_copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_poc, poc_copy)
        poc_text = poc_copy.read_text(encoding="utf-8", errors="replace")

    report: dict = {
        "run_id": root.name, "version": __version__, "kind": "firmware_text",
        "target": rel_target, "adapter": fw["adapter"],
        "baseline_sha256": baseline_sha, "status": "running", "rounds": [],
        "warnings": [], "software_lineage": software_lineage(), "model_calls": [],
    }
    model = model_factory(cfg, root)
    max_rounds = int(cfg["repair"]["max_rounds"])
    max_lines = int(cfg["repair"]["max_changed_lines"])

    try:
        if fw["adapter"] == "text-policy":
            policy = fw["text_policy"]
            base_eval = evaluate_text_policy(baseline_text, policy)
            if base_eval["passed"]:
                report["status"] = "reproduction_failed"
                report["error"] = "Baseline text already satisfies text_policy; nothing to repair"
                return _finish_text_report(root, report, started)
            feedback: str | None = None
            for rnum in range(1, max_rounds + 1):
                print(f"[{root.name}] repair-round-{rnum}", flush=True)
                prompt = _text_prompt_payload(
                    rel_target, baseline_text, feedback,
                    policy_violations=base_eval["violations"], poc_text=poc_text)
                try:
                    raw = model.ask("repair", prompt, root / "rounds" / f"{rnum:03d}" / "model",
                                    deadline=deadline)
                    candidate = apply_text_edits(baseline_text, raw.get("edits"), max_changed_lines=max_lines)
                    cand_eval = evaluate_text_policy(candidate, policy)
                    if not cand_eval["passed"]:
                        raise RepairError("verification_failed",
                                          f"Candidate still violates policy: {cand_eval['violations']}")
                except RepairError as exc:
                    if exc.status == "infrastructure_failed":
                        raise
                    feedback = str(exc)
                    report["rounds"].append({"number": rnum, "status": exc.status, "error": feedback})
                    continue
                if evaluate_text_policy(baseline_text, policy)["passed"]:
                    raise RepairError("verification_failed", "Rollback policy verification failed")
                cand_path = root / "final" / "candidate.txt"
                cand_path.parent.mkdir(parents=True, exist_ok=True)
                cand_path.write_text(candidate, encoding="utf-8", errors="surrogateescape")
                cand_sha = _sha256_text(candidate)
                save_json(root / "final" / "candidate.json", {
                    "target": rel_target, "adapter": fw["adapter"],
                    "baseline_sha256": baseline_sha, "candidate_sha256": cand_sha,
                    "candidate_path": str(cand_path), "edits": raw["edits"],
                })
                report["rounds"].append({"number": rnum, "status": "validated_candidate"})
                report.update({"status": "validated_candidate", "candidate_sha256": cand_sha,
                               "model_calls": list(model.calls)})
                return _finish_text_report(root, report, started)
            report.update({"status": "repair_failed", "model_calls": list(model.calls)})
            return _finish_text_report(root, report, started)

        # Runtime-backed text_file repair (e.g. PHP/ASP/Lua via SessionSupervisor)
        assert poc_copy is not None
        work_rootfs = root / "work-rootfs"
        shutil.copytree(rootfs, work_rootfs, symlinks=True)
        try:
            plan = _resolve_plan(cfg, model, poc_copy, root, deadline)
            save_json(root / "poc-analysis" / "plan.json", plan)
            print(f"[{root.name}] reproduce", flush=True)
            with _managed_runtime_session(work_rootfs, root / "repro-session", cfg, deadline) as (_s, ctrl):
                base_checks = ensure_and_run_baseline_checks(
                    ctrl, cfg, root=root, logs=root / "repro-checks",
                    plan=plan, report=report, deadline=deadline,
                    fixed_checks_runner=run_fixed_checks,
                    failure_status="infrastructure_failed")
                if not base_checks["passed"]:
                    raise RepairError("infrastructure_failed", "Baseline failed fixed checks")
                repro = reproduce_and_report(
                    ctrl, plan, root / "reproduce",
                    exit_timeout=float(fw["poc_request_timeout"]), deadline=deadline)
            fault_summary = {"outcome": repro.get("outcome"), "analysis": plan.get("analysis"),
                             "requests": plan.get("requests")}
            feedback = None
            for rnum in range(1, max_rounds + 1):
                print(f"[{root.name}] repair-round-{rnum}", flush=True)
                prompt = _text_prompt_payload(
                    rel_target, baseline_text, feedback,
                    fault_summary=fault_summary, poc_text=poc_text)
                rdir = root / "rounds" / f"{rnum:03d}"
                try:
                    raw = model.ask("repair", prompt, rdir / "model", deadline=deadline)
                    candidate = apply_text_edits(baseline_text, raw.get("edits"), max_changed_lines=max_lines)
                    verify_res = _verify_runtime_candidate(
                        work_rootfs, rel_target, candidate, baseline_text, cfg, plan,
                        rdir / "verify", deadline)
                except RepairError as exc:
                    if exc.status == "infrastructure_failed":
                        raise
                    feedback = str(exc)
                    report["rounds"].append({"number": rnum, "status": exc.status, "error": feedback})
                    continue
                cand_path = root / "final" / "candidate.txt"
                cand_path.parent.mkdir(parents=True, exist_ok=True)
                cand_path.write_text(candidate, encoding="utf-8", errors="surrogateescape")
                cand_sha = _sha256_text(candidate)
                save_json(root / "final" / "candidate.json", {
                    "target": rel_target, "adapter": fw["adapter"],
                    "baseline_sha256": baseline_sha, "candidate_sha256": cand_sha,
                    "candidate_path": str(cand_path), "edits": raw["edits"],
                    "plan": plan,
                })
                report["rounds"].append({"number": rnum, "status": "validated_candidate",
                                         "equivalence": verify_res.get("equivalence")})
                report.update({"status": "validated_candidate", "candidate_sha256": cand_sha,
                               "model_calls": list(model.calls)})
                return _finish_text_report(root, report, started)
            report.update({"status": "repair_failed", "model_calls": list(model.calls)})
            return _finish_text_report(root, report, started)
        finally:
            remove_session_tree(root / "work-rootfs")
            remove_session_tree(root / "repro-session")
    except RepairError as exc:
        report.update({"status": exc.status, "error": str(exc)[:2000], "model_calls": list(model.calls)})
        return _finish_text_report(root, report, started)


def verify_text_firmware_run(root: Path, *, event=None) -> dict:
    """Independently re-verify a completed firmware_text repair run."""
    report = json.loads((root / "report.json").read_text(encoding="utf-8"))
    if report.get("kind") != "firmware_text" or report.get("status") != "validated_candidate":
        raise RepairError("verification_failed", "Run has no validated text candidate")
    cfg = json.loads((root / "config.json").read_text(encoding="utf-8"))
    meta = json.loads((root / "final" / "candidate.json").read_text(encoding="utf-8"))
    baseline_text = (root / "baseline" / "target.txt").read_text(encoding="utf-8", errors="surrogateescape")
    candidate_text = (root / "final" / "candidate.txt").read_text(encoding="utf-8", errors="surrogateescape")
    if (_sha256_text(baseline_text) != meta["baseline_sha256"]
            or _sha256_text(candidate_text) != meta["candidate_sha256"]):
        raise RepairError("integrity_failed", "Saved text artifacts failed SHA-256 verification")
    fw = cfg["firmware"]
    if fw["adapter"] == "text-policy":
        if event:
            event("verification:rollback-policy")
        if evaluate_text_policy(baseline_text, fw["text_policy"])["passed"]:
            raise RepairError("verification_failed", "Baseline unexpectedly passed text_policy")
        if event:
            event("verification:candidate-policy")
        cand_eval = evaluate_text_policy(candidate_text, fw["text_policy"])
        if not cand_eval["passed"]:
            raise RepairError("verification_failed", f"Candidate failed text_policy: {cand_eval['violations']}")
        res = {"status": "verified", "run": str(root), "mode": "text-policy"}
        save_json(root / "final" / "verification.json", res)
        return res

    verify_root = root / "standalone-verify" / (time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6])
    work_rootfs = verify_root / "work-rootfs"
    remove_session_tree(work_rootfs)
    shutil.copytree(Path(fw["rootfs"]), work_rootfs, symlinks=True)
    try:
        deadline = time.monotonic() + float(fw["total_timeout_seconds"])
        _verify_runtime_candidate(
            work_rootfs, meta["target"], candidate_text, baseline_text,
            cfg, meta["plan"], verify_root, deadline, event_cb=event)
        res = {"status": "verified", "run": str(root), "mode": "runtime"}
        save_json(root / "final" / "verification.json", res)
        return res
    finally:
        remove_session_tree(work_rootfs)
