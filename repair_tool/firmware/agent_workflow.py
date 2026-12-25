"""Unified Autonomous Agent Firmware Workflow (0.6.0).

Drives the single unified repair loop where the AI agent owns multi-turn causal
reasoning, endpoint trigger-path discovery, Managed Rule consultation, and
counterexample-driven iteration over the deterministic ``AciToolBus`` toolbox,
while ``FirmwareWorkflow`` owns session integrity, candidate building,
rollback/redeploy sealing, and structured explainability reports.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..errors import RepairError
from ..storage import save_json, sha
from .aci_tools import AGENT_TRACE_SCHEMA, AciToolBus, ExecutionCallbacks
from .agent_runtime import AutonomousRepairAgent
from .implant import build_candidate
from .klaus_fuzz import run_klaus_guided_fuzz
from .loop import FirmwareWorkflow
from .protocol import HTTP_ASCII_GET_HEAD_PORT80
from .query import EvidenceSession
from .rehost import restore


def render_explainability_report(summary: dict[str, Any]) -> str:
    """Render a human-readable Markdown explainability report for one repair run."""
    attr = summary.get("attribution") or {}
    verdicts = summary.get("verification_verdicts") or {}
    lines = [
        "# Firmware Vulnerability Repair Explainability Report (0.6.0)",
        "",
        f"- **Sealed**: `{summary.get('sealed')}`",
        f"- **Steps Executed**: `{summary.get('steps_executed')}` (compacted turns: `{summary.get('compacted_turns', 0)}`)",
        f"- **Attribution**: `{attr.get('cwe_id', 'unknown')}` / `{attr.get('root_cause_class', 'unknown')}`",
        f"- **Violated Invariant**: `{attr.get('violated_invariant', 'n/a')}`",
        f"- **Managed Rule**: `{summary.get('active_skill_id')}`",
        f"- **Impacted Sinks**: `{summary.get('impact_scope_sink_count', 0)}` (strategy: `{summary.get('cutset_strategy')}`)",
        "",
        "## 3D Reliability Verification",
        "| Pillar | Passed | Verdict / Engine |",
        "|---|---|---|",
    ]
    for name in ("symbolic_diff", "klaus_fuzz", "equivalence"):
        item = verdicts.get(name) or {}
        engine = item.get("engine") or "n/a"
        verdict = item.get("verdict") or "n/a"
        lines.append(f"| `{name}` | `{item.get('passed')}` | `{verdict}` (`{engine}`) |")
    lines.extend(["", "## Controller Tool Trace", "| Step | Tool | OK | Summary |", "|---|---|---|---|"])
    for row in summary.get("trace") or []:
        lines.append(f"| {row.get('step')} | `{row.get('tool')}` | `{row.get('ok')}` | {row.get('summary')} |")
    return "\n".join(lines) + "\n"


class AgenticFirmwareWorkflow:
    """Single unified firmware repair orchestrator powered by AutonomousRepairAgent."""

    def __init__(self, cfg: dict[str, Any], *, inner: FirmwareWorkflow | None = None) -> None:
        """Create the unified workflow composing the ``FirmwareWorkflow`` session host."""
        self.cfg = cfg
        self.host = inner if inner is not None else FirmwareWorkflow(cfg)
        self.inner = self.host
        self.round_counter = 0

    def _build_callbacks(self, session: EvidenceSession) -> ExecutionCallbacks:
        fw = self.cfg["firmware"]
        repair_cfg = self.cfg.get("repair", {})
        current_staged: dict[str, Any] | None = None

        def _restore_baseline_if_needed() -> None:
            if self.host.control is None or not self.host.baseline_bytes.is_file():
                return
            if self.host.control.target_sha() != sha(self.host.baseline_bytes):
                restore(
                    self.host.control,
                    self.host.baseline_bytes,
                    fw["target"],
                    transaction=self.host.lock.id if self.host.lock else None,
                )

        def _ensure_candidate_deployed(staged: dict[str, Any]) -> None:
            if self.host.control is None:
                return
            built = staged["built"]
            cand_sha = built["record"]["candidate_sha256"]
            if self.host.control.target_sha() != cand_sha:
                self.host.deploy_verified_target(
                    built["candidate"],
                    cand_sha,
                    phase="deploy_repair_candidate",
                    layer="candidate",
                    audit_path=staged["round_dir"] / "probe-audit.jsonl",
                )

        def _stage_patch(edits: list[dict[str, Any]]) -> dict[str, Any]:
            nonlocal current_staged
            self.round_counter += 1
            round_dir = self.host.root / "rounds" / f"{self.round_counter:03d}"
            round_dir.mkdir(parents=True, exist_ok=True)
            _restore_baseline_if_needed()
            proposal = {"edits": edits}
            live_target = self.host.session_dir / "rootfs" / fw["target"]
            if live_target.is_file():
                built = self.host.implant(proposal, round_dir, deadline=self.host.deadline)
            else:
                save_json(round_dir / "proposal.json", proposal)
                built = build_candidate(
                    self.host.baseline_bytes,
                    edits,
                    round_dir / "build",
                    deadline=self.host.deadline,
                )
                save_json(round_dir / "patch-record.json", built["record"])
            current_staged = {"built": built, "round_dir": round_dir}
            return current_staged

        def _live_klaus(
            awrp: dict[str, Any],
            _edits: list[dict[str, Any]],
            adversarial_payloads: list[dict[str, Any]] | None = None,
        ) -> dict[str, Any]:
            if current_staged is not None:
                _ensure_candidate_deployed(current_staged)
            return run_klaus_guided_fuzz(
                plan=self.host.plan,
                awrp=awrp,
                control=self.host.control,
                default_protocol=fw.get("protocol", HTTP_ASCII_GET_HEAD_PORT80),
                exit_timeout=float(fw.get("poc_request_timeout", 10)),
                max_requests=int(repair_cfg.get("firmware_klaus_fuzz_max_requests", 36)),
                adversarial_payloads=adversarial_payloads,
            )

        def _runtime_probe(sites: list[int]) -> dict[str, Any]:
            _restore_baseline_if_needed()
            probe_dir = self.host.root / "agent-probes" / f"probe-{self.round_counter:02d}"
            probe_dir.mkdir(parents=True, exist_ok=True)
            with self.host.architecture_backend.analyze_elf(self.host.baseline_bytes) as analysis:
                hits: list[int] = []
                details: list[dict[str, Any]] = []
                for site in sites[:6]:
                    try:
                        expected_hex = analysis.bytes_at(site, 4).hex()
                    except ValueError:
                        details.append({"site": site, "outcome": "out_of_range"})
                        continue
                    res = self.host.patch_site_hit_probe(
                        {"site": site, "expected_hex": expected_hex, "evidence": []},
                        probe_dir / f"site-{site:x}",
                    )
                    details.append({"site": site, "outcome": res.get("outcome")})
                    if res.get("outcome") == "hit":
                        hits.append(site)
            return {"mode": "live", "probed_sites": sites[:6], "hit_sites": hits, "details": details}

        def _equiv_probe(
            staged: dict[str, Any],
            site_contracts: dict[int, dict[str, Any]] | None = None,
        ) -> dict[str, Any]:
            deployed = self.host.deploy_and_verify(
                staged["built"],
                staged["round_dir"],
                site_contracts=site_contracts,
            )
            save_json(
                staged["round_dir"] / "record.json",
                {"number": self.round_counter, "status": "candidate_verified", **deployed},
            )
            ver = deployed.get("verification") or {}
            return {
                "fixed": {"passed": bool(ver.get("fixed", True))},
                "replay": {"passed": bool(ver.get("replay_stable", True))},
                "tests": ver.get("tests") or {},
                "equivalence": ver.get("equivalence") or {},
            }

        def _final_seal(staged: dict[str, Any]) -> dict[str, Any]:
            loc_path = self.host.root / "localize" / "result.json"
            if not loc_path.is_file():
                loc_path.parent.mkdir(parents=True, exist_ok=True)
                edits = staged["built"]["record"].get("edits", [])
                ev_ids = [eid for edit in edits for eid in (edit.get("evidence") or [])]
                sel_sites = [
                    {"site": edit["site"], "evidence": (edit.get("evidence") or [""])[0]}
                    for edit in edits
                    if isinstance(edit, dict) and "site" in edit
                ]
                save_json(loc_path, {
                    "schema": "agent-localization-v1",
                    "evidence": ev_ids,
                    "selected_sites": sel_sites,
                })
            self.host.finalize(staged["built"], staged["round_dir"])
            return {"status": self.host.report.get("status", "validated_candidate")}

        fault = self.host.report.get("fault") or {}
        if not fault:
            try:
                fault = self.host.fault_summary()
            except (RepairError, AttributeError):
                fault = {}

        return ExecutionCallbacks(
            session=session,
            fault=fault,
            plan=self.host.plan or {},
            cfg=self.cfg,
            stage_patch_fn=_stage_patch,
            final_seal_fn=_final_seal,
            live_klaus_fn=_live_klaus,
            equivalence_probe_fn=_equiv_probe,
            runtime_probe_fn=_runtime_probe,
            baseline_elf=self.host.baseline_bytes,
            control=self.host.control,
            ledger=self.host.ledger_for_target(),
        )

    def run_agent(
        self,
        bus: AciToolBus,
        *,
        chat_fn: Any | None = None,
    ) -> dict[str, Any]:
        """Run the unified multi-turn ``AutonomousRepairAgent`` over ``bus``."""
        repair_cfg = self.cfg.get("repair", {})
        agent = AutonomousRepairAgent(
            max_steps=int(repair_cfg.get("firmware_agent_max_steps", 32)),
            window_turns=int(repair_cfg.get("firmware_agent_window_turns", 8)),
        )
        rules_summary = [
            {"skill_id": s.skill_id, "layer": s.layer, "applicable_cwes": list(s.applicable_cwes)}
            for s in bus.skill_registry.values()
        ]
        initial_context = {
            "fault": bus.callbacks.fault,
            "protocol": bus.callbacks.plan.get("protocol"),
            "outcome": bus.callbacks.plan.get("outcome"),
            "target_elf_available": bool(bus.callbacks.baseline_elf and Path(bus.callbacks.baseline_elf).is_file()),
        }
        openai_tools = bus.openai_tool_schemas()

        def _default_chat(step: int, messages: list[dict[str, str]]) -> dict[str, Any]:
            turn_dir = self.host.root / "agent-turns" / f"turn-{step:02d}"
            return self.host.model.ask_chat(
                f"agent-turn-{step:02d}",
                messages,
                turn_dir,
                tools=openai_tools,
                deadline=self.host.deadline,
            )

        run_stats = agent.run(
            initial_context=initial_context,
            tool_specs=bus.tool_specifications(),
            dispatch_fn=bus.dispatch,
            chat_fn=chat_fn if chat_fn is not None else _default_chat,
            rules_summary=rules_summary if bus.managed_skills_enabled else None,
            native_tools=bool(openai_tools and chat_fn is None),
        )
        return {
            "schema": AGENT_TRACE_SCHEMA,
            "orchestrator": "autonomous_agent_v1",
            "sealed": run_stats["sealed"],
            "steps_executed": run_stats["steps_executed"],
            "compacted_turns": run_stats["compacted_turns"],
            "turns_recorded": run_stats["turns_recorded"],
            "ablation_flags": {
                "managed_skills_enabled": bus.managed_skills_enabled,
                "impact_scope_enabled": bus.impact_scope_enabled,
                "symbolic_diff_enabled": bus.symbolic_diff_enabled,
                "klaus_fuzz_enabled": bus.klaus_fuzz_enabled,
            },
            "attribution": bus.attribution,
            "active_skill_id": bus.active_skill.skill_id if bus.active_skill else None,
            "impact_scope_sink_count": (bus.impact_scope or {}).get("sink_count", 0),
            "trigger_paths": (bus.impact_scope or {}).get("trigger_paths", []),
            "cutset_strategy": (bus.cutset_plan or {}).get("recommended_strategy"),
            "runtime_hit_sites": sorted(bus.confirmed_runtime_sites),
            "verification_verdicts": {
                name: {
                    "passed": verdict.get("passed"),
                    "verdict": verdict.get("verdict"),
                    "engine": verdict.get("engine"),
                }
                for name, verdict in bus.last_verdicts.items()
            },
            "trace": bus.audit_trace,
        }

    def run(self) -> dict[str, Any]:
        """Run deterministic setup, unified autonomous repair, explainability export, and teardown."""
        try:
            self.host.prepare()
            self.host.analyze_and_reproduce()
            self.host.validate_baseline_checks()
            self.host.generate_tests()
            evidence_dir = self.host.root / "evidence"
            evidence_dir.mkdir(parents=True, exist_ok=True)
            ledger = self.host.ledger_for_target()
            ledger.save()
            trace_path = evidence_dir / "query-trace.jsonl"
            if not trace_path.is_file():
                trace_path.write_text("", encoding="utf-8")
            with self.host.architecture_backend.analyze_elf(self.host.baseline_bytes) as analysis:
                session = EvidenceSession(
                    ledger,
                    analysis,
                    trace_path=trace_path,
                    phase="agent",
                    deadline=self.host.deadline,
                )
                bus = AciToolBus(self._build_callbacks(session))
                summary = self.run_agent(bus)
            self.host.report["agent_summary"] = summary
            save_json(Path(self.host.root) / "explainability-report.json", summary)
            md = render_explainability_report(summary)
            (Path(self.host.root) / "explainability-report.md").write_text(md, encoding="utf-8")
            final_dir = Path(self.host.root) / "final"
            if final_dir.is_dir():
                save_json(final_dir / "explainability-report.json", summary)
                (final_dir / "explainability-report.md").write_text(md, encoding="utf-8")
            if not summary["sealed"] and self.host.report.get("status") != "validated_candidate":
                self.host.report.update({
                    "status": "rounds_exhausted",
                    "error": f"Autonomous agent ended after {summary['steps_executed']} steps without sealing candidate",
                })
        except KeyboardInterrupt:
            self.host.report.update({"status": "interrupted", "error": "User interrupted"})
        except RepairError as exc:
            self.host.report.update({"status": exc.status, "error": str(exc)})
        except Exception as exc:
            self.host.report.update({"status": "infrastructure_failed", "error": f"{type(exc).__name__}: {exc}"})
        finally:
            self.host.finish()
        return self.host.report
