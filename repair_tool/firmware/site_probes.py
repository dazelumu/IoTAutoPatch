"""Dynamic site reachability, hit-marker, and runtime sink differential probes."""
from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from pathlib import Path

from .. import __version__
from ..errors import RepairError
from ..storage import save_json, sha
from .deployment import append_deployment_audit
from .evidence import (
    EvidenceLedger,
    FATAL_COPY_CALLEE_NAMES,
    INPUT_LOOKUP_CALLEE_NAMES,
)
from .http import http_status
from .http_multi_step import execute_steps
from .implant import build_candidate
from .protocol import (
    HNAP_PATH,
    HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
    HTTP_ASCII_GET_HEAD_PORT80,
    HTTP_ASCII_HNAP_SESSION_PORT80,
    HTTP_ASCII_HNAP_SOAPACTION_PORT80,
    HTTP_ASCII_SOAP_MULTI_PORT,
    UDP_ASCII_SSDP_MSEARCH_PORT1900,
)
from .semantic_oracle import (
    SEMANTIC_RESPONSE_VIOLATION,
    SEMANTIC_STEP_EXPECTATION,
    semantic_scenario_passed,
)
from .rehost import deliver_request, observe_exits, restore
from .reproduce import execute_hnap_fatal_plan, execute_plan, hnap_trigger_fault_record
from .tests import delivery_complete

PATCH_PROBE_LAYERS = ("redirect_passthrough", "wrapper_passthrough", "marker_wrapper")
RUNTIME_PATCH_MODES = ("block_only_wrapper", "structured_normalization")
STATE_STORE_CALLEE_NAMES = {"nvram_set", "bcm_nvram_set", "atvsvc_set"}


class SiteProbesMixin:
    """Mixin providing dynamic site reachability and sink probes for FirmwareWorkflow."""

    @staticmethod
    def _callee_tokens(callee) -> set[str]:
        if not isinstance(callee, str):
            return set()
        return {t for t in re.split(r"[^a-z0-9]+", callee.lower()) if t}

    @classmethod
    def _runtime_probe_candidate_sinks(cls,
                                       ledger: EvidenceLedger,
                                       feedback: dict | None,
                                       fault: dict) -> list[dict]:
        """Collect model-visible sinks for bounded runtime probes.

        Command injection probes test behavior-critical execution sinks.  A
        fatal copy probe answers a different question--whether cutting one
        call dominates the confirmed exit--so it is restricted to copy/state
        sinks and never runs for ordinary command-marker plans.
        """
        command_marker = fault.get("outcome") == "command_injection_marker"
        fatal_exit = fault.get("outcome") == "fatal_exit"
        if not command_marker and not fatal_exit:
            return []
        failed: set[int] = set()
        if isinstance(feedback, dict):
            failed_wrapper_sites = feedback.get("failed_wrapper_sites")
            if isinstance(failed_wrapper_sites, list):
                for item in failed_wrapper_sites:
                    if isinstance(item, dict) and type(item.get("site")) is int:
                        failed.add(item["site"])
        for entry in ledger.by_kind("runtime_sink_probe"):
            # Every completed or inconclusive probe already carries its
            # observation in the ledger.  Replaying the same cut wrapper
            # yields the same answer and costs minutes per probe, so a site
            # is probed at most once per run regardless of its verdict.
            if type(entry.get("site")) is int:
                failed.add(entry["site"])
        candidates: dict[int, dict] = {}
        model_visible: set[int] = set()
        model_visible_order: list[int] = []
        # Pass 1 records which sinks the model itself has seen, in the order
        # it saw them.  This must happen before candidate deduplication: a
        # sink already present in the controller's static inventory used to
        # hit ``site in candidates`` and never enter ``model_visible_order``,
        # so every DIR-1960 probe round spent its budget on the address
        # ordered inventory tail and never reached the crash function.
        call_entries: list[tuple[dict, dict]] = []
        for entry in [*ledger.by_kind("model_query"),
                      *ledger.by_kind("controller_query")]:
            if entry.get("target_kind") != "baseline":
                continue
            query, answer = entry.get("query"), entry.get("answer")
            if (not isinstance(query, dict) or not isinstance(answer, dict)
                    or query.get("op") != "function_calls"):
                continue
            if query.get("controller_inventory") is not True:
                for call in answer.get("calls", []):
                    if (isinstance(call, dict)
                            and type(call.get("vaddr")) is int):
                        if call["vaddr"] not in model_visible:
                            model_visible.add(call["vaddr"])
                            model_visible_order.append(call["vaddr"])
            call_entries.append((answer, entry))
        # Pass 2 builds the candidate table.
        for answer, entry in call_entries:
            for call in answer.get("calls", []):
                if not isinstance(call, dict):
                    continue
                site = call.get("vaddr")
                callee = call.get("callee")
                if (call.get("redirectable") is not True
                        or type(site) is not int or site in failed
                        or site in candidates):
                    continue
                if command_marker:
                    eligible = cls._command_marker_sink_eligibility(
                        {"callee": callee})
                    if eligible is not None:
                        continue
                elif (str(callee or "").lower() in {
                        "memset", "fgets", "wfgets", "read", "recv"}
                        or str(callee or "").lower() not in (
                            FATAL_COPY_CALLEE_NAMES | STATE_STORE_CALLEE_NAMES)):
                    continue
                candidates[site] = {
                    "site": site,
                    "site_hex": f"0x{site:08x}",
                    "callee": callee,
                    "bytes_hex": call.get("bytes_hex"),
                    "source_evidence": entry.get("id"),
                }
        # Probe the sinks the model has actually inspected first: they sit in
        # the handler that reads the trigger, whereas the address-ordered tail
        # is the whole executable's copy inventory and rarely reaches the
        # relevant function within the probe budget.
        primary_copy_sinks = {
            "strcpy", "strcat", "sprintf", "vsprintf", "gets",
            "memcpy", "memmove", "bcopy", "strncpy", "strncat",
            "snprintf", "vsnprintf", "sscanf", "scanf", "fgets",
        }
        rank = {site: index for index, site in enumerate(model_visible_order)}
        return sorted(
            candidates.values(),
            key=lambda item: (
                0 if item["site"] in model_visible else 1,
                0 if str(item.get("callee") or "").lower() in primary_copy_sinks else 1,
                rank.get(item["site"], len(rank)),
                item["site"],
            ))

    @staticmethod
    def _model_inspected_fatal_copy_sites(ledger: EvidenceLedger) -> set[int]:
        """Redirectable fatal-copy sinks the model itself has seen in call pages.

        The controller's whole-executable inventory is excluded: it is seeded
        by the controller, not inspected by the model, and lists every copy
        call by address.  Only a sink the model reached through its own
        ``function_calls`` page proves that a handler was actually examined.
        """
        sites: set[int] = set()
        for entry in ledger.by_kind("model_query"):
            if entry.get("target_kind") != "baseline":
                continue
            query, answer = entry.get("query"), entry.get("answer")
            if (not isinstance(query, dict) or not isinstance(answer, dict)
                    or query.get("op") != "function_calls"
                    or query.get("controller_inventory") is True):
                continue
            for call in answer.get("calls", []):
                if (isinstance(call, dict)
                        and call.get("redirectable") is True
                        and type(call.get("vaddr")) is int
                        and str(call.get("callee") or "").lower() in (
                            FATAL_COPY_CALLEE_NAMES | STATE_STORE_CALLEE_NAMES)):
                    sites.add(call["vaddr"])
        return sites

    def _seed_runtime_fatal_copy_candidates(self) -> None:
        """Inventory fatal-copy calls without depending on model recall."""
        ledger = self.ledger_for_target()
        already_inventoried = any(
            isinstance(entry.get("query"), dict)
            and entry["query"].get("controller_inventory") is True
            for entry in ledger.entries
            if entry.get("kind") in {"model_query", "controller_query"}
        )
        if already_inventoried:
            return
        with self.architecture_backend.analyze_elf(
                self.baseline_bytes) as analysis:
            calls = analysis.call_sites(tuple(sorted(
                FATAL_COPY_CALLEE_NAMES)))
        if not calls:
            return
        ledger.add("controller_query", {
            "query": {"op": "function_calls", "address": None,
                      "controller_inventory": True},
            "answer": {"op": "function_calls", "calls": calls},
            "target_kind": "baseline",
            "target_sha256": ledger.target_sha,
            "status": "answered",
            "claim_kind": "controller_static_inventory",
            "affects_site_fact": False,
        })

    def _runtime_sink_probe_proposal(self, candidate: dict) -> dict:
        """Build the fixed diagnostic-only wrapper used by the controller."""
        if self.fault_summary().get("outcome") == "fatal_exit":
            arch_name = getattr(
                getattr(self, "architecture_backend", None), "name", "mips32be"
            )
            source = self._syscall_preamble(arch_name) + (
                "int repair_entry(void) {\n"
                "    volatile char gate_path[33];\n"
                "    long descriptor;\n"
                "    gate_path[0] = 47;\n"
                "    gate_path[1] = 116;\n"
                "    gate_path[2] = 109;\n"
                "    gate_path[3] = 112;\n"
                "    gate_path[4] = 46;\n"
                "    gate_path[5] = 114;\n"
                "    gate_path[6] = 101;\n"
                "    gate_path[7] = 112;\n"
                "    gate_path[8] = 97;\n"
                "    gate_path[9] = 105;\n"
                "    gate_path[10] = 114;\n"
                "    gate_path[11] = 95;\n"
                "    gate_path[12] = 114;\n"
                "    gate_path[13] = 117;\n"
                "    gate_path[14] = 110;\n"
                "    gate_path[15] = 116;\n"
                "    gate_path[16] = 105;\n"
                "    gate_path[17] = 109;\n"
                "    gate_path[18] = 101;\n"
                "    gate_path[19] = 95;\n"
                "    gate_path[20] = 112;\n"
                "    gate_path[21] = 114;\n"
                "    gate_path[22] = 111;\n"
                "    gate_path[23] = 98;\n"
                "    gate_path[24] = 101;\n"
                "    gate_path[25] = 95;\n"
                "    gate_path[26] = 97;\n"
                "    gate_path[27] = 99;\n"
                "    gate_path[28] = 116;\n"
                "    gate_path[29] = 105;\n"
                "    gate_path[30] = 118;\n"
                "    gate_path[31] = 101;\n"
                "    gate_path[32] = 0;\n"
                "    descriptor = REPAIR_SYSCALL4(\n"
                "        REPAIR_SYS_OPENAT, -100, (long) gate_path,\n"
                "        0, 0);\n"
                "    if (descriptor < 0) { return 0; }\n"
                "    (void) REPAIR_SYSCALL3(REPAIR_SYS_CLOSE, descriptor, 0, 0);\n"
                "    return 1;\n"
                "}\n"
            )
            return {"edits": [{
                "site": candidate["site"],
                "expected_hex": candidate["bytes_hex"],
                "evidence": [candidate["source_evidence"]],
                "mode": "wrapper",
                "contract": {
                    "abi": (f"controller diagnostic at the original "
                            f"{arch_name} call"),
                    "bounds": "reads only the controller gate path",
                    "preserve": (
                        "before HTTP readiness, return 0 and call the "
                        "original callee; diagnostic only, not a repair"),
                    "invalid": (
                        "after the supervisor creates the readiness gate, "
                        "skip the original call"),
                },
                "source": source,
            }]}
        source = (
            "int repair_entry(const char *cmd) {\n"
            "    if (cmd == 0) { return 0; }\n"
            "    while (*cmd != 0) {\n"
            "        if (*cmd == ';' || *cmd == '`' || *cmd == '|') {\n"
            "            return 1;\n"
            "        }\n"
            "        if (*cmd == '$' && *(cmd + 1) == '(') { return 1; }\n"
            "        cmd++;\n"
            "    }\n"
            "    return 0;\n"
            "}\n"
        )
        return {"edits": [{
            "site": candidate["site"],
            "expected_hex": candidate["bytes_hex"],
            "evidence": [candidate["source_evidence"]],
            "mode": "wrapper",
            "contract": {
                "abi": "wrapper receives the original callee argument",
                "bounds": "reads until NUL; this diagnostic probe is not model code",
                "preserve": "return 0 calls the original callee",
                "invalid": "return nonzero blocks the original callee",
            },
            "source": source,
        }]}

    def _patch_site_hit_probe(self, edit: dict, directory: Path) -> dict:
        """Replay the confirmed scenario with a call-through marker wrapper."""
        if self.control is None:
            raise RepairError("preparation_failed", "No live firmware session")
        directory.mkdir(parents=True, exist_ok=True)
        probe_registration = getattr(
            self, "_test_patch_site_record", None)
        if probe_registration is None:
            try:
                site_record = self.architecture_backend.analyze_elf(
                    self.baseline_bytes).indirect_call_at(int(edit["site"]))
            except ValueError as exc:
                raise RepairError(
                    "preparation_failed",
                    f"Patch-site diagnostic cannot register site: {exc}"
                ) from exc
        else:
            site_record = probe_registration
        arch_name = getattr(
            getattr(self, "architecture_backend", None), "name", "mips32be"
        )
        payload = {**edit, "_baseline_path": str(self.baseline_bytes)}
        proposal = (
            self._patch_site_hit_proposal(payload, architecture=arch_name)
            if arch_name != "mips32be"
            else self._patch_site_hit_proposal(payload)
        )
        save_json(directory / "proposal.json", proposal)
        built = self._loop_attr("build_candidate", build_candidate)(
            self.baseline_bytes, proposal["edits"], directory / "build",
            deadline=self.deadline)
        save_json(directory / "patch-record.json", built["record"])
        audit_path = directory / "probe-audit.jsonl"
        marker_site = int(edit["site"])
        mutation_attempted = False
        primary_error: Exception | None = None
        try:
            mutation_attempted = True
            layers = []
            redirect_built = None
            marker_observation: dict | None = None
            for number, layer in enumerate(PATCH_PROBE_LAYERS, start=1):
                layer_dir = directory / f"layer-{number:02d}-{layer}"
                layer_dir.mkdir(parents=True, exist_ok=True)
                self._clear_patch_site_marker(marker_site)
                if layer == "redirect_passthrough":
                    base_built = built
                    trampoline = self._redirect_passthrough_trampoline(
                        site_record,
                        int(base_built["record"]["implants"][0]["vaddr"]))
                    redirect_built = self._loop_attr("build_candidate", build_candidate)(
                        self.baseline_bytes, proposal["edits"],
                        layer_dir / "build",
                        code_hex_by_site={
                                int(edit["site"]): trampoline["code_hex"],
                        },
                        deadline=self.deadline)
                    save_json(layer_dir / "trampoline.json", trampoline)
                    layer_built = redirect_built
                    control_only = True
                    marker_found = False
                    runtime_argument_observation = None
                elif layer == "wrapper_passthrough":
                    pass_built = self._loop_attr("build_candidate", build_candidate)(
                        self.baseline_bytes, [{
                            **proposal["edits"][0],
                            "source": "int repair_entry(void) { return 0; }",
                        }], layer_dir / "build", deadline=self.deadline)
                    layer_built = pass_built
                    control_only = True
                    marker_found = False
                    runtime_argument_observation = None
                else:
                    layer_built = built
                    control_only = False
                    runtime_argument_observation = None
                self._deploy_verified_target(
                    layer_built["candidate"],
                    layer_built["record"]["candidate_sha256"],
                    phase="deploy_probe_layer", layer=layer,
                    audit_path=audit_path)
                execution, execution_results = self._execute_patch_probe_plan(
                    layer_dir, control_only=control_only)
                save_json(layer_dir / "replay.json", execution)
                if layer == "marker_wrapper":
                    marker_observation = self._find_patch_site_hit(
                        edit["site"])
                    marker_found = marker_observation["found"]
                    runtime_argument_observation = (
                        marker_observation.get("runtime_argument_observation"))
                control_status = self._patch_probe_control_status(
                    execution_results)
                layer_record = {
                    "layer": layer,
                    "candidate_sha256":
                        layer_built["record"]["candidate_sha256"],
                    "control_status": control_status,
                    "marker_found": marker_found,
                    "failed_steps": [
                        {"id": item.get("id"), "reason": item.get("reason"),
                         "status": item.get("status")}
                        for item in execution_results
                        if isinstance(item, dict)
                        and item.get("status") not in {"ok", "fault_confirmed"}
                    ],
                    **({"runtime_argument_observation":
                        runtime_argument_observation}
                       if runtime_argument_observation is not None else {}),
                }
                save_json(layer_dir / "record.json", layer_record)
                layers.append(layer_record)
                if control_status != "ok":
                    break
            save_json(directory / "layers.json", layers)
            execution = json.loads(
                (directory / f"layer-{len(layers):02d}-{layers[-1]['layer']}"
                 / "replay.json").read_text(encoding="utf-8"))
            execution_results = (
                execution["requests"]
                if isinstance(execution.get("requests"), list)
                else execution.get("results", []))
            execution_passed = (
                execution.get("confirmed")
                if "confirmed" in execution
                else execution.get("passed"))
            stable_identity = execution.get("stable_identity")
            observation = (marker_observation
                           if marker_observation is not None
                           else self._find_patch_site_hit(edit["site"]))
            final_step = next(reversed([
                item for item in self.plan.get("requests", [])
                if isinstance(item, dict)]), None)
            last_result = next(reversed([
                item for item in execution_results
                if isinstance(item, dict)]), None)
            reached_final_step = (
                isinstance(final_step, dict)
                and isinstance(last_result, dict)
                and last_result.get("id") == final_step.get("id"))
            trigger_confirmed = bool(
                reached_final_step
                and isinstance(last_result, dict)
                and last_result.get("status") in {"ok", "fault_confirmed"}
                and (final_step.get("expect") != "fatal_exit"
                     or last_result.get("status") == "fault_confirmed"))
            control_layer_ok = bool(
                layers and layers[-1].get("control_status") == "ok")
            observation.update(
                site=edit["site"],
                site_hex=f"0x{edit['site']:08x}",
                candidate_sha256=built["record"]["candidate_sha256"],
                probe_lineage={
                    "baseline_sha256": sha(self.baseline_bytes),
                    "site_bytes_sha256": hashlib.sha256(
                        bytes.fromhex(edit["expected_hex"])).hexdigest(),
                    "sequence": site_record.get("sequence"),
                    "original_target": site_record.get(
                        "target", site_record.get("got_value")),
                    **({"probe_code_sha256": hashlib.sha256(
                        bytes.fromhex(built["record"]["implants"][0]["hex"])
                        ).hexdigest()}
                       if built["record"]["implants"][0].get("hex") else {}),
                    "software_version": __version__,
                    "runtime_identity": self._probe_runtime_identity(),
                },
                layers=layers,
                outcome=("hit" if observation["found"]
                         else "not_observed" if (
                             reached_final_step and trigger_confirmed
                             and control_layer_ok)
                         else "inconclusive"),
                failure_kind=(None if observation["found"] or (
                                  reached_final_step and trigger_confirmed
                                  and control_layer_ok)
                              else "scenario_trigger_not_confirmed"),
                failed_steps=[
                    {"id": item.get("id"), "reason": item.get("reason"),
                     "status": item.get("status")}
                    for item in execution_results
                    if isinstance(item, dict)
                    and item.get("status") not in {"ok", "fault_confirmed"}
                ],
                execution_passed=execution_passed,
                stable_identity=stable_identity)
            observation = self._refine_patch_probe_observation(observation)
            return observation
        except Exception as exc:  # Rollback must retain the original error if cleanup also fails.
            primary_error = exc
            raise
        finally:
            unexpected_marker = (self._find_patch_site_hit(marker_site)
                                 if primary_error is not None
                                 or marker_observation is None else
                                 {"found": False})
            if unexpected_marker.get("found"):
                append_deployment_audit(audit_path, {
                    "time": self._loop_attr("time", time).time(),
                    "event": "unexpected_marker_found_during_rollback",
                    **unexpected_marker,
                })
            self._restore_baseline_preserving_primary(
                audit_path, primary_error)

    def _execute_patch_probe_plan(self, directory: Path, *,
                                  control_only: bool = False,
                                  plan_override: dict | None = None,
                                  marker_size_fn=None) -> tuple[dict, list]:
        """Execute the confirmed plan, or just its pre-trigger prefix."""
        plan = plan_override if isinstance(plan_override, dict) else self.plan
        if not isinstance(plan, dict):
            raise RepairError(
                "preparation_failed",
                "Patch-site diagnostic has no execution plan")
        if control_only:
            original = plan.get("requests")
            requests = original if not isinstance(original, list) else [
                item for item in original
                if isinstance(item, dict)
                and item.get("expect") not in {"fatal_exit", "marker_created"}
            ]
            if not requests:
                raise RepairError(
                    "preparation_failed",
                    "Patch-site diagnostic has no normal control request")
            plan = {
                **plan,
                "requests": requests,
                # A control-only replay intentionally omits the confirmed
                # trigger; its confirmations must not make it look failed.
                "confirmations": [],
            }
        if plan.get("protocol") == HTTP_ASCII_HNAP_SOAPACTION_PORT80:
            execution = self._loop_attr("execute_hnap_fatal_plan", execute_hnap_fatal_plan)(
                self.control, plan, stage_dir=directory,
                exit_timeout=float(
                    self.cfg["firmware"]["poc_request_timeout"]),
                deadline=self.deadline,
                response_timeout=float(getattr(
                    self.control, "timeout",
                    self.cfg["firmware"]["poc_request_timeout"])),
                allow_fault_absent=True)
        elif (plan.get("protocol") in (None, HTTP_ASCII_GET_HEAD_PORT80)
              and isinstance(plan.get("requests"), list)
              and plan["requests"]
              and (plan.get("outcome") == "fatal_exit"
                   or plan.get("confirmations")
                   or any(isinstance(item, dict)
                          and item.get("expect") == "fatal_exit"
                          for item in plan.get("requests", []))
                   or control_only)):
            # A GET/HEAD plan may carry a short control request before the
            # long-path trigger; ``execute_steps`` only accepts the multi-step
            # protocols, so route through the simple-HTTP fatal executor the
            # runtime sink probe already uses (CVE-2025-6291 regression).
            execution = self._loop_attr("execute_plan", execute_plan)(
                self.control, {**plan, "protocol": HTTP_ASCII_GET_HEAD_PORT80},
                stage_dir=directory,
                exit_timeout=float(
                    self.cfg["firmware"]["poc_request_timeout"]),
                deadline=self.deadline,
                transaction=self.lock.id if self.lock else None,
                allow_fault_absent=True,
                **({"marker_size_fn": marker_size_fn}
                   if marker_size_fn is not None else {}))
        else:
            execution = self._loop_attr("execute_steps", execute_steps)(
                self.control, plan["requests"], protocol=plan.get("protocol"),
                phase="candidate",
                marker=plan.get("marker")
                if plan.get("outcome") == "command_injection_marker" else None,
                exit_timeout=float(
                    self.cfg["firmware"]["poc_request_timeout"]),
                deadline=self.deadline,
                allow_fatal_exit=(
                    not control_only
                    and plan.get("outcome") == "fatal_exit"),
                post_response_exit_timeout=min(
                    float(self.cfg["firmware"]["poc_request_timeout"]), 1.0),
                **({"marker_size_fn": marker_size_fn}
                   if marker_size_fn is not None else {}))
        results = (
            execution["requests"]
            if isinstance(execution.get("requests"), list)
            else execution.get("results", [])
        )
        return execution, results

    def _execute_capacity_scenarios(self, directory: Path,
                                    site: int | None = None,
                                    source_field: str | None = None) -> dict:
        """Replay confirmed normal samples, then the confirmed trigger.

        HNAP capacity is a statistical boundary over already validated normal
        requests.  The normal control in the confirmed plan is always used;
        additional distinct pass tests are replayed when available.  Each
        request executes in marker order so the capacity observer can bind
        records to request identity.
        """
        if self.plan.get("protocol") != HTTP_ASCII_HNAP_SOAPACTION_PORT80:
            plan_override = None
            raw_reqs = self.plan.get("requests") if isinstance(self.plan, dict) else None
            if isinstance(raw_reqs, list) and source_field:
                confirmed_ids = set(self.plan.get("confirmations") or [])
                trig_idx = next((
                    idx for idx, item in enumerate(raw_reqs)
                    if isinstance(item, dict)
                    and (item.get("id") in confirmed_ids
                         or item.get("expect") == "fatal_exit")
                ), None)
                if trig_idx is not None:
                    benign = self._benign_lookup_variant(
                        raw_reqs[trig_idx], source_field)
                    if benign is not None:
                        existing_paths = {
                            (item.get("method", "GET"), item.get("path"),
                             tuple(sorted((item.get("form") or {}).items())))
                            for item in raw_reqs[:trig_idx]
                            if isinstance(item, dict)
                        }
                        benign_sig = (
                            benign.get("method", "GET"), benign.get("path"),
                            tuple(sorted((benign.get("form") or {}).items())))
                        if benign_sig not in existing_paths:
                            plan_override = {
                                **self.plan,
                                "requests": [
                                    *raw_reqs[:trig_idx],
                                    benign,
                                    *raw_reqs[trig_idx:],
                                ],
                            }
            execution, execution_results = self._execute_patch_probe_plan(
                directory, control_only=False, plan_override=plan_override,
                marker_size_fn=(
                    (lambda: self._runtime_capacity_marker_size(site))
                    if site is not None else None))
            if isinstance(execution, dict) and "requests" not in execution \
                    and isinstance(execution.get("results"), list):
                execution["requests"] = execution["results"]
            target_start = execution.get("target_start")
            target_end = execution.get("target_end")
            start_sha = (target_start.get("sha256")
                         if isinstance(target_start, dict) else None)
            expected_crash = any(
                isinstance(item, dict)
                and item.get("expect") == "fatal_exit"
                and item.get("status") == "fault_confirmed"
                for item in execution_results
            )
            if (execution.get("stable_identity") is not True
                    and expected_crash
                    and isinstance(start_sha, str) and start_sha
                    and isinstance(target_end, dict)
                    and target_end.get("state") == "unavailable"):
                self.control.restart(
                    transaction=self.lock.id if self.lock else None)
                restarted = self.control.current_target()
                if isinstance(restarted, dict) and restarted.get("sha256") == start_sha:
                    execution["target_end"] = restarted
                    execution["stable_identity"] = True
                    execution["restarted_after_expected_crash"] = True
            return execution
        scenario_records: list[dict] = []
        trigger = None
        confirmed_ids = set(self.plan.get("confirmations") or [])
        for request in self.plan.get("requests", []):
            if isinstance(request, dict) and request.get("id") in confirmed_ids:
                trigger = request
                break
        if trigger is None:
            execution, _ = self._execute_patch_probe_plan(
                directory, control_only=False)
            return execution
        normal_scenarios = self._validated_normal_hnap_scenarios()
        # Preserve the confirmed normal controls in their exact plan order,
        # then add distinct generated pass requests.
        normal_requests = [
            item for item in self.plan.get("requests", [])
            if isinstance(item, dict)
            and item.get("id") not in confirmed_ids
            and item.get("expect") != "fatal_exit"
        ]
        seen: set[str] = set()
        scenario_records.extend({
            "source": "confirmed_plan",
            "test_id": item.get("id"),
            **({"xml_body": item["xml_body"]}
               if item.get("xml_body") is not None else {}),
            **({"soap_action_quoted": item["soap_action_quoted"]}
               if item.get("soap_action_quoted") is not None else {}),
            "method": item.get("method", "POST"),
            "path": item.get("path", HNAP_PATH),
            "soap_action": item.get("soap_action"),
        } for item in normal_requests)
        for item in normal_requests:
            text = self._soap_action_text(item.get("soap_action"))
            if text is not None:
                seen.add(hashlib.sha256(text.encode(
                    "ascii", "strict")).hexdigest())
        for scenario in normal_scenarios:
            request = scenario["request"]
            text = self._soap_action_text(request.get("soap_action"))
            identity = hashlib.sha256(text.encode(
                "ascii", "strict")).hexdigest() if text is not None else None
            if identity is not None and identity in seen:
                continue
            if identity is not None:
                seen.add(identity)
            scenario_records.append({
                "source": scenario["source"],
                "test_id": scenario.get("test_id"),
                **({"xml_body": request["xml_body"]}
                   if request.get("xml_body") is not None else {}),
                **({"soap_action_quoted": request["soap_action_quoted"]}
                   if request.get("soap_action_quoted") is not None else {}),
                "method": request.get("method", "POST"),
                "path": request.get("path", HNAP_PATH),
                "soap_action": request.get("soap_action"),
            })
        # A lookup that only one handler reaches (e.g. Login's <Action>) is
        # never executed by a GetDeviceSettings control, so no validated
        # normal test observes it and the capacity decision would report
        # normal_observation_missing.  Replay the confirmed trigger with the
        # looked-up field shortened to a benign value: same SOAPAction, same
        # XML shape, same code path, only the observed value is short.
        benign = self._benign_lookup_variant(trigger, source_field)
        if benign is not None:
            text = self._soap_action_text(benign.get("soap_action"))
            identity = hashlib.sha256(text.encode(
                "ascii", "strict")).hexdigest() if text is not None else None
            if identity is None or identity not in seen:
                scenario_records.append({
                    "source": "controller_benign_lookup_variant",
                    **({"xml_body": benign["xml_body"]}
                       if benign.get("xml_body") is not None else {}),
                    "method": benign.get("method", "POST"),
                    "path": benign.get("path", HNAP_PATH),
                    "soap_action": benign.get("soap_action"),
                })
        if not scenario_records:
            execution, _ = self._execute_patch_probe_plan(
                directory, control_only=False)
            return execution

        results: list[dict] = []
        baseline_sha = self.control.current_target()["sha256"]
        protocol = HTTP_ASCII_HNAP_SOAPACTION_PORT80
        for index, item in enumerate(scenario_records, start=1):
            request = {key: value for key, value in item.items()
                       if key in {"method", "path", "host", "soap_action",
                                  "soap_action_quoted", "xml_body"}}
            exits_before = len(self.control.target_exits())
            marker_before = (self._runtime_capacity_marker_size(site)
                             if site is not None else None)
            delivery = self._loop_attr("deliver_request", deliver_request)(
                self.control, request, protocol=protocol,
                timeout=max(0.0, float(getattr(
                    self.control, "timeout",
                    self.cfg["firmware"]["poc_request_timeout"]))))
            new_exits = observe_exits(
                self.control, exits_before,
                float(self.cfg["firmware"]["poc_request_timeout"]),
                deadline=self.deadline)
            record = {
                "id": f"capacity_normal_{index}",
                "expect": "response",
                "request": request,
                "delivery": delivery,
                "status": "ok", "exits": new_exits,
                "source": item.get("source"),
                "source_test_id": item.get("test_id"),
                **({"marker_bytes_before": marker_before,
                    "marker_bytes_after": self._runtime_capacity_marker_size(site)}
                   if site is not None else {}),
            }
            response_bytes = bytes.fromhex(delivery.get("response_hex", ""))
            if new_exits or self.control.current_target()["sha256"] != baseline_sha:
                record["status"] = "control_killed_service"
            elif not delivery_complete(delivery):
                record["status"] = "control_incomplete_response"
            elif http_status(response_bytes) is None:
                record["status"] = "control_no_response"
            results.append(record)
            save_json(directory / "capacity-replay-progress.json",
                      {"results": results})
            if record["status"] != "ok":
                break
        if all(item.get("status") == "ok" for item in results):
            exits_before = len(self.control.target_exits())
            marker_before = (self._runtime_capacity_marker_size(site)
                             if site is not None else None)
            request = {key: value for key, value in trigger.items()
                       if key in {"method", "path", "host", "soap_action",
                                  "soap_action_quoted", "xml_body"}}
            trigger_item = {
                "id": "capacity_trigger",
                "expect": "fatal_exit",
                **request,
            }
            evidence = self._loop_attr("hnap_trigger_fault_record", hnap_trigger_fault_record)(
                self.control, trigger_item,
                request=request,
                exit_timeout=float(
                    self.cfg["firmware"]["poc_request_timeout"]),
                deadline=self.deadline,
                response_timeout=float(getattr(
                    self.control, "timeout",
                    self.cfg["firmware"]["poc_request_timeout"])))
            # A candidate that removes the confirmed fault is important
            # evidence, but it must not abort before marker collection.
            results.append({
                key: evidence.get(key)
                for key in (
                    "id", "expect", "request", "delivery",
                    "observation", "exit_record", "exits", "status",
                    "delivered", "fault_observation", "fault_error",
                )
                if key in evidence
            })
            results[-1].update({
                "id": "capacity_trigger",
                "expect": "fatal_exit",
                "request": request,
                "source": "confirmed_plan",
                "source_test_id": trigger.get("id"),
                **({"marker_bytes_before": marker_before,
                    "marker_bytes_after": self._runtime_capacity_marker_size(site)}
                   if site is not None else {}),
            })
            save_json(directory / "capacity-replay-progress.json",
                      {"results": results})
        execution = {
            "confirmed": all(
                item.get("status") == "ok" or
                (item.get("id") == "capacity_trigger"
                 and item.get("status") == "fault_confirmed")
                for item in results),
            "outcome": "fatal_exit",
            "protocol": protocol,
            "confirmations": [trigger.get("id")],
            "confirmed_ids": [trigger.get("id")],
            "missing": [],
            "control_failures": [
                item.get("id") for item in results
                if str(item.get("status", "")).startswith("control_")],
            "requests": [
                {key: item.get(key)
                 for key in ("id", "expect", "status", "request",
                             "source", "source_test_id", "delivered",
                             "fault_observation", "exits",
                             "marker_bytes_before", "marker_bytes_after")}
                for item in results],
            "detail": [{**item, "delivery": {
                key: item.get("delivery", {}).get(key)
                for key in ("receive", "bytes", "sha256")}}
                for item in results],
            "target_start": {"sha256": baseline_sha},
            "target_end": self.control.current_target(),
            "baseline_exits": 0,
            "stable_identity": (
                self.control.current_target()["sha256"] == baseline_sha),
            "capacity_scenario_basis": {
                "normal_samples": len(scenario_records),
                "normal_sources": [item.get("source")
                                   for item in scenario_records],
            },
        }
        save_json(directory / "capacity-replay.json", execution)
        return execution

    @staticmethod
    def _patch_probe_control_status(results: list) -> str | None:
        statuses = {
            str(item.get("status"))
            for item in results if isinstance(item, dict)
        }
        if any(status.startswith("control_") for status in statuses):
            return "failed"
        if statuses and statuses <= {"ok", "fault_confirmed"}:
            return "ok"
        return "inconclusive"

    def _patch_site_runtime_reachability(self, answer: dict, entry: dict,
                                         stage: str) -> dict | None:
        """Reject a structurally valid site when the confirmed flow misses it.

        Infrastructure and pre-trigger replay failures remain inconclusive so
        rehost jitter is not mislabeled as a static localization failure.
        """
        fault = self.fault_summary()
        if (self.control is None or fault.get("outcome") != "fatal_exit"
                or self.cfg["repair"].get(
                    "firmware_patch_site_hit_gate", True) is not True):
            return None
        ledger = self.ledger_for_target()
        evidence_id = answer.get("evidence")
        probes = (ledger.effective_patch_site_probes()
                  if hasattr(ledger, "effective_patch_site_probes")
                  else ledger.by_kind("patch_site_probe"))
        site = self._query_address(entry.get("site"))
        # Relocalization creates a fresh evidence id for the same baseline
        # address.  Runtime reachability belongs to the exact site; decisive
        # hits and misses are reusable and do not consume the probe budget.
        prior = next((
            item for item in reversed(probes)
            if item.get("code_site_evidence") == evidence_id
            or (site is not None
                and self._query_address(item.get("site")) == site
                and item.get("outcome") in {"hit", "not_observed"})
        ), None)
        if prior is not None:
            observation = {key: prior.get(key) for key in (
                "site", "site_hex", "outcome", "failure_kind", "failed_steps")}
            observation["cached"] = True
        else:
            real_probes = {
                self._query_address(item.get("site"))
                for item in probes
                if item.get("outcome") in {"hit", "not_observed"}
            }
            limit = max(1, int(self.cfg["repair"].get(
                "firmware_patch_site_probe_limit", 3)))
            candidate_is_fatal_copy = str(
                entry.get("callee") or "").lower() in FATAL_COPY_CALLEE_NAMES
            candidate_is_direct_jal = entry.get("sequence") == "direct_jal"
            exempt_lookup_callees = {
                name.lower() for name in INPUT_LOOKUP_CALLEE_NAMES
            } | {"nvram_get", "nvram_bufget", "nvram_safe_get"}
            candidate_is_input_lookup = (
                str(entry.get("callee") or "").lower() in exempt_lookup_callees)
            if (site not in real_probes
                    and not (candidate_is_fatal_copy or candidate_is_direct_jal
                             or candidate_is_input_lookup)
                    and len(real_probes) >= limit):
                observation = {
                    "site": entry.get("site"),
                    "site_hex": f"0x{int(entry.get('site', 0)):08x}",
                    "outcome": "inconclusive",
                    "failure_kind": "probe_limit_reached",
                    "failed_steps": [],
                    "cached": False,
                }
            else:
                root = self.root / stage / "patch-site-probes"
                attempt = len(list(root.glob(f"{int(entry['site']):08x}-*")))
                try:
                    observation = self._patch_site_hit_probe({
                        "site": entry["site"],
                        "expected_hex": entry["bytes_hex"],
                        "evidence": [evidence_id],
                    }, root / f"{int(entry['site']):08x}-{attempt + 1:03d}")
                except RepairError as exc:
                    observation = {
                        "site": entry.get("site"),
                        "site_hex": f"0x{int(entry.get('site', 0)):08x}",
                        "outcome": "inconclusive",
                        "failure_kind": "probe_infrastructure_failed",
                        "claim_kind": "controller_probe_failure",
                        "affects_site_fact": False,
                        "error_status": exc.status,
                        "error": str(exc)[:1000],
                        "failed_steps": [],
                    }
                    probe_record = {
                        "annotation":
                            "diagnostic call-through marker; not a repair",
                        "code_site_evidence": evidence_id,
                        "site": observation.get("site"),
                        "site_hex": observation.get("site_hex"),
                        "outcome": observation.get("outcome"),
                        "failure_kind": observation.get("failure_kind"),
                        "claim_kind": "controller_probe_failure",
                        "affects_site_fact": False,
                        "error_status": observation.get("error_status"),
                        "error": observation.get("error"),
                        "failed_steps": [],
                    }
                    if isinstance(getattr(exc, "failure", None), dict):
                        probe_record["failure_details"] = exc.failure
                    probe_id = ledger.add(
                        "patch_site_probe", probe_record)
                    observation["evidence"] = probe_id
                    save_json(self.root / stage /
                              "patch-site-probes" / "result.json", {
                                  "probes": [item for item in ledger.by_kind(
                                      "patch_site_probe")],
                              })
                    failure = RepairError(
                        "infrastructure_failed",
                        f"Patch-site probe infrastructure failed for site "
                        f"{site:#x}" if site is not None else
                        "Patch-site probe infrastructure failed")
                    failure.failure = {
                        **(exc.failure if isinstance(
                            getattr(exc, "failure", None), dict) else {}),
                        "probe_evidence": probe_id,
                        "probe_site": site,
                    }
                    raise failure from exc
                observation = self._refine_patch_probe_observation(
                    observation)
            probe_record = {
                "annotation": "diagnostic call-through marker; not a repair",
                "code_site_evidence": evidence_id,
                "site": observation.get("site"),
                "site_hex": observation.get("site_hex"),
                "outcome": observation.get("outcome"),
                "failure_kind": observation.get("failure_kind"),
                "claim_kind": observation.get("claim_kind", "site_observation"),
                "affects_site_fact": observation.get("affects_site_fact", True),
                **({"probe_lineage": observation.get("probe_lineage")}
                   if isinstance(observation.get("probe_lineage"), dict)
                   else {}),
                **({"error_status": observation.get("error_status")}
                   if observation.get("error_status") is not None else {}),
                **({"error": observation.get("error")}
                   if observation.get("error") is not None else {}),
                "failed_steps": observation.get("failed_steps", []),
            }
            if probe_limit_reached := (
                    observation.get("outcome") == "inconclusive"
                    and observation.get("failure_kind")
                    == "probe_limit_reached"):
                probe_record["synthetic"] = True
            probe_id = ledger.add("patch_site_probe", probe_record)
            observation["evidence"] = probe_id
            (self.root / stage / "patch-site-probes" / "result.json").parent.mkdir(
                parents=True, exist_ok=True)
            save_json(self.root / stage / "patch-site-probes" / "result.json", {
                "probes": [item for item in ledger.by_kind(
                    "patch_site_probe")],
            })
        probe_limit_reached = (
            observation.get("outcome") == "inconclusive"
            and observation.get("failure_kind") == "probe_limit_reached")
        if observation.get("outcome") == "not_observed":
            self._record_runtime_site_exclusion(site, "runtime_not_observed")
            ledger.reject_code_site(
                evidence_id, session_id=f"{stage}-runtime-reachability",
                semantic_class="patch_site_runtime_not_confirmed")
            return {
                "stage": stage,
                "error": ("The registered call site has no confirmed runtime "
                          "hit during the confirmed trigger scenario"),
                "submitted_evidence": evidence_id,
                "patch_site_probe": observation,
                "rule": ("Register a different exact redirectable call with "
                         "a confirmed runtime hit or decisive argument "
                         "evidence; do not resubmit this site"),
                "budget_charged": False,
            }
        if probe_limit_reached:
            self._record_runtime_site_exclusion(site, "runtime_probe_only")
            return {
                "stage": stage,
                "error": ("Runtime probe capacity is exhausted; this site "
                          "was not tested and cannot be nominated in this "
                          "run"),
                "submitted_evidence": evidence_id,
                "patch_site_probe": observation,
                "rule": ("Prefer a site already confirmed by a runtime hit "
                         "or decisive argument evidence; if none remains, "
                         "report insufficient evidence instead of nominating "
                         "more untested sites"),
                "budget_charged": False,
            }
        if observation.get("outcome") != "hit":
            observation = self._refine_patch_probe_observation(observation)
            probe_evidence = observation.get("evidence")
            if observation.get("failure_kind") == "probe_contract_failed":
                site = self._query_address(entry.get("site"))
                if site is not None:
                    controller_failures = getattr(
                        self, "_controller_probe_contract_failures", None)
                    if controller_failures is None:
                        controller_failures = {}
                        self._controller_probe_contract_failures = (
                            controller_failures)
                    controller_failures[site] = {
                        "failure_kind": observation.get("failure_kind"),
                        "failure_layer": observation.get("failure_layer"),
                        "evidence": observation.get("evidence"),
                        "claim_kind": "controller_probe_failure",
                        "affects_site_fact": False,
                    }
                    observation["claim_kind"] = "controller_probe_failure"
                    observation["affects_site_fact"] = False
                    if isinstance(probe_evidence, str):
                        ledger.append_probe_refinement(probe_evidence, {
                            "outcome": observation.get("outcome"),
                            "failure_kind": observation.get("failure_kind"),
                            "failure_layer": observation.get("failure_layer"),
                            "claim_kind": "controller_probe_failure",
                            "affects_site_fact": False,
                            "reason": (
                                "Controller-generated probe diagnostics are "
                                "not site facts"),
                        })
            elif observation.get("failure_kind") in {
                    "probe_redirect_contract_failed",
                    "probe_wrapper_contract_failed"}:
                site = self._query_address(entry.get("site"))
                controller_failures = getattr(
                    self, "_controller_probe_contract_failures", None)
                if controller_failures is None:
                    controller_failures = {}
                    self._controller_probe_contract_failures = (
                        controller_failures)
                controller_failures[site] = {
                    "failure_kind": observation.get("failure_kind"),
                    "failure_layer": observation.get("failure_layer"),
                    "evidence": observation.get("evidence"),
                    "claim_kind": "controller_probe_failure",
                    "affects_site_fact": False,
                }
            elif observation.get("failure_kind") in {
                    "probe_control_incomplete",
                    "probe_infrastructure_failed",
                    "scenario_did_not_reach_trigger",
                    "probe_redirect_contract_failed",
                    "probe_wrapper_contract_failed"}:
                inconclusive_sites = getattr(
                    self, "_runtime_probe_inconclusive_sites", None)
                if inconclusive_sites is None:
                    inconclusive_sites = set()
                    self._runtime_probe_inconclusive_sites = inconclusive_sites
                inconclusive_sites.add(site)
            self.report.setdefault("warnings", []).append({
                "stage": "patch-site-hit-probe",
                "site": observation.get("site"),
                "outcome": observation.get("outcome"),
                "failure_kind": observation.get("failure_kind"),
                "notice": ("Runtime reachability was inconclusive; the site "
                           "was not rejected on infrastructure evidence"),
            })
            save_json(self.root / "report.json", self.report)
        return None

    def _record_runtime_site_exclusion(self, site: int | None,
                                       reason: str) -> None:
        """Promote a decisive runtime exclusion from a stage-local probe."""
        site = self._query_address(site)
        if site is None or reason not in {
                "runtime_not_observed", "runtime_probe_only"}:
            return
        not_observed = getattr(
            self, "_runtime_not_observed_sites", None)
        probe_only = getattr(
            self, "_runtime_probe_only_sites", None)
        if not_observed is None:
            not_observed = set()
            self._runtime_not_observed_sites = not_observed
        if probe_only is None:
            probe_only = set()
            self._runtime_probe_only_sites = probe_only
        target = (not_observed
                  if reason == "runtime_not_observed"
                  else probe_only)
        target.add(site)

    @property
    def _runtime_ineligible_sites(self) -> set[int]:
        """Sites excluded by terminal semantic or runtime verifier facts."""
        return (self._semantically_rejected_sites
                | self._runtime_retired_sites
                | self._runtime_not_observed_sites
                | self._runtime_probe_only_sites)

    def _retire_runtime_patch_mode(self, site: int, mode: str) -> None:
        """Retire one strategy without over-generalizing it to every mode."""
        site = self._query_address(site)
        if site is None:
            return
        if mode in {"wrapper", "block_only_wrapper"}:
            self._runtime_block_only_retired_sites.add(site)
        if mode in {"effect", "structured_normalization"}:
            self._runtime_structured_retired_sites.add(site)
        if (site in self._runtime_block_only_retired_sites
                and site in self._runtime_structured_retired_sites):
            self._runtime_retired_sites.add(site)

    @classmethod
    def _annotate_patch_site_capabilities(cls, coverage: dict) -> None:
        """Attach arbitration state to each model-visible patch site.

        The index is evidence/capability provenance, not a second hidden
        allow-list.  Semantic and runtime state remain explicit on every
        candidate so registration can be decided from the same object that is
        shown to the model.
        """
        crash_route = coverage.get("crash_route")
        crash_route = crash_route if isinstance(crash_route, dict) else {}
        semantic = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("rejected_sites", []))
            if address is not None
        }
        retired = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("runtime_retired_sites", []))
            if address is not None
        }
        not_observed = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("runtime_not_observed_sites", []))
            if address is not None
        }
        probe_only = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("runtime_probe_only_sites", []))
            if address is not None
        }
        hits = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("runtime_hit_sites", []))
            if address is not None
        }
        inconclusive = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get(
                    "runtime_probe_inconclusive_sites", []))
            if address is not None
        }
        block_only_retired = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("runtime_block_only_retired_sites", []))
            if address is not None
        }
        structured_retired = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get(
                    "runtime_structured_normalization_retired_sites", []))
            if address is not None
        }
        for candidate in crash_route.get(
                "patch_site_capability_index", []):
            if not isinstance(candidate, dict):
                continue
            site = cls._query_address(candidate.get("site"))
            if site is None:
                continue
            reasons: list[str] = []
            if site in semantic:
                candidate["semantic_state"] = "rejected"
                reasons.append("semantic_rejection")
            else:
                candidate["semantic_state"] = "available"
            if site in retired:
                candidate["runtime_state"] = "hit_but_unfixed"
                reasons.append("runtime_retired")
            elif site in not_observed:
                candidate["runtime_state"] = "not_observed"
                reasons.append("runtime_not_observed")
            elif site in probe_only:
                candidate["runtime_state"] = "probe_only_untested"
                reasons.append("runtime_probe_capacity_exhausted")
            elif site in hits:
                candidate["runtime_state"] = "hit"
            elif site in inconclusive:
                candidate["runtime_state"] = "probe_inconclusive"
            else:
                candidate["runtime_state"] = "unknown"
            candidate["registration_eligible"] = not reasons
            candidate["registration_ineligibility_reasons"] = reasons
            if site in retired:
                candidate["mode_states"] = {
                    "block_only_wrapper": "retired",
                    "structured_normalization": "retired",
                }
            else:
                candidate["mode_states"] = {
                    "block_only_wrapper": (
                        "retired" if site in block_only_retired
                        else "available"),
                    "structured_normalization": (
                        "retired" if site in structured_retired
                        else "eligible_if_authorized"),
                }

    def _patch_site_terminal_status(self) -> str:
        """Distinguish an exhausted capability from missing localization."""
        # Instance snapshot only.  The former class-level
        # ``_patch_site_capability_cache`` was written by the classmethod
        # ``_marker_handler_coverage`` and therefore leaked capability
        # facts between workflow instances (every test builds a new one).
        candidates = set(self._patch_site_capability_sites)
        if self._runtime_site_failures and not (
                candidates - self._runtime_ineligible_sites):
            source_state = getattr(self, "_source_boundary_probe_state", None)
            planning_events = getattr(self, "_repair_planning_events", None)
            if planning_events:
                active = [
                    event for event in planning_events
                    if isinstance(event, dict)
                    and event.get("strategy") == "input-boundary-normalizer"
                    and event.get("outcome") in {
                        "controller_probe_failed",
                        "source_observation_conflict"}
                ]
                if active:
                    return "strategy_search_incomplete"
                if not source_state:
                    return "strategy_search_incomplete"
            return "patch_capability_insufficient"
        return "localization_failed"

    def _record_localization_terminal_reason(self, reason: str) -> None:
        self.report["localization_terminal_reason"] = reason
        save_json(self.root / "report.json", self.report)

    def _record_localization_conflict(self, site: int, mode: str,
                                      category: str, *,
                                      static_rule: str,
                                      runtime_rule: str) -> dict:
        """Record the exact-to-runtime priority decision for later rounds."""
        key = (site, mode, category)
        count = self._localization_conflicts.get(key, 0) + 1
        self._localization_conflicts[key] = count
        conflict = {
            "kind": "static_runtime_conflict",
            "site": site,
            "site_hex": f"0x{site:08x}",
            "mode": mode,
            "category": category,
            "static_rule": static_rule,
            "runtime_rule": runtime_rule,
            "action": "prefer_fresh_relocalization",
            "count": count,
        }
        conflicts = self.report.setdefault("localization_conflicts", [])
        conflicts.append(copy.deepcopy(conflict))
        save_json(self.root / "report.json", self.report)
        if count > 1:
            raise RepairError(
                "localization_failed",
                "Repeated static/runtime localization conflict consumed "
                "the relocalization allowance")
        return conflict

    @staticmethod
    def _refine_patch_probe_observation(observation: dict) -> dict:
        """Separate verifier-contract failure from scenario incompleteness."""
        control_failure = next((
            item for item in observation.get("failed_steps", [])
            if isinstance(item, dict)
            and item.get("status") == "control_incomplete_response"), None)
        if control_failure is not None:
            observation["control_incomplete"] = True
            layers = observation.get("layers")
            if not isinstance(layers, list) or not layers:
                observation["failure_kind"] = (
                    "probe_contract_failed"
                    if observation.get("found") else
                    "probe_control_incomplete")
                return observation
            marker_layer = layers[-1]
            marker_found = marker_layer.get("marker_found") is True
            if marker_found:
                observation["failure_kind"] = "probe_contract_failed"
                return observation
            first_bad = next((item for item in layers
                              if isinstance(item, dict)
                              and item.get("control_status") != "ok"), None)
            if first_bad is None:
                observation["failure_kind"] = "probe_control_incomplete"
                return observation
            observation["failure_layer"] = first_bad.get("layer")
            observation["failure_kind"] = {
                "redirect_passthrough": "probe_redirect_contract_failed",
                "wrapper_passthrough": "probe_wrapper_contract_failed",
                "marker_wrapper": "probe_control_incomplete",
            }.get(first_bad.get("layer"), "probe_control_incomplete")
        return observation

    @staticmethod
    def _effective_patch_site_probes(ledger) -> list[dict]:
        """Read probes through later controller-failure refinements."""
        return (ledger.effective_patch_site_probes()
                if hasattr(ledger, "effective_patch_site_probes")
                else ledger.by_kind("patch_site_probe"))

    def _runtime_conflict_reason(self, site: int,
                                 mode: str = "wrapper",
                                 include_semantic: bool = True) -> str | None:
        """Return the verifier rule that makes this site/mode ineligible."""
        site = self._query_address(site)
        if site is None:
            return None
        if include_semantic and site in getattr(
                self, "_semantically_rejected_sites", set()):
            return "semantic_rejection"
        if site in getattr(self, "_runtime_retired_sites", set()):
            return "runtime_hit_but_unfixed"
        if site in getattr(self, "_runtime_not_observed_sites", set()):
            return "runtime_not_observed"
        if site in getattr(self, "_runtime_probe_only_sites", set()):
            return "runtime_probe_capacity_exhausted"
        # Controller-generated probe failures are evidence about the probe
        # build, not about this original site.  They never participate in
        # site/mode arbitration; their diagnostic claims are retained in
        # _controller_probe_contract_failures for report-only replay.
        return None

    def _runtime_hit_for_site(self, site: int) -> bool:
        site = self._query_address(site)
        if site is None:
            return False
        return next((
            item.get("outcome") == "hit"
            for item in reversed(self._effective_patch_site_probes(
                self.ledger_for_target()))
            if item.get("site") == site
        ), False)

    def _runtime_sink_probe_scenario(self) -> list[dict] | None:
        """Return the original scenario prefix through a marker trigger.

        A confirmed marker trigger is not a standalone request.  Authentication,
        anti-CSRF field capture, cookies, and page navigation establish the
        session state required by the trigger.  Slice the already-validated
        plan from its first step through the final confirmed trigger so runtime
        probes replay that same prefix instead of sending an unauthenticated
        final POST.
        """
        plan, reproduction = self.plan, self.reproduction
        if not isinstance(plan, dict) or not isinstance(reproduction, dict):
            return None
        confirmed = set(reproduction.get("confirmed_ids") or [])
        requests = [item for item in plan.get("requests", [])
                    if isinstance(item, dict)]
        trigger = next((
            item for item in requests
            if item.get("expect") == "fatal_exit"
            and (not confirmed or item.get("id") in confirmed)), None)
        # Older PoC analysis records can contain the neutral request list
        # without the later protocol/outcome summary fields.  A fully GET/HEAD
        # plan with a confirmed fatal trigger is unambiguously the simple HTTP
        # capability; derive only those summary fields and do not widen the
        # request encoding here.
        derived_simple_http_fatal = (
            trigger is not None
            and plan.get("protocol") is None
            and plan.get("outcome") is None
            and bool(requests)
            and all(item.get("method") in {"GET", "HEAD"}
                    and isinstance(item.get("path"), str)
                    and not item.get("body")
                    for item in requests))
        if ((plan.get("protocol") == HTTP_ASCII_GET_HEAD_PORT80
                and plan.get("outcome") == "fatal_exit")
                or derived_simple_http_fatal):
            return [trigger] if isinstance(trigger, dict) else None
        if (plan.get("protocol") not in {HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                                       HTTP_ASCII_HNAP_SESSION_PORT80,
                                       HTTP_ASCII_SOAP_MULTI_PORT,
                                       UDP_ASCII_SSDP_MSEARCH_PORT1900}
                or plan.get("outcome") not in {
                    "command_injection_marker", SEMANTIC_RESPONSE_VIOLATION}):
            if not (isinstance(plan, dict) and isinstance(reproduction, dict)
                    and plan.get("protocol")
                    == HTTP_ASCII_HNAP_SOAPACTION_PORT80
                    and plan.get("outcome") == "fatal_exit"):
                return None
            trigger_index = None
            for index, item in enumerate(plan.get("requests", [])):
                if (isinstance(item, dict) and item.get("expect")
                        == "fatal_exit" and item.get("id")
                        in (reproduction.get("confirmed_ids") or [])):
                    trigger_index = index
            if trigger_index is None:
                return None
            if not any(isinstance(item, dict)
                       and item.get("expect") not in {"fatal_exit"}
                       for item in plan.get("requests", [])[:trigger_index]):
                return None
            return [item for item in plan.get("requests", [])[:trigger_index + 1]
                    if isinstance(item, dict)]
        confirmed = set(reproduction.get("confirmed_ids") or [])
        trigger_index = None
        for index, item in enumerate(plan.get("requests", [])):
            if (isinstance(item, dict) and item.get("id") in confirmed
                    and item.get("expect") in {
                        "marker_created", SEMANTIC_STEP_EXPECTATION}):
                trigger_index = index
        if trigger_index is None:
            return None
        steps = [item for item in plan.get("requests", [])[:trigger_index + 1]
                 if isinstance(item, dict)]
        return steps or None

    def _runtime_sink_probe_mode(self) -> str | None:
        """Select the replay engine without widening request encoding."""
        if self.plan.get("protocol") == HTTP_ASCII_HNAP_SOAPACTION_PORT80 \
                and self.plan.get("outcome") == "fatal_exit":
            return "hnap_fatal"
        if self._runtime_sink_probe_scenario() is not None:
            return "simple_http_fatal"
        return None

    def _fatal_exit_probe_observation(self, execution: dict,
                                      scenario: list[dict] | None = None) -> dict:
        """Classify a diagnostic skip without requiring a new crash."""
        raw_results = (
            execution.get("requests")
            if isinstance(execution.get("requests"), list)
            else execution.get("results", []))
        results = [
            item for item in raw_results
            if isinstance(item, dict)]
        step_expectations = {
            item.get("id"): item.get("expect")
            for item in scenario or [] if isinstance(item, dict)}
        for item in results:
            item.setdefault("expect", step_expectations.get(item.get("id")))
        control_failed = any(
            item.get("expect") in {"response"}
            and item.get("status") != "ok"
            for item in results if isinstance(item, dict))
        trigger = next((
            item for item in results
            if item.get("expect") == "fatal_exit"), None)
        trigger_transport_failed = bool(
            isinstance(trigger, dict)
            and trigger.get("status") in {
                "trigger_delivery_failed", "trigger_fault_observation_uncertain"})
        # Legacy runs used the broad fault_not_observed state without enough
        # metadata to prove delivery.  Those observations cannot establish
        # dominance; the new exact state is required for a positive verdict.
        legacy_unclassified = bool(
            isinstance(trigger, dict)
            and trigger.get("status") == "fault_not_observed")
        trigger_exited = bool(
            isinstance(trigger, dict)
            and trigger.get("status") in {"fault_confirmed", "fatal_exit"})
        trigger_no_fault = bool(
            isinstance(trigger, dict)
            and trigger.get("exits") == []
            and (
                (trigger.get("status") == "trigger_delivered_no_fault"
                 and trigger.get("delivered") is True)
                or (trigger.get("status") == "ok"
                    and type(trigger.get("http_status")) is int)))
        if control_failed or trigger_transport_failed or legacy_unclassified:
            return {
                "status": "inconclusive",
                "passed": False,
                "dominance": None,
                "stable_identity": bool(execution.get("stable_identity")),
                "failure_kind": "transport_or_control_failure",
                **({"trigger_delivery_failed": True}
                   if isinstance(trigger, dict)
                   and trigger.get("status") == "trigger_delivery_failed"
                   else {}),
                "failed_steps": [
                    {"id": item.get("id"), "reason": item.get("reason"),
                     "status": item.get("status")}
                    for item in results
                    if item.get("status") not in {"ok", "fault_confirmed"}
                ],
            }
        if trigger is None:
            return {
                "status": "inconclusive", "passed": False,
                "dominance": None,
                "stable_identity": bool(execution.get("stable_identity")),
                "failure_kind": "scenario_did_not_reach_trigger",
                "failed_steps": [],
            }
        if trigger_no_fault:
            return {
                "status": "completed", "passed": True,
                "dominance": "dominating",
                "stable_identity": bool(execution.get("stable_identity")),
                "failure_kind": None, "failed_steps": [],
            }
        if trigger_exited:
            return {
                "status": "completed", "passed": False,
                "dominance": "path_relevant_non_dominating",
                "stable_identity": bool(execution.get("stable_identity")),
                "failure_kind": "fatal_exit_not_dominating",
                "failed_steps": [],
            }
        return {
            "status": "inconclusive",
            "passed": False,
            "dominance": None,
            "stable_identity": bool(execution.get("stable_identity")),
            "failure_kind": "trigger_fault_observation_uncertain",
            "failed_steps": [{
                "id": trigger.get("id"),
                "status": trigger.get("status"),
                "reason": "trigger outcome lacked delivered no-fault proof",
            }],
        }
        return {
            "status": "completed",
            "passed": not trigger_exited,
            "dominance": (
                "path_relevant_non_dominating"
                if trigger_exited else "dominating"),
            "stable_identity": bool(execution.get("stable_identity")),
            "failure_kind": (
                "fatal_exit_not_dominating" if trigger_exited else None),
            "failed_steps": [],
        }

    def _runtime_sink_probe_observation(self, execution: dict) -> dict:
        """Summarize a probe without treating a transport failure as a verdict."""
        if self is not None and self.fault_summary().get("outcome") == "fatal_exit":
            return self._fatal_exit_probe_observation(
                execution, getattr(self, "_last_sink_probe_scenario", None))
        if self is not None and self.fault_summary().get("outcome") == SEMANTIC_RESPONSE_VIOLATION:
            sem_ok = semantic_scenario_passed(execution, phase="candidate")
            failed_steps = [
                {"id": item.get("id"), "reason": item.get("reason"),
                 "status": item.get("status")}
                for item in execution.get("results", [])
                if isinstance(item, dict) and item.get("status") != "ok"
            ]
            return {
                "status": "completed" if sem_ok else "inconclusive",
                "passed": sem_ok,
                "dominance": "dominating" if sem_ok else None,
                "stable_identity": bool(execution.get("stable_identity")),
                "failure_kind": None if sem_ok else "semantic_violation_not_blocked",
                "failed_steps": failed_steps,
            }
        trigger = next((item for item in execution.get("results", [])
                        if isinstance(item, dict)
                        and item.get("expect") == "marker_created"), None)
        marker_after = ((trigger or {}).get("marker_after")
                        if isinstance(trigger, dict) else None)
        marker_exists = bool(isinstance(marker_after, dict)
                             and marker_after.get("exists"))
        failed_steps = [
            {"id": item.get("id"), "reason": item.get("reason"),
             "status": item.get("status")}
            for item in execution.get("results", [])
            if isinstance(item, dict) and item.get("status") != "ok"
        ]
        trigger_failed = any(item.get("id") == (trigger or {}).get("id")
                             for item in failed_steps)
        transport_or_session_failure = bool(
            failed_steps
            and any(item.get("reason") in {
                "incomplete_response", "http_status_mismatch",
                "contains_mismatch", "missing_cookie",
            } or str(item.get("reason") or "").startswith("missing_capture_fields:")
                for item in failed_steps)
        )
        if trigger_failed and marker_exists:
            transport_or_session_failure = False
        if transport_or_session_failure:
            marker_present = None
            marker_blocked = None
            status = "inconclusive"
            failure_kind = "transport_or_session_failure"
        elif marker_exists:
            marker_present = True
            marker_blocked = False
            status = "completed"
            failure_kind = "marker_not_blocked"
        elif execution.get("passed"):
            marker_present = False
            marker_blocked = True
            status = "completed"
            failure_kind = "marker_blocked"
        else:
            marker_present = False
            marker_blocked = None
            status = "inconclusive"
            failure_kind = "candidate_execution_failed"
        return {
            "status": status,
            "passed": bool(execution.get("passed") and not marker_present),
            "marker_blocked": marker_blocked,
            "marker_present": marker_present,
            "stable_identity": bool(execution.get("stable_identity")),
            "failure_kind": failure_kind,
            "failed_steps": failed_steps,
        }

    def _runtime_sink_probe(self, feedback: dict, candidates: list[dict],
                            directory: Path) -> list[dict]:
        """Deploy bounded wrappers on the private copy to disambiguate sinks."""
        if self.control is None:
            return []
        fault = self.fault_summary()
        scenario = self._runtime_sink_probe_scenario()
        if scenario is None:
            return []
        self._last_sink_probe_scenario = scenario
        self.event("runtime-sink-probe")
        limit = max(1, int(self.cfg["repair"].get(
            "firmware_runtime_sink_probe_limit", 3)))
        selected = candidates[:limit]
        results: list[dict] = []
        transaction = self.lock.id if self.lock else None
        fw = self.cfg["firmware"]
        stage_deadline = self._stage_deadline(
            "firmware_relocalize_timeout_seconds")
        directory.mkdir(parents=True, exist_ok=True)
        for candidate in selected:
            self.check_deadline()
            if self._loop_attr("time", time).monotonic() >= stage_deadline:
                raise RepairError(
                    "stage_timeout",
                    "relocalize exceeded its time budget during sink probe")
            probe_dir = directory / f"{candidate['site']:08x}"
            record = {
                "site": candidate["site"],
                "site_hex": candidate["site_hex"],
                "callee": candidate["callee"],
                "source_evidence": candidate["source_evidence"],
                "status": "inconclusive",
            }
            candidate_sha = None
            mutation_attempted = False
            try:
                mutation_attempted = True
                built = self._loop_attr("build_candidate", build_candidate)(
                    self.baseline_bytes,
                    self._runtime_sink_probe_proposal(candidate)["edits"],
                    probe_dir / "build",
                    deadline=min(self.deadline, stage_deadline))
                candidate_sha = built["record"]["candidate_sha256"]
                self._deploy_verified_target(
                    built["candidate"], candidate_sha,
                    phase="deploy_runtime_sink_probe", layer="sink",
                    audit_path=probe_dir / "probe-audit.jsonl")
                probe_mode = self._runtime_sink_probe_mode()
                if fault.get("outcome") == "fatal_exit" \
                        and probe_mode == "hnap_fatal":
                    execution = self._loop_attr("execute_hnap_fatal_plan", execute_hnap_fatal_plan)(
                        self.control, {**self.plan, "requests": scenario},
                        stage_dir=probe_dir / "replay",
                        exit_timeout=float(fw["poc_request_timeout"]),
                        deadline=self.deadline,
                        # A cut that prevents the exit is the observation
                        # this probe exists to make.  The strict reproduction
                        # path would raise reproduction_failed instead and
                        # record the decisive result as an inconclusive error.
                        allow_fault_absent=True,
                        response_timeout=float(getattr(
                            self.control, "timeout",
                            fw["poc_request_timeout"])))
                elif fault.get("outcome") == "fatal_exit" \
                        and probe_mode == "simple_http_fatal":
                    execution = self._loop_attr("execute_plan", execute_plan)(
                        self.control,
                        {**self.plan, "protocol": HTTP_ASCII_GET_HEAD_PORT80,
                         "outcome": "fatal_exit", "requests": scenario},
                        stage_dir=probe_dir / "replay",
                        exit_timeout=float(fw["poc_request_timeout"]),
                        deadline=self.deadline,
                        transaction=transaction,
                        allow_fault_absent=True)
                else:
                    marker_path = (
                        fault["marker"]["guest_path"]
                        if fault.get("outcome") == "command_injection_marker"
                        and isinstance(fault.get("marker"), dict)
                        else None
                    )
                    execution = self._loop_attr("execute_steps", execute_steps)(
                        self.control, scenario,
                        protocol=self.plan.get("protocol"),
                        phase="candidate",
                        marker=marker_path,
                        exit_timeout=float(fw["poc_request_timeout"]),
                        deadline=self.deadline)
                observation = self._runtime_sink_probe_observation(execution)
                record.update(observation)
            except RepairError as exc:
                record.update(status="inconclusive", error_status=exc.status,
                              error=str(exc)[:1000])
            finally:
                if mutation_attempted:
                    try:
                        self._loop_attr("restore", restore)(self.control, self.baseline_bytes,
                                fw["target"], transaction=transaction)
                    except RepairError as rollback_exc:
                        record["rollback_status"] = rollback_exc.status
                        record["rollback_error"] = str(rollback_exc)[:1000]
                        self.report.setdefault("warnings", []).append({
                            "stage": "runtime-sink-probe",
                            "site": candidate["site"],
                            "rollback_status": rollback_exc.status,
                            "rollback_error": str(rollback_exc)[:1000],
                        })
                        save_json(probe_dir / "record.json", record)
                        raise RepairError(
                            "infrastructure_failed",
                            f"runtime sink probe rollback failed for site "
                            f"{candidate['site']:#x}") from rollback_exc
                    record["rollback_status"] = "baseline_restored"
                else:
                    record["rollback_status"] = "not_required"
            save_json(probe_dir / "record.json", record)
            evidence_id = self.ledger_for_target().add(
                "runtime_sink_probe", {
                    "annotation": "bounded diagnostic wrapper probe; not a repair",
                    "probe_semantics": (
                        "fatal_exit_cut_dominance"
                        if fault.get("outcome") == "fatal_exit"
                        else "command_marker_block_differential"),
                    "site": candidate["site"],
                    "site_hex": candidate["site_hex"],
                    "callee": candidate["callee"],
                    "source_evidence": candidate["source_evidence"],
                    "candidate_sha256": candidate_sha,
                    "status": record["status"],
                    **({"dominance": record.get("dominance")}
                       if fault.get("outcome") == "fatal_exit" else {}),
                    **({"marker_blocked": record.get("marker_blocked"),
                        "marker_present": record.get("marker_present")}
                       if fault.get("outcome") != "fatal_exit" else {}),
                    "stable_identity": record.get("stable_identity"),
                    "failure_kind": record.get("failure_kind"),
                    "failed_steps": record.get("failed_steps", []),
                })
            record["evidence"] = evidence_id
            save_json(probe_dir / "record.json", record)
            results.append(record)
            if record.get("marker_blocked") \
                    or record.get("dominance") == "dominating":
                break
            if record.get("failure_kind") == "transport_or_session_failure":
                self.report.setdefault("warnings", []).append({
                    "stage": "runtime-sink-probe",
                    "site": candidate["site"],
                    "reason": "transport_or_session_failure",
                    "notice": (
                        "Probe scenario could not establish a decisive marker "
                        "observation; remaining sinks were not consumed"),
                })
                break
        save_json(directory / "result.json", {
            "status": "completed", "probe_limit": limit,
            "probes": results,
        })
        return results
