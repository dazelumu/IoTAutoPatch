"""Localization round query-response loop and public localization entrypoints."""
from __future__ import annotations

import copy
import json
import time
from contextlib import ExitStack
from pathlib import Path

from ..errors import RepairError
from ..storage import save_json
from .localization_helpers import (
    finalize_fatal_probe_dominance,
    finish_reason_from_model_error,
    incomplete_indirect_call_page,
    length_recovery_payload,
    registration_decision_payload,
    selected_observed_sites,
)
from .query import EvidenceSession
from .semantic_oracle import SEMANTIC_RESPONSE_VIOLATION

MAX_LOCALIZE_EXTRA_TURNS = 4


class LocalizeStageMixin:
    """Mixin driving the iterative model-led localization loop."""

    def _localize_round(self, *, stage: str, budget: int,
                        feedback: dict | None = None,
                        query_history: list[dict] | None = None,
                        candidate: Path | None = None,
                        candidate_sha256: str | None = None) -> None:
        """Run one localization or relocalization investigation phase.

        The model may issue bounded evidence queries and must eventually cite
        ledger evidence itself. The controller never selects a candidate."""
        with ExitStack() as stack:
            ctx = self._prepare_localize_round_context(
                stack=stack,
                stage=stage,
                budget=budget,
                feedback=feedback,
                query_history=query_history,
                candidate=candidate,
                candidate_sha256=candidate_sha256,
            )
            stage_deadline = ctx["stage_deadline"]
            query_max_tokens = ctx["query_max_tokens"]
            conclusion_max_tokens = ctx["conclusion_max_tokens"]
            registration_max_tokens = ctx["registration_max_tokens"]
            registration_reasoning_effort = ctx["registration_reasoning_effort"]
            query_reasoning_effort = ctx["query_reasoning_effort"]
            batch_size = ctx["batch_size"]
            no_progress_limit = ctx["no_progress_limit"]
            decisive_site_inspections = ctx["decisive_site_inspections"]
            decisive_site_discoveries = ctx["decisive_site_discoveries"]
            pagination_budget = ctx["pagination_budget"]
            ledger = ctx["ledger"]
            fault = ctx["fault"]
            crash_contexts = ctx["crash_contexts"]
            vocabulary = ctx["vocabulary"]
            prior_history = ctx["prior_history"]
            payload = ctx["payload"]
            initial_runtime_probe_done = ctx["initial_runtime_probe_done"]
            session = ctx["session"]
            crash_route_seed_answers = ctx["crash_route_seed_answers"]
            marker_coverage = ctx["marker_coverage"]
            def run_initial_runtime_probe_if_ready(
                    *, force_late_budget: bool = False) -> None:
                """Probe after model evidence, once handler coverage is closed."""
                nonlocal initial_runtime_probe_done
                if initial_runtime_probe_done:
                    return
                coverage = refresh_marker_coverage()
                if (not force_late_budget
                        and coverage.get("active")
                        and coverage.get("uncovered_addresses")):
                    return
                if fault.get("outcome") not in {
                        "command_injection_marker",
                        "fatal_exit"}:
                    return
                if fault.get("outcome") == "fatal_exit":
                    # Only a handler the model has actually inspected makes
                    # the inventory ranking meaningful; without it the probe
                    # would cut the executable's lowest-address copy again.
                    # Merely having issued any function_calls page is not
                    # enough: if none of the inspected pages exposed a
                    # redirectable copy sink, the ranking still degenerates
                    # to the address-ordered inventory tail.
                    self._seed_runtime_fatal_copy_candidates()
                    inspected = (
                        self._model_inspected_fatal_copy_sites(ledger))
                    if not inspected:
                        return
                    candidates = self._runtime_probe_candidate_sinks(
                        ledger, feedback, fault)
                    if not inspected & {item["site"] for item in candidates}:
                        return
                else:
                    candidates = self._runtime_probe_candidate_sinks(
                        ledger, feedback, fault)
                min_candidates = (
                    1 if force_late_budget
                    and fault.get("outcome") == "command_injection_marker"
                    else 2)
                if len(candidates) < min_candidates:
                    return
                probe_root = self.root / "runtime-sink-probes"
                attempt = len([
                    item for item in probe_root.glob("*")
                    if item.is_dir()])
                results = self._runtime_sink_probe(
                    feedback, candidates, probe_root / f"{attempt + 1:03d}")
                initial_runtime_probe_done = True
                if fault.get("outcome") == "fatal_exit":
                    for item in results:
                        self._authorize_capacity_aware_sink_if_proven(
                            item, payload, feedback)
                    guidance = finalize_fatal_probe_dominance(
                        results,
                        has_existing_dominator=(
                            bool(self._runtime_dominating_sites())
                            or bool(getattr(
                                self, "_controller_capacity_established_sites",
                                ()))
                            or isinstance(
                                payload.get("controller_repair_plan"), dict)),
                        block_only_retired=self._runtime_block_only_retired_sites,
                        structured_retired=self._runtime_structured_retired_sites,
                        retired=self._runtime_retired_sites,
                    )
                    if guidance is not None:
                        payload["multi_site_non_dominating_guidance"] = guidance
                payload["runtime_sink_probes"] = [{
                    "diagnostic_only": True,
                    "notice": ("A fixed wrapper was deployed on the private "
                               "session copy and rolled back. It is not a "
                               "repair candidate and does not replace fresh "
                               "register_patch_site."),
                    **{key: item.get(key) for key in (
                        "site", "site_hex", "callee", "source_evidence",
                        "status", "marker_blocked", "marker_present",
                        "dominance", "stable_identity", "evidence")},
                        "failure_kind": item.get("failure_kind"),
                        "failed_steps": item.get("failed_steps", []),
                } for item in results]
            queries = 0
            pagination_used = 0
            turns = 0
            output_failures = 0
            length_recovery_attempts = 0
            compact_length_mode = False
            compact_registration_retry = False
            no_progress_turns = 0
            registration_decision_failures = 0
            registration_gate_fatal: dict | None = None
            registration_recovery_required = False
            priority_followup_required = False
            runtime_unobserved_sites: set[int] = set()
            rejected_nomination_attempts: dict[int, int] = {}
            conclusion_failures = 0
            nomination_locked = False
            forced_registration_reason: str | None = None
            focus_checkpoint_reason: str | None = None
            known_memory_call_sites: dict[int, str] = {}
            inspected_memory_call_sites: dict[int, dict] = {}
            deferred_nominations: dict[int, dict] = {}

            def refresh_marker_coverage() -> dict:
                """Refresh mandatory handler checks after every new answer."""
                nonlocal marker_coverage
                marker_coverage = self._apply_marker_coverage(self._marker_handler_coverage(
                        fault, self.reproduction, self.plan, session.answers,
                        fallback_request=fault.get("request"),
                        crash_contexts=crash_contexts))
                runtime_unobserved_sites.update({
                    address for address in (
                        self._query_address(item.get("site"))
                            for item in self._effective_patch_site_probes(
                                self.ledger_for_target())
                        if item.get("outcome") == "not_observed")
                    if address is not None
                })
                runtime_not_observed_sites = {
                    address for address in (
                        self._query_address(item)
                        for item in marker_coverage.get(
                            "runtime_not_observed_sites", []))
                    if address is not None
                }
                runtime_not_observed_sites.update(runtime_unobserved_sites)
                # Runtime-not-observed probes are as decisive as semantic
                # rejection: priority ranking must move to the next candidate.
                self._runtime_not_observed_sites.update(
                    runtime_not_observed_sites)
                marker_coverage["rejected_sites"] = sorted(
                    self._semantically_rejected_sites
                    | self._runtime_not_observed_sites)
                marker_coverage["rejected_sites_hex"] = [
                    f"0x{item:08x}"
                    for item in marker_coverage["rejected_sites"]
                ]
                marker_coverage["runtime_retired_sites"] = sorted(
                    self._runtime_retired_sites)
                marker_coverage[
                    "runtime_block_only_retired_sites"
                ] = sorted(self._runtime_block_only_retired_sites)
                marker_coverage[
                    "runtime_structured_normalization_retired_sites"
                ] = sorted(self._runtime_structured_retired_sites)
                crash_route = marker_coverage.get("crash_route")
                if isinstance(crash_route, dict) and self._runtime_retired_sites:
                    eligible_calls = {
                        address for address in (
                            self._query_address(item)
                            for item in crash_route.get("eligible_calls", []))
                        if address is not None
                    } - self._runtime_retired_sites
                    crash_route["eligible_calls"] = sorted(eligible_calls)
                    crash_route["eligible_calls_hex"] = [
                        f"0x{item:08x}" for item in sorted(eligible_calls)]
                marker_coverage["runtime_not_observed_sites"] = sorted(
                    self._runtime_not_observed_sites)
                marker_coverage["rejected_nomination_counts"] = {
                    f"0x{site:08x}": count for site, count
                    in rejected_nomination_attempts.items()
                }
                runtime_hit_sites = {
                    address for address in (
                        self._query_address(item.get("site"))
                    for item in self._effective_patch_site_probes(
                        self.ledger_for_target())
                        if item.get("outcome") == "hit")
                    if address is not None
                } - set(marker_coverage["runtime_retired_sites"])
                marker_coverage["runtime_hit_sites"] = sorted(
                    runtime_hit_sites)
                marker_coverage[
                    "runtime_structured_normalization_eligible_sites"
                ] = sorted(
                    runtime_hit_sites
                    - self._runtime_structured_retired_sites)
                marker_coverage[
                    "runtime_block_only_retired_sites"
                ] = sorted(self._runtime_block_only_retired_sites)
                marker_coverage[
                    "runtime_structured_normalization_retired_sites"
                ] = sorted(self._runtime_structured_retired_sites)
                marker_coverage["runtime_probe_only_sites"] = sorted({
                    address for address in (
                        self._query_address(item.get("site"))
                    for item in self._effective_patch_site_probes(
                            self.ledger_for_target())
                        if item.get("outcome") == "inconclusive"
                        and item.get("failure_kind")
                        == "probe_limit_reached")
                    if address is not None
                })
                marker_coverage["runtime_probe_inconclusive_sites"] = sorted(
                    self._runtime_probe_inconclusive_sites)
                marker_coverage["runtime_dominating_sites"] = (
                    self._runtime_dominating_sites())
                self._patch_site_capability_sites = {
                    address for address in (
                        self._query_address(item.get("site"))
                        for item in marker_coverage.get("crash_route", {}).get(
                            "patch_site_capability_index", [])
                        if isinstance(item, dict))
                    if address is not None
                }
                self._annotate_patch_site_capabilities(marker_coverage)
                return marker_coverage

            def seed_decision_arguments() -> list[dict]:
                """Resolve ambiguous fatal sinks without registering a site."""
                nonlocal marker_coverage
                known = marker_coverage.get("call_arguments")
                known = known if isinstance(known, dict) else {}
                seeded: list[dict] = []
                for site in self._ambiguous_argument_seed_sites(
                        marker_coverage)[:8]:
                    if site in known:
                        continue
                    query = {"op": "call_arguments", "address": site}
                    answer = session.controller_seed(query)
                    seeded.append({"query": query, "answer": answer})
                if seeded:
                    marker_coverage = refresh_marker_coverage()
                return seeded

            def seed_pending_call_pages() -> list[dict]:
                """Finish model-selected broad call-list pages deterministically."""
                seeded: list[dict] = []
                maximum = max(4, pagination_budget * 2)
                for _ in range(maximum):
                    coverage = refresh_marker_coverage()
                    pending_handler = next((
                        item for item in coverage.get("handlers", [])
                        if isinstance(item, dict)
                        and not item.get("covered")
                        and isinstance(item.get("calls"), list)
                        and isinstance(item.get("pending_pagination"), dict)
                        and type(item["pending_pagination"].get("offset")) is int
                    ), None)
                    if pending_handler is None:
                        break
                    query = {
                        "op": "function_calls",
                        "address": pending_handler["address"],
                        "offset": pending_handler["pending_pagination"]["offset"],
                        "limit": 12,
                    }
                    answer = session.controller_seed(query)
                    seeded.append({"query": query, "answer": answer})
                if seeded:
                    refresh_marker_coverage()
                return seeded

            def deferred_nomination_gate(query: dict) -> dict | None:
                """Reject a repeated deferred site until its evidence changes.

                Registration is not a read-only investigation.  Re-submitting
                the same incomplete nomination burned the finite query budget in
                real relocalization runs.  Re-evaluate the earlier site entry:
                if decisive queries completed the chain, permit the new
                registration; otherwise return the exact missing evidence.
                """
                if query.get("op") != "register_patch_site":
                    return None
                address = self._query_address(query.get("address"))
                previous = deferred_nominations.get(address or -1)
                if address is None or previous is None:
                    return None
                eligibility = self._site_eligibility(
                    previous.get("entry") or {}, fault, session)
                if eligibility.get("decision") not in {"deferred", "rejected"}:
                    del deferred_nominations[address]
                    return None
                error = {
                    "stage": stage,
                    "error": (
                        "Patch-site nomination was already deferred and its "
                        "required evidence is still incomplete"),
                    "submitted_query": EvidenceSession.compact_query(query),
                    "semantic_eligibility": eligibility,
                    "previous_missing_evidence": previous.get("missing", []),
                    "rule": (
                        "Do not submit the same deferred address again. Run "
                        "only the decisive read-only query implied by "
                        "missing_evidence, then nominate that address or a "
                        "different site"),
                    "budget_charged": False,
                }
                session.record_rejection(query, RepairError(
                    "model_output_invalid", error["error"]))
                return error

            def pagination_continuation(query: dict) -> bool:
                """Recognize the next page of an already returned filtered list.

                This is deliberately narrow: it does not make arbitrary repeated
``` searches free and does not skip a query that narrows or broadens the filter.
                """
                if query.get("op") != "function_calls" or query.get("offset") is None:
                    return False
                for previous in reversed(session.answers):
                    if not isinstance(previous, dict):
                        continue
                    prior_query = previous.get("query")
                    prior_answer = previous.get("answer")
                    if not isinstance(prior_query, dict) or not isinstance(prior_answer, dict):
                        continue
                    if prior_query.get("op") != "function_calls":
                        continue
                    if (prior_query.get("address") == query.get("address")
                            and prior_query.get("site") == query.get("site")
                            and prior_query.get("function") == query.get("function")
                            and prior_query.get("contains") == query.get("contains")):
                        if prior_answer.get("next_offset") == query.get("offset"):
                            return True
                        if prior_answer.get("next_offset") is not None:
                            return False
                return False

            def checkpoint_after_model_evidence() -> None:
                """Focus investigation after broad model-side discoveries."""
                nonlocal forced_registration_reason, focus_checkpoint_reason
                if forced_registration_reason is not None:
                    return
                if (decisive_site_inspections > 0
                        and len(inspected_memory_call_sites)
                        >= decisive_site_inspections):
                    forced_registration_reason = (
                        "The model listed buffer-writing indirect calls and "
                        "then independently disassembled at least "
                        f"{decisive_site_inspections} distinct sites")
                elif (decisive_site_discoveries > 0
                        and len(known_memory_call_sites)
                        >= decisive_site_discoveries):
                    focus_checkpoint_reason = (
                        "The model discovered at least "
                        f"{decisive_site_discoveries} distinct buffer-writing "
                        "indirect call sites")

            def observe_decision_evidence(query: dict, answer: dict) -> None:
                """Track only sites the model discovered and then inspected."""
                op = answer.get("op")
                if op == "indirect_calls":
                    calls = answer.get("calls")
                    if isinstance(calls, list):
                        for call in calls:
                            if not isinstance(call, dict):
                                continue
                            address, callee = call.get("vaddr"), call.get("callee")
                            if type(address) is not int or not isinstance(callee, str):
                                continue
                            eligibility = self._semantic_site_eligibility(
                                {"callee": callee}, fault)
                            if eligibility.get("semantic_class") == "buffer_write":
                                known_memory_call_sites[address] = callee
                    checkpoint_after_model_evidence()
                elif op == "disassemble":
                    address = query.get("address", query.get("site"))
                    if type(address) is int and address in known_memory_call_sites:
                        inspected_memory_call_sites[address] = {
                            "address": address,
                            "callee": known_memory_call_sites[address],
                        }
                    checkpoint_after_model_evidence()

            def note_no_progress() -> None:
                nonlocal no_progress_turns
                if (fault.get("outcome") in {
                        "command_injection_marker",
                        SEMANTIC_RESPONSE_VIOLATION}
                        and not initial_runtime_probe_done
                        and no_progress_turns + 1 >= no_progress_limit):
                    run_initial_runtime_probe_if_ready(force_late_budget=True)
                    if initial_runtime_probe_done:
                        no_progress_turns = 0
                        return
                no_progress_turns += 1
                if (no_progress_turns >= no_progress_limit
                        and not conclusion_pending
                        and (forced_registration_reason is None
                             and not priority_followup_required)):
                    raise RepairError(
                        "localization_failed",
                        "Localization stopped after repeated model turns "
                        "without new evidence")

            def reject_conclusion_output(error: str) -> None:
                nonlocal conclusion_failures
                conclusion_failures += 1
                if conclusion_failures >= 3:
                    raise RepairError(
                        "localization_output_invalid",
                        f"Model did not return the required conclusion: {error[:600]}")

            max_turns = budget + MAX_LOCALIZE_EXTRA_TURNS
            conclusion_pending = False
            conclusion_only = False
            payload_budget_exhausted = False
            registration_answer: dict | None = None
            registration_answers: list[dict] = []
            multi_site_max = max(1, min(4, int(self.cfg["repair"].get(
                "firmware_multi_site_max_actions", 4))))
            scoped_relocalization_feedback: dict | None = None
            if stage == "relocalize":
                attempts_root = self.root / stage / "attempts"
                attempts_root.mkdir(parents=True, exist_ok=True)
                previous = [int(path.name) for path in attempts_root.iterdir()
                            if path.is_dir() and path.name.isdigit()]
                # Keep the crash-function constraint for every retry.  Once
                # that decisive runtime route is known, it must not be traded
                # for another broad upstream search.
                scoped_relocalization_feedback = payload.get("feedback")
                phase_dir = attempts_root / f"{max(previous, default=0) + 1:03d}"
            else:
                phase_dir = self.root / stage
            def record_localization_round(data: object, *,
                                          error: str | None = None) -> None:
                """Persist one compact localization turn for final reports."""
                summary: dict = {
                    "stage": stage,
                    "turn": turns,
                    "queries_used": queries,
                    "phase_dir": str(phase_dir / str(turns)),
                }
                if isinstance(data, dict):
                    if isinstance(data.get("query"), dict):
                        summary["query"] = EvidenceSession.compact_query(
                            data["query"])
                    elif isinstance(data.get("queries"), list):
                        summary["queries"] = [
                            EvidenceSession.compact_query(item)
                            for item in data["queries"][:4]
                            if isinstance(item, dict)]
                    if data.get("localization_failed") is True:
                        summary["localization_failed"] = True
                    if isinstance(data.get("reasoning"), str):
                        summary["reasoning"] = data["reasoning"][:400]
                if error:
                    summary["error"] = error[:600]
                self.report.setdefault("rounds", []).append(summary)
                save_json(self.root / "report.json", self.report)
            while turns < max_turns:
                if registration_gate_fatal is not None:
                    raise RepairError(
                        "localization_failed",
                        "Repeated final patch-site nominations remained "
                        f"ineligible ({registration_gate_fatal.get('stage_category', 'unknown')}): "
                        + registration_gate_fatal.get("error", "")[:500])
                self.check_deadline()
                if self._loop_attr("time", time).monotonic() >= stage_deadline:
                    raise RepairError(
                        "stage_timeout",
                        f"{stage} exceeded its firmware stage time budget")
                probe_terminal = self._probe_terminal_state(marker_coverage)
                if (probe_terminal is not None
                        and not conclusion_pending
                        and not registration_answer):
                    if probe_terminal.get("reason") == (
                            "controller_capacity_probe_failed"):
                        raise RepairError(
                            "infrastructure_failed",
                            "Controller capacity probe failed before the "
                            "input-boundary strategy could be decided: "
                            + ", ".join(
                                f"0x{item:08x}" for item in
                                probe_terminal.get(
                                    "controller_failure_sites", []))
                            + "; source candidate remains open")
                    raise RepairError(
                        "localization_failed",
                        "Runtime probe capacity is exhausted and no tested, "
                        "non-retired patch site remains; probe-only sites "
                        "cannot be nominated in this run")
                marker_coverage_pending = bool(
                    marker_coverage.get("active")
                    and marker_coverage.get("uncovered_addresses"))
                if (registration_recovery_required
                        and not marker_coverage_pending):
                    # A deferred nomination has a concrete read-only gap.  A
                    # registration-only turn here creates contradictory
                    # instructions when the gap is disassembly or handler
                    # coverage; let the model execute that evidence first.
                    final_conclusion_turn = False
                final_conclusion_turn = (
                    queries >= budget and not marker_coverage_pending)
                if registration_recovery_required:
                    final_conclusion_turn = False
                conclusion_only = conclusion_pending and (
                    nomination_locked or final_conclusion_turn or payload_budget_exhausted)
                registration_decision = not conclusion_pending and (
                    final_conclusion_turn
                    or forced_registration_reason is not None) \
                    and not marker_coverage_pending
                if registration_recovery_required:
                    registration_decision = False
                previous_registration_error = payload.get("registration_error")
                compact_registration_retry = (
                    compact_length_mode
                    and isinstance(previous_registration_error, dict))
                if registration_decision:
                    if isinstance(previous_registration_error, dict):
                        required_queries = previous_registration_error.get(
                            "required_queries")
                        if (previous_registration_error.get("stage_category")
                                in {
                                    "same_function_relocalization_required",
                                    "crash_function_relocalization_required"}
                                and isinstance(required_queries, list)
                                and required_queries):
                            forced_registration_reason = None
                            registration_decision = False
                            payload.pop("registration_decision_required", None)
                            payload["registration_recovery"] = {
                                "stage": stage,
                                "rule": (
                                    "Run only the controller-required "
                                    "read-only query, then register one exact "
                                    "call returned by that answer"),
                                "required_queries": required_queries,
                                "querying_allowed": True,
                                "registration_allowed": False,
                            }
                    argument_seed_answers = seed_decision_arguments()
                    if forced_registration_reason is not None:
                        # The first rejection may happen before argument evidence
                        # narrows render sinks to an input-state chain. Refresh
                        # the compact prompt from the current neutral coverage.
                        marker_coverage = refresh_marker_coverage()
                    refreshed = self._priority_registration_reason(
                        marker_coverage)
                    if refreshed is not None:
                        forced_registration_reason = refreshed
                    payload = registration_decision_payload(
                        stage=stage,
                        source_payload=payload,
                        budget=budget,
                        queries=queries,
                        turns=turns,
                        max_turns=max_turns,
                        history=[*prior_history, *session.answers],
                        observed_sites=selected_observed_sites([
                            {"address": address, "callee": callee,
                             "inspected": address in inspected_memory_call_sites}
                            for address, callee in known_memory_call_sites.items()
                        ]),
                        reason=(forced_registration_reason
                                or "Investigation queries are exhausted"))
                    if argument_seed_answers:
                        payload["controller_readonly_argument_seed"] = {
                            "provenance": "controller_heuristic",
                            "purpose": (
                                "Disambiguate multiple redirectable fatal "
                                "sinks by deterministic argument origins; "
                                "this does not register a patch site"),
                            "answers": argument_seed_answers,
                            "next_model_owned_step": (
                                "register_patch_site for the exact "
                                "argument-connected call"),
                        }
                    if previous_registration_error is not None:
                        payload["registration_error"] = previous_registration_error
                else:
                    payload = {key: value for key, value in payload.items()
                               if key not in {"localization_budget",
                                              "budget_directive",
                                              "focus_checkpoint",
                                              "marker_handler_coverage",
                                              "registration_decision_required",
                                              "registration_error",
                                              "registration_recovery"}}
                    priority_argument_seed: list[dict] = []
                    if priority_followup_required and not marker_coverage_pending:
                        priority_argument_seed = seed_decision_arguments()
                        marker_coverage_pending = bool(
                            marker_coverage.get("active")
                            and marker_coverage.get("uncovered_addresses"))
                        refreshed = self._priority_registration_reason(
                            marker_coverage)
                        if refreshed is not None:
                            forced_registration_reason = refreshed
                    remaining_queries = max(0, budget - queries)
                    payload["localization_budget"] = {
                        "stage": stage,
                        "query_budget": budget,
                        "queries_used": queries,
                        "queries_remaining": remaining_queries,
                        "pagination_budget": pagination_budget,
                        "pagination_used": pagination_used,
                        "turn_budget": max_turns,
                        "turns_used": turns,
                        "turns_remaining": max(0, max_turns - turns),
                        "final_decision_reserved_after_query_budget": True,
                    }
                    if marker_coverage_pending:
                        payload["marker_handler_coverage"] = {
                            key: value for key, value in marker_coverage.items()
                            if key != "active"
                        }
                        payload["marker_handler_coverage"]["active"] = True
                    if priority_argument_seed:
                        payload["controller_readonly_argument_seed"] = {
                            "provenance": "controller_heuristic",
                            "purpose": (
                                "Resolve an ambiguous proximity-ranked fatal "
                                "sink before another nomination; this does "
                                "not register a patch site"),
                            "answers": priority_argument_seed,
                            "next_model_owned_step": (
                                "register_patch_site only for a call whose "
                                "arguments bind the confirmed request field"),
                        }
                    if priority_followup_required:
                        payload["priority_followup_required"] = {
                            "stage": stage,
                            "rule": (
                                "A previous nomination was premature. Finish "
                                "an incomplete function_calls page, or inspect "
                                "call_arguments for every listed ambiguous "
                                "fatal sink before registering again"),
                            "querying_allowed": (
                                "exact continuation or call_arguments only"),
                            "registration_allowed": not marker_coverage_pending,
                        }
                    escalation = marker_coverage.get("source_first_escalation")
                    if isinstance(escalation, dict):
                        payload["source_first_escalation"] = copy.deepcopy(
                            escalation)
                        payload["source_first_escalation"]["notice"] = (
                            "The controller switched the search layer from "
                            "downstream copies to the confirmed input "
                            "boundary. This is a search constraint backed by "
                            "runtime evidence, not a fabricated model answer.")
                        payload["repair_shared_constraints"] = copy.deepcopy(
                            marker_coverage.get("shared_constraints"))
                        capacity_failure = marker_coverage.get(
                            "capacity_observation_failure")
                        if isinstance(capacity_failure, dict):
                            payload[
                                "capacity_observation_failure"
                            ] = copy.deepcopy(capacity_failure)
                    if 0 < remaining_queries <= batch_size:
                        payload["budget_directive"] = {
                            "stage": stage,
                            "rule": ("Query budget is approaching exhaustion. "
                                     "Do not run broad or exhaustive sweeps. "
                                     "Use only decisive queries and prepare to "
                                     "register_patch_site; if evidence remains "
                                     "insufficient, say so in the final "
                                     "decision turn."),
                        }
                    if focus_checkpoint_reason is not None:
                        payload["focus_checkpoint"] = {
                            "stage": stage,
                            "reason": focus_checkpoint_reason,
                            "querying_allowed": "decisive_followup_only",
                            "rule": (
                                "Broad discovery is complete. Without another "
                                "broad sweep, inspect model-discovered sites, "
                                "fetch an unfinished indirect_calls page, or "
                                "register_patch_site only when the collected "
                                "evidence identifies one safe site. Do not "
                                "guess among unrelated calls."),
                            "observed_sites": selected_observed_sites([
                                {"address": address, "callee": callee,
                                 "inspected": address in inspected_memory_call_sites}
                                for address, callee in known_memory_call_sites.items()
                            ]),
                            "incomplete_indirect_calls": (
                                incomplete_indirect_call_page(session.answers)),
                        }
                if conclusion_only:
                    previous_conclusion_error = payload.get("conclusion_error")
                    payload = self._conclusion_payload(
                        stage,
                        registration_answers or registration_answer,
                        fault)
                    if previous_conclusion_error is not None:
                        payload["conclusion_error"] = previous_conclusion_error
                    if compact_length_mode:
                        payload["compact_localization_mode"] = {
                            "reason": "enabled_after_finish_reason_length",
                            "rule": "Keep each response to one compact JSON object",
                        }
                while True:
                    if turns >= max_turns:
                        raise RepairError(
                            "localization_failed",
                            "Localization turn/query budget exhausted")
                    turns += 1
                    try:
                        data = self.ask(stage, payload,
                                        phase_dir / str(turns),
                                        deadline=stage_deadline,
                                        max_output_tokens=(
                                            conclusion_max_tokens
                                            if conclusion_only else
                                            registration_max_tokens
                                            if registration_decision else
                                            query_max_tokens),
                                        reasoning_effort=(
                                            registration_reasoning_effort
                                            if registration_decision else
                                            self.cfg["repair"].get(
                                                "firmware_length_recovery_reasoning_effort")
                                            if compact_length_mode else
                                            query_reasoning_effort))
                        break
                    except RepairError as exc:
                        record_localization_round(
                            None, error=f"model call failed: {exc}")
                        if exc.status != "model_output_invalid":
                            raise
                        if finish_reason_from_model_error(exc) == "length":
                            if length_recovery_attempts >= 2:
                                raise RepairError(
                                    "model_output_invalid",
                                    "Localization length recovery remained "
                                    "truncated after two retries") from exc
                            length_recovery_attempts += 1
                            compact_length_mode = True
                            recovery_payload = length_recovery_payload(
                                stage=stage,
                                source_payload=payload,
                                budget=budget,
                                queries=queries,
                                turns=turns,
                                max_turns=max_turns,
                                history=[*prior_history, *session.answers],
                                registration_answer=(
                                    registration_answers or registration_answer))
                            recovery_payload.setdefault(
                                "length_recovery_required", {})["attempt"] = \
                                length_recovery_attempts
                            if length_recovery_attempts >= 2:
                                recovery_payload["length_recovery_required"][
                                    "rule"] = (
                                        "Second compact retry: emit only the "
                                        "one required JSON object immediately")
                            recovery_effort = self.cfg["repair"].get(
                                "firmware_length_recovery_reasoning_effort")
                            if recovery_effort is None and \
                                    length_recovery_attempts >= 2:
                                # The first retry preserves configured effort;
                                # a second truncation needs a decisively
                                # smaller reasoning budget to emit any JSON.
                                recovery_effort = "low"
                            try:
                                data = self.ask(
                                    stage, dict(recovery_payload),
                                    phase_dir / f"{turns}-length-recovery",
                                    deadline=stage_deadline,
                                    max_output_tokens=query_max_tokens,
                                    reasoning_effort=recovery_effort)
                            except RepairError as recovery_exc:
                                if recovery_exc.status != "model_output_invalid":
                                    raise
                                # Keep the compact prompt and give the model
                                # one structured retry; do not collapse back
                                # to the large prompt that caused truncation.
                                payload = dict(recovery_payload)
                                payload["registration_error"] = {
                                    "stage": stage,
                                    "error": str(recovery_exc)[:600],
                                    "rule": (
                                        "Return one compact valid JSON object "
                                        "immediately"),
                                }
                                continue
                            recovery_payload.pop("length_recovery_required")
                            recovery_payload["compact_localization_mode"] = {
                                "reason": "enabled_after_finish_reason_length",
                                "rule": ("Keep each response to one compact "
                                         "JSON object"),
                            }
                            payload = recovery_payload
                            break
                        output_failures += 1
                        if output_failures > 2:
                            raise
                        retry_rule = (
                            "Return only the final localization conclusion, "
                            "citing an already returned model_code_site "
                            "evidence id"
                            if conclusion_only else
                            "Without explaining, return exactly one "
                            "strict JSON object for the next step: one "
                            "query, or the conclusion after a successful "
                            "register_patch_site")
                        retry_payload = {
                            "stage": stage,
                            "error": (
                                "The previous reply was not valid JSON or "
                                "exceeded the output limit before returning "
                                "JSON"),
                            "rule": retry_rule,
                        }
                        payload = {key: value for key, value in payload.items()
                                   if key not in {"query_error",
                                                  "conclusion_error",
                                                  "output_retry"}}
                        payload["output_retry"] = retry_payload
                # Model fakes and audit recorders may retain the exact payload
                # object; create a fresh mapping instead of mutating the
                # already-recorded retry prompt in place.
                payload = {key: value for key, value in payload.items()
                           if key != "output_retry"}
                record_localization_round(data)
                if registration_decision:
                    if (isinstance(data, dict)
                            and data.get("localization_failed") is True):
                        credible_sites = self._credible_registration_candidates(
                            marker_coverage)
                        cited_sites = [
                            addr for addr in (
                                self._query_address(
                                    (self.ledger_for_target().get(ev) or {}).get("site"))
                                for ev in (
                                    data.get("evidence")
                                    if isinstance(data.get("evidence"), list) else [])
                                if isinstance(ev, str)
                            )
                            if addr is not None
                        ]
                        marker_gate = (
                            self._marker_handler_gate(
                                {"op": "localization_conclusion",
                                 "evidence": data.get("evidence"),
                                 "sites": cited_sites},
                                marker_coverage)
                            if credible_sites else None)
                        if marker_gate is not None:
                            # A confirmed field-to-argument chain is itself
                            # localization evidence; a missing crash PC does
                            # not invalidate it.  Give the model one focused
                            # registration retry instead of accepting defeat.
                            session.record_rejection(data, RepairError(
                                "model_output_invalid",
                                marker_gate["error"]))
                            registration_decision_failures += 1
                            payload["registration_error"] = marker_gate
                            if registration_decision_failures >= 2:
                                terminal_status = (
                                    self._patch_site_terminal_status())
                                if terminal_status == "localization_failed":
                                    self._record_localization_terminal_reason(
                                        "model_rejected_model_visible_"
                                        "candidates_after_runtime_evidence")
                                raise RepairError(
                                    terminal_status,
                                    "Model rejected registration despite a "
                                    "confirmed request-field candidate: "
                                    + marker_gate["error"][:500])
                            continue
                        reason = data.get("reasoning")
                        reason = reason.strip() if isinstance(reason, str) else ""
                        self._record_localization_terminal_reason(
                            "model_explicit_localization_failure")
                        has_crash_address = any(
                            self._query_address(item.get("pc_static"))
                            is not None
                            or self._query_address(item.get("ra_static"))
                            is not None
                            for item in crash_contexts
                            if isinstance(item, dict))
                        missing_evidence = []
                        if not has_crash_address:
                            missing_evidence.append("debug_context")
                        if not credible_sites:
                            missing_evidence.append(
                                "runtime_hit_or_confirmed_request_field_chain")
                        if marker_coverage.get("uncovered_addresses"):
                            missing_evidence.append(
                                "handler_function_calls_coverage")
                        self.report[
                            "localization_failure_evidence"] = {
                            "missing_evidence": missing_evidence,
                            "credible_registration_sites": [
                                f"0x{item:08x}"
                                for item in sorted(credible_sites)
                            ],
                        }
                        save_json(self.root / "report.json", self.report)
                        if reason:
                            raise RepairError(
                                "localization_failed",
                                "Model reported insufficient localization "
                                f"evidence after {queries}/{budget} queries: "
                                f"{reason[:600]}")
                        raise RepairError(
                            "localization_failed",
                            "Model reported insufficient localization evidence "
                            f"after {queries}/{budget} queries without reasoning")
                    from .query import parse_model_queries
                    batch_answers: list[dict] = []
                    batch_gate_failed = False
                    try:
                        decision_queries = parse_model_queries(data)
                        decision_addrs = [
                            self._query_address(q.get("address") or q.get("site"))
                            for q in (decision_queries or [])
                        ]
                        if (not decision_queries
                                or not 1 <= len(decision_queries) <= multi_site_max
                                or any(q.get("op") != "register_patch_site"
                                       for q in decision_queries)
                                or len({a for a in decision_addrs if a is not None})
                                != len(decision_queries)):
                            raise RepairError(
                                "model_output_invalid",
                                f"The final decision turn accepts 1 to "
                                f"{multi_site_max} distinct register_patch_site "
                                "queries or an explicit localization_failed "
                                "conclusion")
                        for dq in decision_queries:
                            deferred_gate = deferred_nomination_gate(dq)
                            if deferred_gate is not None:
                                raise RepairError(
                                    "model_output_invalid",
                                    deferred_gate["error"])
                            marker_gate = self._relocalization_scope_gate(
                                dq, scoped_relocalization_feedback,
                                session.answers, crash_route_seed_answers)
                            if marker_gate is None:
                                marker_gate = self._marker_handler_gate(
                                    dq, marker_coverage)
                            if marker_gate is not None:
                                # The forced final decision still has to obey
                                # the same handler/priority gate as normal.
                                registration_decision_failures += 1
                                session.record_rejection(data, RepairError(
                                    "model_output_invalid",
                                    marker_gate["error"]))
                                if registration_decision_failures >= 2:
                                    registration_gate_fatal = marker_gate
                                payload["registration_error"] = marker_gate
                                batch_gate_failed = True
                                break
                        if batch_gate_failed:
                            continue
                        for dq in decision_queries:
                            batch_answers.append(session.handle(dq))
                    except RepairError as exc:
                        registration_decision_failures += 1
                        submitted = (data if isinstance(data, dict)
                                     else {"invalid_response": True})
                        session.record_rejection(submitted, exc)
                        if registration_decision_failures >= 2:
                            raise RepairError(
                                "localization_failed",
                                "Model did not provide a valid final "
                                "localization decision after the required "
                                f"registration decision "
                                f"({queries}/{budget} queries used)")
                        payload["registration_error"] = {
                            "stage": stage,
                            "error": str(exc)[:600],
                            "rule": payload.get(
                                "registration_decision_required", {}
                            ).get("rule", (
                                "Return one compact valid final-decision "
                                "JSON object")),
                        }
                        continue
                    batch_rejected = False
                    for answer in batch_answers:
                        entry = ledger.get(answer.get("evidence")) or {}
                        eligibility = self._site_eligibility(
                            entry, fault, session)
                        if eligibility.get("decision") == "deferred":
                            ledger.defer_code_site(
                                answer["evidence"],
                                session_id=session.session_id,
                                semantic_class=eligibility["semantic_class"],
                                missing=eligibility.get("missing_evidence", []))
                            session.record_rejection(data, RepairError(
                                "model_output_invalid",
                                "site nomination needs more evidence"))
                            payload["registration_error"] = {
                                "stage": stage,
                                "error": ("Patch-site nomination needs more "
                                          "evidence before it can be accepted"),
                                "semantic_eligibility": eligibility,
                                "rule": (
                                    "Resume decisive read-only queries listed in "
                                    "missing_evidence, then register the same "
                                    "or a better site"),
                            }
                            forced_registration_reason = None
                            registration_recovery_required = True
                            batch_rejected = True
                            break
                        if eligibility.get("decision") == "rejected":
                            ledger.reject_code_site(
                                answer["evidence"],
                                session_id=session.session_id,
                                semantic_class=eligibility["semantic_class"])
                            registration_decision_failures += 1
                            session.record_rejection(data, RepairError(
                                "model_output_invalid",
                                "semantic site gate rejected nomination"))
                            if registration_decision_failures >= 2:
                                raise RepairError(
                                    "localization_failed",
                                    "semantic site gate rejected repeated "
                                    "final nominations")
                            payload["registration_error"] = {
                                "stage": stage,
                                "error": ("Patch-site nomination rejected by "
                                          "semantic gate"),
                                "semantic_eligibility": eligibility,
                            }
                            forced_registration_reason = (
                                "The previous nomination was rejected by the "
                                "semantic gate")
                            registration_recovery_required = False
                            batch_rejected = True
                            break
                        runtime_gate = self._patch_site_runtime_reachability(
                            answer, entry, stage)
                        if runtime_gate is not None:
                            runtime_site = self._query_address(entry.get("site"))
                            if runtime_site is not None:
                                runtime_unobserved_sites.add(runtime_site)
                            session.record_rejection(data, RepairError(
                                "model_output_invalid", runtime_gate["error"]))
                            payload["registration_error"] = runtime_gate
                            payload["runtime_feedback"] = {
                                **runtime_gate,
                                "rule": (
                                    "Use remaining decisive read-only queries "
                                    "before choosing another exact site; do "
                                    "not repeat the rejected address"),
                            }
                            forced_registration_reason = None
                            registration_recovery_required = False
                            batch_rejected = True
                            break
                    if batch_rejected:
                        continue
                    conclusion_pending = True
                    registration_answers = batch_answers
                    registration_answer = batch_answers[-1]
                    nomination_locked = True
                    continue
                from .query import parse_model_queries
                try:
                    model_queries = parse_model_queries(data)
                except RepairError as exc:
                    if isinstance(data, dict) and "query" in data:
                        raw_query = data.get("query")
                    elif isinstance(data, dict) and "queries" in data:
                        raw_query = data.get("queries")
                    elif isinstance(data, dict) and "op" in data:
                        raw_query = data
                    else:
                        raw_query = None
                    remaining = budget - queries
                    if remaining > 0:
                        if isinstance(raw_query, list):
                            rejected_items = raw_query[:remaining] or [{}]
                        else:
                            rejected_items = [raw_query]
                        for rejected in rejected_items[:remaining]:
                            session.record_rejection(
                                rejected if isinstance(rejected, dict) else {},
                                exc)
                            queries += 1
                    if isinstance(raw_query, dict):
                        submitted = EvidenceSession.compact_query(raw_query)
                    elif isinstance(raw_query, list):
                        submitted = {
                            "queries": [EvidenceSession.compact_query(item)
                                        for item in raw_query[:8]
                                        if isinstance(item, dict)],
                            "submitted_count": len(raw_query),
                        }
                    else:
                        submitted = {"invalid_query_envelope": True}
                    payload = {key: value for key, value in payload.items()
                               if key not in {"query_answer", "query_answers",
                                              "query_error",
                                              "conclusion_error"}}
                    if conclusion_only:
                        reject_conclusion_output(str(exc))
                        payload["conclusion_error"] = {
                            "stage": stage,
                            "error": ("Queries are forbidden after a successful "
                                      "patch-site nomination"),
                            "submitted_query": submitted,
                            "rule": ("Return only the final conclusion with "
                                     "reasoning and an already returned "
                                     "model_code_site evidence id"),
                        }
                        continue
                    payload["query_error"] = {
                        "stage": stage, "error": str(exc)[:600],
                        "submitted_query": submitted,
                        "vocabulary": vocabulary,
                    }
                    note_no_progress()
                    if final_conclusion_turn:
                        break
                    continue
                if model_queries is None:
                    refresh_marker_coverage()
                    if (isinstance(data, dict)
                            and data.get("localization_failed") is True
                            and self._runtime_probe_capacity_exhausted(
                                marker_coverage)):
                        reason = data.get("reasoning")
                        reason = reason.strip() if isinstance(reason, str) else ""
                        raise RepairError(
                            "localization_failed",
                            "Runtime probe capacity is exhausted and no "
                            "tested candidate remains; model reported: "
                            + (reason[:500] or "insufficient evidence"))
                    if (isinstance(data, dict)
                            and data.get("localization_failed") is True
                            and not final_conclusion_turn):
                        if compact_registration_retry:
                            session.record_rejection(data, RepairError(
                                "model_output_invalid",
                                "Compact localization recovery returned "
                                "localization_failed outside the final "
                                "localization conclusion contract"))
                            raise RepairError(
                                "model_output_invalid",
                                "Compact localization recovery returned "
                                "localization_failed outside the final "
                                "localization conclusion contract")
                        payload["query_error"] = {
                            "stage": stage,
                            "error": (
                                "Model reported insufficient localization "
                                "evidence; continue only with a new decisive "
                                "query or an explicit localization_failed "
                                "conclusion"),
                            "reasoning": data.get("reasoning"),
                        }
                        note_no_progress()
                        continue
                    cited_sites = [
                        addr for addr in (
                            self._query_address(
                                (self.ledger_for_target().get(ev) or {}).get("site"))
                            for ev in (
                                data.get("evidence")
                                if isinstance(data.get("evidence"), list) else [])
                            if isinstance(ev, str)
                        )
                        if addr is not None
                    ]
                    marker_gate = self._marker_handler_gate(
                        {"op": "localization_conclusion",
                         "evidence": data.get("evidence"),
                         "sites": cited_sites}, marker_coverage)
                    if marker_gate is not None:
                        session.record_rejection(data, RepairError(
                            "model_output_invalid",
                            marker_gate["error"]))
                        # The nominated site is locked behind a handler
                        # coverage gate the model has not satisfied.  Keep
                        # the nomination lock here and the next prompt would
                        # still say "queries are forbidden", so the model
                        # could only resubmit the same conclusion and the
                        # same gate would reject it until the budget is
                        # gone.  Release the lock so the required
                        # function_calls pages can actually be issued.
                        nomination_locked = False
                        conclusion_pending = False
                        registration_answer = None
                        registration_answers.clear()
                        payload.pop("conclusion_required", None)
                        payload = {
                            key: value for key, value in payload.items()
                            if key not in {"query_answer", "query_answers",
                                           "query_error",
                                           "conclusion_error"}
                        }
                        payload["query_error"] = marker_gate
                        note_no_progress()
                        continue
                    try:
                        self._write_localization(
                            data, session, query_history=prior_history,
                            stage=stage, output_dir=phase_dir)
                        return
                    except RepairError as exc:
                        if exc.status != "model_output_invalid":
                            raise
                        reject_conclusion_output(str(exc))
                        payload = {key: value for key, value in payload.items()
                                   if key not in {"query_answer", "query_answers",
                                                  "query_error",
                                                  "conclusion_error"}}
                        payload["conclusion_error"] = {
                            "stage": stage,
                            "error": str(exc)[:600],
                            "rule": "Cite a successful register_patch_site "
                                    "evidence id and provide consistent "
                                    "non-empty reasoning",
                        }
                        note_no_progress()
                        if not conclusion_only and final_conclusion_turn:
                            break
                        continue
                if conclusion_only:
                    reject_conclusion_output("queries are forbidden after nomination")
                    payload = {
                        key: value for key, value in payload.items()
                        if key not in {"query_answer", "query_answers",
                                       "query_error",
                                       "conclusion_error", "output_retry"}
                    }
                    payload["conclusion_error"] = {
                        "stage": stage,
                        "error": ("Queries are forbidden after a successful "
                                  "patch-site nomination"),
                        "submitted_query": EvidenceSession.compact_query(
                            model_queries[0] if model_queries else {}),
                        "rule": ("Return only the final conclusion with "
                                 "reasoning and an already returned "
                                 "model_code_site evidence id"),
                    }
                    continue
                if final_conclusion_turn:
                    break
                answer = None
                turn_answers = []
                turn_controller_seeds: list[dict] = []
                query_error = None
                remaining = budget - queries
                executable_queries = []
                for query in model_queries:
                    if len(executable_queries) >= max(
                            1, min(batch_size, remaining)):
                        break
                    executable_queries.append(query)
                batch_truncated = len(model_queries) > len(executable_queries)
                turn_progress = False
                batch_start = len(session.answers)
                for query_idx, query in enumerate(executable_queries):
                    refresh_marker_coverage()
                    if query.get("op") == "register_patch_site":
                        stale_site_gate = (
                            self._previously_rejected_registration_gate(
                                query, marker_coverage))
                    else:
                        stale_site_gate = None
                    gate_answers = session.answers + crash_route_seed_answers
                    marker_gate = self._relocalization_scope_gate(
                        query, scoped_relocalization_feedback,
                        session.answers, crash_route_seed_answers)
                    if marker_gate is None:
                        marker_gate = self._marker_handler_gate(
                            query, marker_coverage)
                    if marker_gate is None:
                        marker_gate = stale_site_gate
                    if marker_gate is None and query.get(
                            "op") == "register_patch_site":
                        runtime_site = self._query_address(query.get("address"))
                        if runtime_site in runtime_unobserved_sites:
                            marker_gate = {
                                "stage_category":
                                    "patch_site_runtime_not_observed",
                                "error": ("This exact site was already rejected "
                                          "because the confirmed scenario did "
                                          "not execute it"),
                                "submitted_query": EvidenceSession.compact_query(
                                    query),
                                "rule": ("Register a different exact "
                                         "redirectable call; do not repeat "
                                         "this address"),
                                "budget_charged": False,
                            }
                    deferred_gate = deferred_nomination_gate(query)
                    if (marker_gate is None and registration_recovery_required
                            and query.get("op") != "register_patch_site"):
                        marker_gate = self._registration_recovery_gate(
                            query, deferred_nominations, session.answers,
                            coverage=marker_coverage)
                    if (marker_gate is None and registration_recovery_required
                            and deferred_gate is not None):
                        marker_gate = {
                            **deferred_gate,
                            "stage_category": "registration_recovery_required",
                        }
                    if marker_gate is not None:
                        # Controller-directed coverage is not a model-chosen
                        # discovery query and must not consume the finite
                        # localization budget.  Keep the rejection auditable.
                        session.record_rejection(query, RepairError(
                            "model_output_invalid", marker_gate["error"]))
                        query_error = marker_gate
                        fatal_gate = self._record_rejected_nomination(
                            rejected_nomination_attempts, query, marker_gate)
                        refresh_marker_coverage()
                        if fatal_gate is not None:
                            registration_gate_fatal = fatal_gate
                        eligible = marker_gate.get(
                            "eligible_fatal_sink_calls")
                        if (query.get("op") == "register_patch_site"
                                and isinstance(eligible, list) and eligible):
                            priority = marker_gate.get("candidate_priority")
                            basis = (priority.get("basis")
                                     if isinstance(priority, dict) else None)
                            if basis == (
                                    "call_argument_matches_confirmed_"
                                    "request_field"):
                                forced_registration_reason = (
                                    "The previous nomination was not one of "
                                    "the already returned eligible calls. "
                                    "Register one exact listed address: "
                                    + ", ".join(str(item)
                                                for item in eligible))
                            else:
                                priority_followup_required = True
                        if marker_gate.get("stage_category") == (
                                "runtime_probe_capacity_exhausted"):
                            refreshed_terminal = self._probe_terminal_state(
                                marker_coverage)
                            if refreshed_terminal is not None:
                                registration_gate_fatal = {
                                    **marker_gate,
                                    "error": (
                                        "Runtime probe capacity is exhausted "
                                        "and no tested, non-retired patch "
                                        "site remains; probe-only sites "
                                        "cannot be nominated in this run"),
                                }
                        break
                    if deferred_gate is not None:
                        query_error = deferred_gate
                        break
                    # Every submitted query consumes the deterministic budget,
                    # including contract-invalid queries.
                    if (pagination_continuation(query)
                            and pagination_used < pagination_budget):
                        pagination_used += 1
                    else:
                        queries += 1
                    try:
                        answer = session.handle(query)
                        turn_answers.append(answer)
                        observe_decision_evidence(query, answer)
                        refresh_marker_coverage()
                        if priority_followup_required:
                            rejected_calls = {
                                address for address in (
                                    self._query_address(item)
                                    for item in marker_coverage.get(
                                        "rejected_sites", []))
                                if address is not None
                            }
                            _, priority_evidence = (
                                self._gp_input_field_sink_candidates(
                                    marker_coverage, rejected_calls))
                            if (isinstance(priority_evidence, dict)
                                    and priority_evidence.get("basis") == (
                                        "call_argument_matches_confirmed_"
                                        "request_field")):
                                priority_followup_required = False
                                forced_registration_reason = (
                                    self._priority_registration_reason(
                                        marker_coverage))
                        if answer.get("op") == "function_calls":
                            turn_controller_seeds.extend(
                                seed_pending_call_pages())
                            turn_controller_seeds.extend(
                                seed_decision_arguments())
                            refresh_marker_coverage()
                            run_initial_runtime_probe_if_ready(
                                force_late_budget=(
                                    queries >= max(4, budget - 4)
                                    and fault.get("outcome") in {
                                        "command_injection_marker",
                                        SEMANTIC_RESPONSE_VIOLATION}))
                        if answer.get("cached") is not True:
                            turn_progress = True
                        if answer.get("op") == "register_patch_site":
                            entry = ledger.get(answer.get("evidence"))
                            self._seed_command_sink_arguments(entry, fault, session)
                            eligibility = self._site_eligibility(
                                entry or {}, fault, session)
                            if eligibility.get("decision") == "rejected":
                                ledger.reject_code_site(
                                    answer["evidence"], session_id=session.session_id,
                                    semantic_class=eligibility["semantic_class"])
                                query_error = {
                                    "stage": stage,
                                    "error": "Patch-site nomination rejected by semantic gate",
                                    "submitted_query": EvidenceSession.compact_query(query),
                                    "semantic_eligibility": eligibility,
                                }
                                break
                            if eligibility.get("decision") == "deferred":
                                ledger.defer_code_site(
                                    answer["evidence"],
                                    session_id=session.session_id,
                                    semantic_class=eligibility[
                                        "semantic_class"],
                                    missing=eligibility.get(
                                        "missing_evidence", []))
                                nomination_site = entry.get("site") if isinstance(
                                    entry, dict) else None
                                if type(nomination_site) is int:
                                    deferred_nominations[nomination_site] = {
                                        "entry": entry,
                                        "missing": eligibility.get(
                                            "missing_evidence", []),
                                    }
                                query_error = {
                                    "stage": stage,
                                    "error": ("Patch-site nomination needs "
                                              "more evidence before it can "
                                              "be accepted"),
                                    "submitted_query": EvidenceSession.compact_query(query),
                                    "semantic_eligibility": eligibility,
                                    "rule": (
                                        "Run only the decisive read-only "
                                        "queries listed in missing_evidence, "
                                        "then register the same or a better "
                                        "site"),
                                }
                                forced_registration_reason = None
                                registration_recovery_required = True
                                break
                            runtime_gate = self._patch_site_runtime_reachability(
                                answer, entry or {}, stage)
                            if runtime_gate is not None:
                                runtime_site = self._query_address(
                                    entry.get("site"))
                                if runtime_site is not None:
                                    runtime_unobserved_sites.add(runtime_site)
                                session.record_rejection(query, RepairError(
                                    "model_output_invalid",
                                    runtime_gate["error"]))
                                query_error = runtime_gate
                                if runtime_site in runtime_unobserved_sites:
                                    fatal_gate = self._record_rejected_nomination(
                                        rejected_nomination_attempts, query,
                                        runtime_gate)
                                    refresh_marker_coverage()
                                    if fatal_gate is not None:
                                        registration_gate_fatal = fatal_gate
                                payload["runtime_feedback"] = {
                                    **runtime_gate,
                                    "rule": (
                                        "Use remaining decisive read-only "
                                        "queries before choosing another "
                                        "exact site; do not repeat the "
                                        "rejected address"),
                                }
                                forced_registration_reason = None
                                break
                            conclusion_pending = True
                            if all(item.get("site") != answer.get("site")
                                   for item in registration_answers):
                                registration_answers.append(answer)
                            registration_answer = answer
                            nomination_locked = True
                            next_query = (
                                executable_queries[query_idx + 1]
                                if query_idx + 1 < len(executable_queries)
                                else None)
                            if (isinstance(next_query, dict)
                                    and next_query.get("op")
                                    == "register_patch_site"
                                    and len(registration_answers)
                                    < multi_site_max):
                                continue
                            break
                    except RepairError as exc:
                        if exc.status == "budget_exceeded":
                            if conclusion_pending:
                                payload_budget_exhausted = True
                                payload = {
                                    key: value for key, value in payload.items()
                                    if key not in {"query_answer",
                                                   "query_answers",
                                                   "query_error",
                                                   "conclusion_error",
                                                   "output_retry"}
                                }
                                payload["conclusion_required"] = {
                                    "stage": stage,
                                    "rule": ("The evidence payload budget is "
                                             "exhausted; return only the "
                                             "final localization conclusion "
                                             "citing a model_code_site "
                                             "evidence id already returned "
                                             "to you"),
                                    "querying_allowed": False,
                                }
                                break
                            raise RepairError(
                                "localization_failed",
                                "Evidence payload budget exhausted before a "
                                "model-selected patch site was registered"
                            ) from exc
                        if exc.status != "model_output_invalid":
                            raise
                        # Keep this as neutral contract feedback.  It must
                        # not reveal candidate addresses, functions or likely
                        # patch choices; the model still chooses every query.
                        query_error = {
                            "stage": stage,
                            "error": str(exc)[:600],
                            "submitted_query": EvidenceSession.compact_query(query),
                            "vocabulary": vocabulary,
                        }
                        break
                if turn_progress:
                    no_progress_turns = 0
                else:
                    note_no_progress()
                if query_error is not None:
                    if registration_answers:
                        nomination_locked = True
                        conclusion_pending = True
                        registration_answer = registration_answers[-1]
                        query_error = None
                    else:
                        nomination_locked = False
                        conclusion_pending = False
                        registration_answer = None
                        registration_answers.clear()
                if nomination_locked:
                    continue
                if query_error is None and batch_truncated:
                    query_error = {
                        "stage": stage,
                        "error": "Query batch exceeded the remaining bounded "
                                 "query budget; extra model-submitted queries "
                                 "were not executed",
                        "submitted_queries": [EvidenceSession.compact_query(q)
                                              for q in model_queries[:8]],
                        "submitted_count": len(model_queries),
                        "vocabulary": vocabulary,
                    }
                if query_error is not None:
                    payload = {key: value for key, value in payload.items()
                               if key not in {"query_answer", "query_answers",
                                              "query_error",
                                              "controller_readonly_pagination_seed",
                                              "conclusion_error",
                                              "registration_recovery",
                                              "output_retry"}}
                    if registration_recovery_required:
                        # Keep the explicit recovery instruction alongside the
                        # normal budget; this is deliberately not a
                        # registration-only turn.
                        payload["registration_recovery"] = {
                            "stage": stage,
                            "rule": (
                                "Run only the decisive read-only query implied "
                                "by missing_evidence (for example exact-site "
                                "disassembly or an uncovered handler's "
                                "function_calls), then register that site or a "
                                "better one"),
                            "required_queries": [],
                        }
                    if len(turn_answers) == 1:
                        payload["query_answer"] = turn_answers[0]
                    elif turn_answers:
                        payload["query_answers"] = turn_answers
                    if turn_controller_seeds:
                        payload["controller_readonly_pagination_seed"] = {
                            "provenance": "controller_heuristic",
                            "purpose": (
                                "Finish exact next_offset pages for a "
                                "model-selected handler; no patch site is "
                                "suggested"),
                            "answers": EvidenceSession.compact_answers(
                                turn_controller_seeds, max_entries=12,
                                max_bytes=32768),
                        }
                    payload["query_error"] = query_error
                    payload["query_history"] = EvidenceSession.compact_answers(
                        [*prior_history, *session.answers[:batch_start]])
                    continue
                # Keep the newest answer intact for the next model turn, but
                # compact older facts.  Prior-phase history was already compacted;
                # compact it again so an older large answer can never dominate.
                # Current-turn answers are sent verbatim in query_answer(s).
                # Keep the whole batch out of query_history so large
                # disassemblies are not duplicated in the same prompt.
                earlier_answers = session.answers[:batch_start]
                older = [*prior_history]
                if turn_answers:
                    older = EvidenceSession.compact_answers(older)
                    history = EvidenceSession.compact_answers(
                        [*older, *earlier_answers])
                else:
                    history = EvidenceSession.compact_answers(older)
                payload = {key: value for key, value in payload.items()
                           if key not in {"query_answer", "query_answers",
                                          "query_error",
                                          "controller_readonly_pagination_seed",
                                          "conclusion_error", "output_retry"}}
                if registration_recovery_required:
                    payload.pop("registration_recovery", None)
                    registration_recovery_required = False
                if len(turn_answers) == 1:
                    payload["query_answer"] = turn_answers[0]
                elif turn_answers:
                    payload["query_answers"] = turn_answers
                if turn_controller_seeds:
                    payload["controller_readonly_pagination_seed"] = {
                        "provenance": "controller_heuristic",
                        "purpose": (
                            "Finish exact next_offset pages for a "
                            "model-selected handler; no patch site is "
                            "suggested"),
                        "answers": EvidenceSession.compact_answers(
                            turn_controller_seeds, max_entries=12,
                            max_bytes=32768),
                    }
                if (not initial_runtime_probe_done
                        and queries >= max(4, budget - 4)
                        and fault.get("outcome") in {
                            "command_injection_marker",
                            SEMANTIC_RESPONSE_VIOLATION}):
                    run_initial_runtime_probe_if_ready(force_late_budget=True)
                payload["query_history"] = history
            raise RepairError("localization_failed",
                              "Localization turn/query budget exhausted")

    def localize(self) -> None:
        """Initial model-driven localization."""
        self._localize_round(
            stage="localize",
            budget=int(self.cfg["repair"].get(
                "firmware_localize_queries", 16)))

    def relocalize(self, feedback: dict | None, *,
                   candidate: Path | None = None,
                   candidate_sha256: str | None = None) -> None:
        """Let the model re-investigate after a failed candidate."""
        self._pre_relocalize_source_probes(feedback)
        self._localize_round(
            stage="relocalize", budget=int(self.cfg["repair"].get(
                "firmware_relocalize_queries", 16)),
            feedback=feedback, query_history=self.localization_queries(),
            candidate=candidate, candidate_sha256=candidate_sha256)

    def _pre_relocalize_source_probes(self, feedback: dict | None) -> None:
        """Give relocalization the controller's own capacity facts up front.

        A semantic rejection of the downstream sink (``capacity_unknown``)
        used to send the model into relocalization with the same missing
        evidence, so it rejected every layer in turn.  The source-boundary
        capacity probe only ran after a deployed candidate still crashed.
        Run it once here for every unprobed actionable lookup boundary so the
        relocalization prompt can carry ``controller_probed`` facts.
        """
        if (self.control is None
                or not self.cfg["repair"].get(
                    "firmware_source_boundary_probe_enabled", True)
                or self.fault_summary().get("outcome") != "fatal_exit"):
            return
        category = self._effective_feedback_category(feedback)
        if category not in {"site_semantics_rejected", "static_runtime_conflict"}:
            return
        candidates = self._source_boundary_candidates()
        limit = max(1, int(self.cfg["repair"].get(
            "firmware_source_boundary_probe_limit", 4)))
        probe_root = self.root / "relocalize" / "controller-planning"
        audit: dict = {
            "stage": "relocalize-source-probe",
            "category": category,
            "candidates": [f"0x{int(c['site']):08x}" for c in candidates[:limit]],
            "probes": [],
        }
        index = 0
        for candidate in candidates[:limit]:
            if self._source_boundary_candidate_exhausted(candidate):
                continue
            index += 1
            try:
                self.check_deadline()
                probe = self._probe_source_boundary(
                    candidate, probe_root / f"{candidate['site']:08x}-{index}")
                authorized = False
                if isinstance(probe, dict) and probe.get("outcome") == "dominating":
                    authorization = self._authorize_input_boundary_if_proven(
                        candidate, probe,
                        probe_root / f"{candidate['site']:08x}-{index}" / "plan")
                    if authorization is not None:
                        authorized = True
                        if isinstance(feedback, dict):
                            feedback["controller_authorized_effect"] = copy.deepcopy(
                                authorization["controller_authorized_effect"])
                audit["probes"].append({
                    "site_hex": f"0x{int(candidate['site']):08x}",
                    "probe_status": probe.get("status") if isinstance(probe, dict) else None,
                    "probe_outcome": probe.get("outcome") if isinstance(probe, dict) else None,
                    "probe_reason": probe.get("reason") if isinstance(probe, dict) else None,
                    **({"authorized": True} if authorized else {}),
                })
                if authorized:
                    break
            except RepairError as exc:
                audit["probes"].append({
                    "site_hex": f"0x{int(candidate['site']):08x}",
                    "status": exc.status,
                    "error": str(exc)[:500],
                })
        if audit["probes"]:
            self.report.setdefault("warnings", []).append(audit)

    def localization_queries(self) -> list[dict]:
        """Read archived query history, returning an empty list when no history is available."""
        result_path = self.root / "localize" / "result.json"
        if not result_path.is_file():
            return []
        result = json.loads(result_path.read_text(encoding="utf-8"))
        history = result.get("queries", [])
        return history if isinstance(history, list) else []
