"""Repair round loop, proposal generation, implantation, and verification."""
from __future__ import annotations

import copy
import json
import re
import time
from pathlib import Path

from ..arch.platforms import elf_e_flags
from ..errors import RepairError
from ..storage import save_json, sha
from .capacity import wrapper_source_memory_writes
from .equivalence_cases import enrich_equivalence_evidence
from .evidence import FATAL_COPY_CALLEE_NAMES, localization_view
from .format_string import format_string_repair_guidance
from .semantic_oracle import semantic_repair_guidance
from .implant import build_candidate
from .managed_proposer import managed_workflow_proposal
from .propose import proposal_prompt, validate_proposal
from .protocol import HTTP_ASCII_GET_HEAD_PORT80
from .query import EvidenceSession
from .rehost import restore
from .repair_analogy import retrieve_repair_analogies
from .repair_strategies import build_repair_strategy_ledger
from .verify import run_fixed_checks, verify_candidate

MAX_REPAIR_PROPOSAL_CYCLES = 3


class RepairStageMixin:
    """Mixin driving repair rounds, proposal building, implant, and verification."""

    def repair_rounds(self) -> None:
        """Run the configured repair rounds and record each candidate's disposition."""
        max_rounds = int(self.cfg["repair"]["firmware_max_rounds"])
        feedback = None
        semantic_rejections = 0
        wrapper_attempted_sites: set[int] = set()
        number = 0
        deployment_rounds = 0
        semantic_relocalizations = 0
        non_deployment_failures = 0
        last_non_deployment_signature = None
        repeated_non_deployment_signature = 0
        while True:
            self.check_deadline()
            if deployment_rounds >= max_rounds:
                break
            number += 1
            # Each proposal/build round gets its own budget. Candidate
            # verification and relocalization have separate work and must not
            # consume the next round's model/compiler allowance.
            repair_deadline = self._stage_deadline(
                "firmware_repair_timeout_seconds")
            self.event(f"repair-round-{number}")
            round_dir = self.root / "rounds" / f"{number:03d}"
            record = {"number": number, "status": "running"}
            exit_cursor = None
            candidate_sha = None
            proposal = None
            built = None
            try:
                proposal_feedback = feedback
                contract_failures = []
                wrapper_retry_used = False
                source_probe_retry_used = False
                for proposal_cycle in range(1, MAX_REPAIR_PROPOSAL_CYCLES + 1):
                    proposal = self.propose(round_dir, proposal_feedback,
                                            deadline=repair_deadline)
                    if isinstance(proposal, dict) \
                            and proposal.get("edits") == [] \
                            and "rejection_reason" in proposal:
                        controller_fallback = (
                            self._controller_repeated_uri_normalizer())
                        if controller_fallback is not None:
                            proposal = controller_fallback["proposal"]
                            feedback = controller_fallback["feedback"]
                            save_json(
                                round_dir /
                                "controller-repeated-uri-normalizer.json",
                                controller_fallback["audit"])
                            record["controller_generated_repair"] = (
                                controller_fallback["audit"])
                    if isinstance(proposal, dict) \
                            and proposal.get("edits") == [] \
                            and "rejection_reason" in proposal:
                        localization = json.loads(
                            (self.root / "localize" / "result.json")
                            .read_text(encoding="utf-8"))
                        selected_evidence = set(localization.get("evidence", []))
                        selected_sites = {
                            site.get("site")
                            for site in localization.get("selected_sites", [])
                            if isinstance(site, dict)
                            and site.get("evidence") in selected_evidence
                        }
                        if not selected_sites:
                            raise RepairError(
                                "integrity_failed",
                                "Localization result has no selected patch site")
                        fault_outcome = None
                        try:
                            fault_outcome = self.fault_summary().get("outcome")
                        except RepairError:
                            fault_outcome = None
                        if (not source_probe_retry_used
                                and self.control is not None
                                and fault_outcome == "fatal_exit"
                                and self.cfg["repair"].get(
                                    "firmware_source_boundary_probe_enabled",
                                    True)):
                            source_candidates = (
                                self._source_boundary_candidates())
                            if any(
                                self._query_address(cand.get("site"))
                                in selected_sites
                                or cand.get("origin_class") == "input_lookup"
                                for cand in source_candidates
                                if isinstance(cand, dict)
                            ):
                                source_probe_retry_used = True
                                probe_fb = (
                                    copy.deepcopy(proposal_feedback)
                                    if isinstance(proposal_feedback, dict)
                                    else {})
                                authorization = (
                                    self._maybe_controller_source_transaction_plan(
                                        round_dir / "controller-planning",
                                        probe_fb, None))
                                if isinstance(authorization, dict):
                                    self._semantically_rejected_sites.difference_update(
                                        selected_sites)
                                    self._semantically_rejected_sites.discard(
                                        authorization["site"])
                                    proposal_feedback = {
                                        **probe_fb,
                                        "category": (
                                            "controller_source_authorized"),
                                        "retry_scope": "same_localization",
                                        "controller_authorized_effect": (
                                            copy.deepcopy(
                                                authorization[
                                                    "controller_authorized_effect"
                                                ])),
                                    }
                                    record["controller_source_authorization"] = (
                                        copy.deepcopy(
                                            authorization[
                                                "controller_authorized_effect"]))
                                    save_json(
                                        round_dir /
                                        f"semantic-rejection-{proposal_cycle}.json",
                                        proposal)
                                    save_json(round_dir / "record.json", record)
                                    continue
                        if not wrapper_retry_used:
                            ledger = self.ledger_for_target()
                            fatal_selected = []
                            exact_argument_sites = set()
                            wrapper_capable_sites = set()
                            for site in localization.get("selected_sites", []):
                                if not isinstance(site, dict):
                                    continue
                                entry_id = site.get("evidence")
                                entry = ledger.get(entry_id) \
                                    if isinstance(entry_id, str) else None
                                if (isinstance(entry, dict)
                                        and site.get("site") in selected_sites
                                        and str(entry.get("callee") or "").lower()
                                        in FATAL_COPY_CALLEE_NAMES):
                                    fatal_selected.append(site)
                                    exact_argument = next((
                                        item for item in reversed(
                                            ledger.entries)
                                        if isinstance(item, dict)
                                        and item.get("kind") in {
                                            "model_query",
                                            "controller_query"}
                                        and item.get("target_kind") in {
                                            None, "baseline"}
                                        and item.get("target_sha256") in {
                                            None, ledger.target_sha}
                                        and item.get("status") in {
                                            None, "answered"}
                                        and isinstance(item.get("query"), dict)
                                        and item["query"].get("op")
                                        == "call_arguments"
                                        and self._query_address(
                                            item["query"].get("address"))
                                        == self._query_address(
                                            site.get("site"))
                                        and isinstance(item.get("answer"), dict)
                                        and isinstance(item["answer"].get(
                                            "arguments"), list)
                                    ), None)
                                    if exact_argument is not None:
                                        exact_argument_sites.add(
                                            site.get("site"))
                            for item in ledger.entries:
                                if not isinstance(item, dict):
                                    continue
                                query = item.get("query")
                                answer = item.get("answer")
                                if (item.get("status") not in {None, "answered"}
                                        or not isinstance(query, dict)
                                        or query.get("op") != "argument_flow"
                                        or not isinstance(answer, dict)
                                        or answer.get(
                                            "request_source_decision"
                                        ) != "direct_source_available"):
                                    continue
                                site = self._query_address(
                                    query.get("address") or query.get("site"))
                                guard = answer.get("wrapper_guard_evidence")
                                capacity = (
                                    guard.get("destination_capacity")
                                    if isinstance(guard, dict) else None)
                                if (site is not None
                                        and isinstance(capacity, dict)
                                        and type(capacity.get("bytes")) is int
                                        and capacity["bytes"] > 0):
                                    wrapper_capable_sites.add(site)
                            prior_hit_but_unfixed = (
                                isinstance(feedback, dict)
                                and feedback.get("patch_site_hit_probe", {})
                                .get("outcome") == "hit"
                                and feedback.get("failure_triage", {})
                                .get("category") == "trigger_still_crashes"
                            )
                            if exact_argument_sites and prior_hit_but_unfixed:
                                # A marker hit followed by a new fatal exit is
                                # runtime evidence against this call layer.  In
                                # that case the model's semantic rejection is
                                # the requested transition to a fresh site;
                                # forcing wrapper mode would replay the failed
                                # localization and consume another round.
                                wrapper_attempted_sites.update(
                                    selected_sites)
                                for runtime_site in exact_argument_sites:
                                    self._record_localization_conflict(
                                        runtime_site, "wrapper",
                                        "prior_hit_runtime_exclusion",
                                        static_rule=(
                                            "exact_argument_flow_and_"
                                            "destination_capacity"),
                                        runtime_rule=(
                                            "runtime_hit_but_unfixed"))
                            elif exact_argument_sites:
                                terminal_exact_sites = {
                                    site for site in exact_argument_sites
                                    if self._runtime_conflict_reason(
                                        site, include_semantic=False) is not None
                                }
                                if terminal_exact_sites:
                                    conflict_site = min(terminal_exact_sites)
                                    runtime_rule = self._runtime_conflict_reason(
                                        conflict_site, include_semantic=False)
                                    conflict = self._record_localization_conflict(
                                        conflict_site, "wrapper",
                                        "exact_argument_runtime_exclusion",
                                        static_rule="exact_call_arguments",
                                        runtime_rule=runtime_rule or
                                        "runtime_terminal_exclusion")
                                    rejection = {
                                        "stage": "repair",
                                        "category": "static_runtime_conflict",
                                        "error": (
                                            "Exact argument evidence conflicts "
                                            "with a terminal runtime exclusion"),
                                        "retry_scope": "relocalize",
                                        "conflict": conflict,
                                    }
                                    record["status"] = (
                                        "static_runtime_conflict_relocalization")
                                    record["error"] = rejection["error"]
                                    record["static_runtime_conflict"] = conflict
                                    save_json(
                                        round_dir /
                                        f"semantic-rejection-{proposal_cycle}.json",
                                        proposal)
                                    save_json(round_dir / "record.json", record)
                                    self.report["rounds"].append(record)
                                    self._invalidate_localization(
                                        "Exact argument evidence conflicts "
                                        "with a terminal runtime exclusion")
                                    feedback = rejection
                                    if semantic_relocalizations >= max_rounds:
                                        raise RepairError(
                                            "localization_failed",
                                            "Static/runtime conflict "
                                            "relocalization allowance was "
                                            "exhausted")
                                    semantic_relocalizations += 1
                                    break

                                eligible_exact_sites = {
                                    site for site in exact_argument_sites
                                    if site in wrapper_capable_sites
                                    if self._runtime_conflict_reason(
                                        site, include_semantic=False) is None
                                       and self._runtime_hit_for_site(site)
                                }
                                if eligible_exact_sites:
                                    wrapper_retry_used = True
                                    proposal_feedback = {
                                        "stage": "repair",
                                        "category": "exact_evidence_rejection",
                                        "error": (
                                            "Semantic rejection cannot deny "
                                            "exact-site call_arguments evidence; "
                                            "keep this site and use its proven "
                                            "argument register in repair_entry"),
                                        "retry_scope": "same_localization",
                                        "controller_required_edits": [
                                            {"site": item, "mode": "wrapper"}
                                            for item in sorted(eligible_exact_sites)
                                        ],
                                    }
                                    record["exact_evidence_rejection"] = (
                                        copy.deepcopy(proposal_feedback))
                                    save_json(
                                        round_dir /
                                        f"semantic-rejection-{proposal_cycle}.json",
                                        proposal)
                                    save_json(round_dir / "record.json", record)
                                    continue
                                # Missing runtime evidence is not a terminal
                                # site exclusion.  Fall through to normal
                                # semantic rejection/relocalization instead of
                                # forcing a wrapper that has not been observed.
                                fatal_selected = []
                            fatal_selected = [
                                item for item in fatal_selected
                                if item.get("site") not in wrapper_attempted_sites
                                and item.get("site") in wrapper_capable_sites
                            ]
                            if fatal_selected:
                                wrapper_attempted_sites.update(
                                    item["site"] for item in fatal_selected)
                                wrapper_retry_used = True
                                proposal_feedback = {
                                    "stage": "repair",
                                    "category": "wrapper_mode_required",
                                    "error": (
                                        "A leaf rejection does not exhaust a "
                                        "fatal copy site: first propose a "
                                        "wrapper predicate at the same call"),
                                    "retry_scope": "same_localization",
                                    "controller_required_edits": [
                                        {"site": item["site"], "mode": "wrapper"}
                                        for item in fatal_selected
                                    ],
                                    "wrapper_refinement": {
                                        "attempt": 1,
                                        "reason_category": "leaf_semantics",
                                        "rule": (
                                            "Keep the site fixed. Return "
                                            "nonzero only for the confirmed "
                                            "invalid argument and zero for "
                                            "required valid controls"),
                                    },
                                }
                                record["wrapper_mode_retry"] = copy.deepcopy(
                                    proposal_feedback)
                                save_json(
                                    round_dir /
                                    f"semantic-rejection-{proposal_cycle}.json",
                                    proposal)
                                save_json(round_dir / "record.json", record)
                                continue
                        semantic_rejections += 1
                        if semantic_rejections > 1:
                            terminal_status = self._patch_site_terminal_status()
                            if terminal_status == "localization_failed":
                                self._record_localization_terminal_reason(
                                    "repeated_semantic_rejection")
                            raise RepairError(
                                terminal_status,
                                "Repeated semantic rejection consumed the "
                                "relocalization allowance without a "
                                "deployable site; runtime evidence had "
                                "already confirmed at least one patch site "
                                "on the trigger route"
                                if terminal_status ==
                                "patch_capability_insufficient" else
                                "Repeated semantic rejection consumed the "
                                "relocalization allowance without a "
                                "deployable site")
                        repeated = selected_sites & self._semantically_rejected_sites
                        if repeated:
                            raise RepairError(
                                "model_output_invalid",
                                "Semantic rejection repeated for a previously "
                                "rejected localization site; relocalize must "
                                "select fresh evidence")
                        fresh_sites = selected_sites - self._semantically_rejected_sites
                        if semantic_rejections > 0 and fresh_sites:
                            semantic_rejections = 0
                        self._semantically_rejected_sites.update(selected_sites)
                        rejected_contexts = []
                        for item in localization.get("selected_sites", []):
                            if not isinstance(item, dict) or \
                                    item.get("site") not in selected_sites:
                                continue
                            entry_id = item.get("evidence")
                            entry = ledger.get(entry_id) \
                                if isinstance(entry_id, str) else None
                            if isinstance(entry, dict):
                                rejected_contexts.append({
                                    "site": entry.get("site"),
                                    "function": entry.get("function"),
                                    "function_recovery":
                                        entry.get("function_recovery"),
                                    "callee": entry.get("callee"),
                                })
                        rejection = {
                            "stage": "repair",
                            "category": "site_semantics_rejected",
                            "error": proposal["rejection_reason"][:2000],
                            "retry_scope": "relocalize",
                            "rejected_sites": sorted(selected_sites),
                            **({"previous_patch_context": rejected_contexts[0]}
                               if rejected_contexts else {}),
                        }
                        if self._last_candidate_fault_context is not None:
                            rejection["fault_context"] = copy.deepcopy(
                                self._last_candidate_fault_context)
                        record["site_semantics_rejected"] = rejection
                        save_json(round_dir / "proposal.json", proposal)
                        record["status"] = "site_semantics_rejected"
                        record["error"] = proposal["rejection_reason"][:4000]
                        self.report["rounds"].append(record)
                        save_json(round_dir / "record.json", record)
                        self._invalidate_localization(
                            "The selected site was semantically rejected by "
                            "the repair proposal")
                        feedback = rejection
                        if semantic_relocalizations >= max_rounds:
                            terminal_status = self._patch_site_terminal_status()
                            if terminal_status == "localization_failed":
                                self._record_localization_terminal_reason(
                                    "semantic_relocalization_allowance_exhausted")
                            raise RepairError(
                                terminal_status,
                                "Semantic relocalization allowance was "
                                "exhausted without a deployable site")
                        semantic_relocalizations += 1
                        if semantic_relocalizations >= max_rounds:
                            terminal_status = self._patch_site_terminal_status()
                            if terminal_status == "localization_failed":
                                self._record_localization_terminal_reason(
                                    "semantic_relocalization_allowance_exhausted")
                            raise RepairError(
                                terminal_status,
                                "Semantic relocalization allowance was "
                                "exhausted without a deployable site")
                        break
                    try:
                        proposed_sites = {
                            self._query_address(edit.get("site"))
                            for edit in proposal.get("edits", [])
                            if isinstance(edit, dict)
                        } - {None}
                        retired_resubmission = (
                            proposed_sites
                            if proposed_sites and proposed_sites <= self._runtime_retired_sites
                            else set()
                        )
                        authorized_refinement = any(
                            isinstance(fb, dict)
                            and fb.get("retry_scope") == "same_localization"
                            for fb in (feedback, proposal_feedback)
                        )
                        if retired_resubmission:
                                if not authorized_refinement:
                                    raise RepairError(
                                        "localization_failed",
                                        "Relocalization resubmitted a "
                                        "runtime-retired patch site; select "
                                        "fresh evidence")
                                retired_resubmission = set()
                        self._validate_fatal_copy_argument_use(proposal)
                        built = self.implant(proposal, round_dir,
                                             deadline=repair_deadline)
                        break
                    except RepairError as build_exc:
                        if build_exc.status != "repair_invalid":
                            raise
                        proposal_feedback = self._repair_contract_feedback(
                            build_exc, proposal, base=feedback)
                        contract_failures.append(proposal_feedback)
                        record["contract_failures"] = list(contract_failures)
                        if proposal_cycle == MAX_REPAIR_PROPOSAL_CYCLES:
                            raise
                if built is None:
                    if record.get("status") in {
                            "site_semantics_rejected",
                            "static_runtime_conflict_relocalization"}:
                        try:
                            self.relocalize(
                                feedback, candidate=None, candidate_sha256=None)
                        except RepairError as loc_exc:
                            record["relocalize_status"] = loc_exc.status
                            record["relocalize_error"] = str(loc_exc)[:4000]
                            save_json(round_dir / "record.json", record)
                            raise
                        continue
                    raise RepairError(
                        "repair_invalid", "No deployable candidate was built")
                candidate_sha = built.get("record", {}).get("candidate_sha256")
                deployment_rounds += 1
                self._record_repair_strategy_event(
                    event_id=f"round-{number}-deployed",
                    strategy=self._round_proposal_strategy(proposal),
                    outcome="evidence_added",
                    site=self._query_address(
                        proposal.get("edits", [{}])[0].get("site"))
                    if isinstance(proposal.get("edits"), list)
                    and proposal.get("edits") else None,
                    evidence=[
                        item for item in proposal.get("edits", [{}])[0].get(
                            "evidence", []) if isinstance(item, str)]
                    if isinstance(proposal.get("edits"), list)
                    and proposal.get("edits") else [])
                wrapper_attempted_sites.update(
                    edit.get("site") for edit in proposal.get("edits", [])
                    if isinstance(edit, dict)
                    and edit.get("mode") == "wrapper")
                exit_cursor = self._runtime_exit_cursor()
                outcome = self.deploy_and_verify(built, round_dir)
                self._record_repair_strategy_event(
                    event_id=f"round-{number}-accepted",
                    strategy=self._round_proposal_strategy(proposal),
                    outcome="accepted",
                    site=self._query_address(
                        proposal.get("edits", [{}])[0].get("site"))
                    if isinstance(proposal.get("edits"), list)
                    and proposal.get("edits") else None,
                    evidence=[built.get("record", {}).get("candidate_sha256")])
                record.update({"status": "candidate_accepted", **outcome})
                self.finalize(built, round_dir)
                self.report["rounds"].append(record)
                save_json(round_dir / "record.json", record)
                return
            except RepairError as exc:
                if exc.status in {"localization_failed",
                                  "patch_capability_insufficient",
                                  "localization_output_invalid"} \
                        and candidate_sha is None:
                    # These failures happen before a candidate exists.  They
                    # must not trigger candidate-exit observation, rollback,
                    # or repair feedback meant for a deployed binary.
                    self.report["rounds"].append(record)
                    save_json(round_dir / "record.json", record)
                    raise
                launch_exit = self._candidate_launch_evidence(
                    exc, candidate_sha) if exc.status == "infrastructure_failed" \
                    else None
                record_status = ("candidate_launch_failed" if launch_exit
                                 else exc.status)
                record_error = (
                    "Candidate exited during startup before readiness"
                    if launch_exit else str(exc)[:4000])
                record.update(status=record_status, error=record_error)
                if exc.status == "repair_invalid":
                    feedback = self._repair_contract_feedback(
                        exc, proposal, base=feedback)
                    record["repair_feedback"] = feedback
                    self.report["rounds"].append(record)
                    save_json(round_dir / "record.json", record)
                    # No candidate reached deployment. Keep the current
                    # model-selected localization and let the next proposal
                    # correct its source/ABI contract at the same site.
                    continue
                if exc.status == "model_output_invalid" \
                        and candidate_sha is None:
                    details = getattr(exc, "details", {}) or {}
                    if not self._localization_state_valid():
                        record.update(
                            status="localization_failed",
                            error=("Relocalization ended without a valid "
                                   "fresh patch site; the model repeated an "
                                   "ineligible site or failed nomination"),
                        )
                        self.report["rounds"].append(record)
                        save_json(round_dir / "record.json", record)
                        raise RepairError(
                            "localization_failed",
                            "Relocalization ended without a valid fresh "
                            "patch site") from exc
                    non_deployment_failures += 1
                    signature = json.dumps({
                        "status": exc.status,
                        "category": details.get("category",
                                                "proposal_contract"),
                        "site": details.get("site"),
                    }, sort_keys=True)
                    if signature == last_non_deployment_signature:
                        repeated_non_deployment_signature += 1
                    else:
                        repeated_non_deployment_signature = 1
                        last_non_deployment_signature = signature
                    if repeated_non_deployment_signature >= 2:
                        raise RepairError(
                            "localization_failed",
                            "Repeated pre-deployment repair failure requires "
                            "fresh localization") from exc
                    if non_deployment_failures >= max_rounds:
                        raise RepairError(
                            "localization_failed",
                            "Pre-deployment repair failure allowance was "
                            "exhausted without a candidate") from exc
                    if details.get("category") == "runtime_gate_rejected":
                        feedback = {
                            "stage": "repair",
                            "category": "runtime_gate_rejected",
                            "error": str(exc)[:600],
                            "runtime_probe": details.get("runtime_probe"),
                            "rule": "The selected site has no confirmed "
                                    "runtime hit; return semantic rejection "
                                    "for relocalization or fresh evidence",
                            "retry_scope": "relocalize",
                        }
                    else:
                        feedback = {
                            "stage": "repair",
                            "category": "proposal_contract",
                            "error": "The repair proposal did not satisfy "
                                     "the required JSON/edit contract",
                            "rule": "Keep the current model-selected "
                                    "localization and return a corrected "
                                    "proposal",
                            "retry_scope": "same_localization",
                        }
                    record["repair_feedback"] = feedback
                    self.report["rounds"].append(record)
                    save_json(round_dir / "record.json", record)
                    continue
                if exc.status == "independent_rejected":
                    self.report["rounds"].append(record)
                    save_json(round_dir / "record.json", record)
                    if not self._rollback_preserving_primary(
                            round_dir, record, exc):
                        record["relocalize_status"] = "rollback_unconfirmed"
                        save_json(round_dir / "record.json", record)
                        self._invalidate_localization(
                            "candidate rollback was not confirmed")
                    raise
                if exc.status in {"infrastructure_failed", "integrity_failed",
                                  "stage_timeout"} \
                        and launch_exit is None:
                    # Persist the attempted proposal/candidate before any
                    # rollback RPC can itself fail. The original exception
                    # remains the primary diagnosis.
                    self.report["rounds"].append(record)
                    save_json(round_dir / "record.json", record)
                    if not self._rollback_preserving_primary(
                            round_dir, record, exc):
                        record["relocalize_status"] = "rollback_unconfirmed"
                        save_json(round_dir / "record.json", record)
                        self._invalidate_localization(
                            "candidate rollback was not confirmed")
                    raise
                # Capture this candidate's observations before rollback can
                # append baseline/intentional-stop records to the same stream.
                candidate_exits = ([launch_exit] if launch_exit is not None
                                   else ([] if candidate_sha is None else
                                         self._collect_candidate_runtime_exits(
                                             exit_cursor, candidate_sha)))
                debug_context = self._fault_context_from_exits(candidate_exits)
                if debug_context is not None:
                    self._last_candidate_fault_context = copy.deepcopy(
                        debug_context)
                triage = self._candidate_failure_triage(exc, candidate_exits)
                self._record_repair_strategy_event(
                    event_id=f"round-{number}-{triage.get('category', exc.status)}",
                    strategy=self._round_proposal_strategy(proposal),
                    outcome=(
                        "runtime_contradicted"
                        if triage.get("category") in {
                            "same_fault_unfixed", "trigger_still_crashes",
                            "new_fault_introduced", "functional_regression"}
                        else "runtime_miss"),
                    site=self._query_address(
                        proposal.get("edits", [{}])[0].get("site"))
                    if isinstance(proposal.get("edits"), list)
                    and proposal.get("edits") else None,
                    reason=triage.get("category"),
                    evidence=[
                        item for item in proposal.get("edits", [{}])[0].get(
                            "evidence", []) if isinstance(item, str)]
                    if isinstance(proposal.get("edits"), list)
                    and proposal.get("edits") else [],
                    missing_primitives=(
                        ["safe_source_boundary_or_dominating_template"]
                        if triage.get("category") == "trigger_still_crashes"
                        else []))
                wrapper_refinement = self._wrapper_same_site_refinement(
                    proposal, triage, self._wrapper_same_site_refinements)
                if wrapper_refinement is not None:
                    self._wrapper_same_site_refinements += 1
                    triage = {
                        **triage,
                        **wrapper_refinement,
                        "retry_scope": "same_localization",
                    }
                cmd_handle_rule: str | None = None
                try:
                    fault_info = (
                        self.fault_summary()
                        if triage.get("category") == "new_fault_introduced"
                        else None
                    )
                except RepairError:
                    fault_info = None
                if ((fault_info.get("outcome") if isinstance(fault_info, dict) else None)
                        == "command_injection_marker"
                        and triage.get("category") == "new_fault_introduced"
                        and isinstance(proposal, dict)
                        and proposal.get("edits")
                        and all(isinstance(ed, dict) and ed.get("mode", "wrapper") == "wrapper"
                                for ed in proposal["edits"])):
                    retried_handles = getattr(self, "_cmd_handle_retried_sites", None)
                    if retried_handles is None:
                        retried_handles = set()
                        self._cmd_handle_retried_sites = retried_handles
                    edit_sites = {
                        self._query_address(ed.get("site"))
                        for ed in proposal["edits"]
                    }
                    if None not in edit_sites and not (edit_sites <= retried_handles):
                        retried_handles.update(edit_sites)
                        triage = {**triage, "retry_scope": "same_localization"}
                        cmd_handle_rule = (
                            "Skipping the command call returned $v0 == 0 (NULL) and caused "
                            "the caller to exit(1) (target_exited). Keep this site if a0 is "
                            "a writable caller command buffer (e.g. stack buffer built by "
                            "snprintf/sprintf), sanitize or NUL-terminate a0[0] = '\\0' when "
                            "attacker shell metacharacters appear, and RETURN 0 so the "
                            "original callee executes a harmless empty command and returns a "
                            "non-NULL stream handle.")
                record["failure_triage"] = triage
                # Candidate failed verification: build feedback and persist
                # the round before rollback mutates target/runtime evidence.
                feedback = self.feedback(f"repair-round-{number}", exc, [])
                deployed_wrapper_sites = {
                    edit.get("site")
                    for edit in (proposal.get("edits", [])
                                 if isinstance(proposal, dict) else [])
                    if isinstance(edit, dict)
                    and edit.get("mode") == "wrapper"
                }
                wrapper_attempted_sites.update(deployed_wrapper_sites)
                if triage.get("category") in {
                        "same_fault_unfixed", "trigger_still_crashes"}:
                    for edit in (proposal.get("edits", [])
                                 if isinstance(proposal, dict) else []):
                        if not isinstance(edit, dict):
                            continue
                        site = self._query_address(edit.get("site"))
                        if site is None:
                            continue
                        # A deployed wrapper that leaves the confirmed fatal
                        # fault intact is a runtime contradiction for this
                        # site/mode.  Do not spend another round nominating it.
                        self._semantically_rejected_sites.add(site)
                        solo = getattr(self, "_runtime_solo_rejected_sites", None)
                        if not isinstance(solo, set):
                            solo = set()
                            self._runtime_solo_rejected_sites = solo
                        solo.add(site)
                        self._retire_runtime_patch_mode(
                            site, edit.get("mode", "wrapper"))
                hit_outcome = None
                # Fixed checks, replay and generated-test details stay local.
                # The model gets a neutral behavioural verdict plus concrete
                # candidate observations below.
                if exc.status in {"functional_failed", "verification_failed",
                                  "generated_test_failed"}:
                    feedback["failure_triage"] = triage
                    if wrapper_refinement is not None:
                        feedback.update(wrapper_refinement)
                        feedback["rule"] = wrapper_refinement[
                            "wrapper_refinement"]["rule"]
                        feedback["previous_sources"] = [
                            edit.get("source")
                            for edit in proposal.get("edits", [])
                            if isinstance(edit, dict)
                            and isinstance(edit.get("source"), str)
                        ]
                    feedback["retry_scope"] = triage["retry_scope"]
                    feedback["rule"] = {
                        "same_fault_unfixed": (
                            "Re-investigate from fresh evidence because the "
                            "candidate retained the original fatal fault; do "
                            "not reuse the previous patch-site nomination"),
                        "trigger_still_crashes": (
                            "A runtime marker hit proves execution, not repair. "
                            "If blocking this call left the same fatal exit, "
                            "either select the downstream executed sink or "
                            "bound the confirmed attacker-owned argument before "
                            "it reaches every copy; do not submit the same "
                            "block-only predicate"),
                        "new_fault_introduced": (
                            cmd_handle_rule or
                            "Re-investigate from fresh baseline and candidate "
                            "evidence because the candidate introduced a new "
                            "fatal signature; do not reuse the previous "
                            "patch-site nomination"),
                        "functional_regression": (
                            "Keep the independently selected site and restore "
                            "normal-path behavior"),
                        "pre_trigger_transport_failure": (
                            "The candidate blocked a required request before "
                            "the confirmed trigger. Re-investigate the same "
                            "request-to-handler chain across three layers: "
                            "argument/input lookup, current-state lookup, and "
                            "the behavior-critical sink. Avoid both returning "
                            "a fabricated input value and replacing the sink "
                            "when normal requests depend on its effect; prefer "
                            "an intermediate state-read site whose benign "
                            "return naturally bypasses the vulnerable action "
                            "while preserving the response path"),
                        "marker_still_created": (
                            "The previous wrapper did not intercept the "
                            "confirmed marker. Treat that call site as wrong "
                            "or unreachable for this request flow; re-run "
                            "decisive function_calls queries on the recovered "
                            "handler and register a different command sink. "
                            "Do not merely correct the old predicate"),
                        "pre_trigger_functional_failure": (
                            "The candidate changed a required pre-trigger "
                            "response. Preserve normal request semantics while "
                            "blocking only the confirmed malicious trigger"),
                        "trigger_transport_failure": (
                            "The candidate made the confirmed trigger request "
                            "fail without producing the allowed verdict. "
                            "Re-examine the input, state, and sink layers and "
                            "preserve valid behavior while blocking the side "
                            "effect"),
                        "trigger_functional_failure": (
                            "The candidate changed the confirmed trigger "
                            "request semantics without cleanly blocking the "
                            "marker side effect. Compare the three call layers "
                            "and choose a site whose benign behavior remains "
                            "observable"),
                        "validation_failed_equivalence": (
                            "Patch is too narrow: equivalence or bounded "
                            "mutation still triggers the fault. Move the "
                            "patch site upstream or broaden the predicate "
                            "to cover the reported equivalence class and "
                            "minimized request"),
                        "validation_failed_regression": (
                            "Patch broke normal behavior or introduced a "
                            "new crash on normal inputs. Relax the predicate "
                            "or switch to a source-predicate form preserving "
                            "baseline response semantics"),
                        "validation_incomplete": (
                            "Equivalence validation could not complete due "
                            "to missing capacity or argument_flow evidence. "
                            "Return to localization to establish the missing "
                            "evidence before nominating a candidate"),
                    }.get(triage["category"],
                          "Re-investigate the candidate behavior from evidence")
                    if isinstance(triage.get("equivalence_details"), dict):
                        feedback["equivalence_feedback"] = triage["equivalence_details"]
                    feedback["error"] = (
                        "Candidate failed verification; preserve the nominated "
                        "site and correct the repair behavior")
                elif launch_exit is not None:
                    feedback = {
                        "stage": f"repair-round-{number}",
                        "category": "candidate_launch_failed",
                        "failure_triage": triage,
                        "retry_scope": triage["retry_scope"],
                        "error": "Candidate exited during startup before "
                                 "readiness; re-investigate using the observed "
                                 "candidate fault context",
                    }
                # Concrete candidate-side observations tell the model whether
                # requests still crashed or went silent.  For an unfixed fault,
                # keep the failed call's function/range as controller context;
                # the next nomination must still be freshly registered.
                if triage.get("category") == "trigger_still_crashes":
                    for edit in (proposal.get("edits", [])
                                 if isinstance(proposal, dict) else []):
                        if not isinstance(edit, dict):
                            continue
                        authorization_diagnostic: dict = {}
                        try:
                            hit_probe = self._patch_site_hit_probe(
                                edit, round_dir / "patch-site-hit-probe")
                            record["patch_site_hit_probe"] = hit_probe
                            feedback["patch_site_hit_probe"] = {
                                key: hit_probe[key] for key in (
                                    "site", "site_hex", "outcome", "found")
                            }
                            if hit_probe.get("outcome") == "hit":
                                hit_outcome = True
                                site_observation = self._site_failure_observation(
                                    self._query_address(edit.get("site")),
                                    edit.get("mode", "leaf"), True, triage)
                                if site_observation is not None:
                                    site_observation["round"] = number
                                    site_history = self._runtime_site_failures.setdefault(
                                        self._query_address(edit["site"]),
                                        [])
                                    site_observation["prior_failures"] = len(
                                        site_history)
                                    site_history.append(site_observation)
                                    if (site_observation["status"]
                                            == "hit_but_unfixed"
                                            or len(site_history) >= 2):
                                        self._retire_runtime_patch_mode(
                                            edit["site"],
                                            "effect" if edit.get("effect")
                                            is not None else "wrapper")
                                    self._relocalization_internal_context = {
                                        "failure": site_observation,
                                        "previous_patch_context":
                                            self._previous_patch_context(
                                                edit, self.ledger_for_target()),
                                    }
                                    feedback["controller_evidence"] = {
                                        "selected_site_executed": True,
                                        "confirmed_fault_remained": True,
                                    }
                                    record["runtime_site_failure"] = (
                                        site_observation)
                                inplace_refinement = (
                                    self._request_owned_inplace_refinement(
                                        proposal, triage, marker_hit=True,
                                        diagnostic=authorization_diagnostic))
                                record[
                                    "normalization_authorization_attempt"
                                ] = authorization_diagnostic
                                save_json(round_dir / "record.json", record)
                                if inplace_refinement is not None:
                                    # The authorization is a same-round
                                    # correction.  Keep the outer triage in
                                    # step with feedback, otherwise repair_
                                    # rounds invalidates localization before
                                    # the authorized next proposal can run.
                                    triage = {
                                        **triage,
                                        **inplace_refinement,
                                        "retry_scope": "same_localization",
                                    }
                                    feedback.update(inplace_refinement)
                                    feedback["retry_scope"] = "same_localization"
                                    record["request_owned_inplace_refinement"] = (
                                        inplace_refinement)
                                    save_json(round_dir / "record.json", record)
                                feedback["multi_sink_wrapper_guidance"] = {
                                    "rule": (
                                        "This site executed, but skipping it did "
                                        "not remove the fatal exit. For a value "
                                        "that can flow to later copies, a safe "
                                        "wrapper may bound that exact writable "
                                        "request-owned argument in place and "
                                        "then return 0 to preserve the original "
                                        "callee; otherwise reject this layer and "
                                        "relocalize to the downstream sink"),
                                    "evidence_boundary": (
                                        "In-place writes require explicit "
                                        "ownership and bounds evidence; a marker "
                                        "hit alone does not authorize arbitrary "
                                        "writes"),
                                }
                        except RepairError as probe_exc:
                            record["patch_site_hit_probe"] = {
                                "site": edit.get("site"),
                                "status": probe_exc.status,
                                "error": str(probe_exc)[:1000],
                            }
                            self.report.setdefault("warnings", []).append({
                                "stage": "patch-site-hit-probe",
                                "site": edit.get("site"),
                                "status": probe_exc.status,
                                "error": str(probe_exc)[:1000],
                            })
                        break
                replay_path = round_dir / "verify" / "replay.json"
                if replay_path.is_file():
                    try:
                        replay = json.loads(replay_path.read_text())
                        feedback["candidate_replay"] = \
                            self._candidate_replay_feedback(
                                replay, self.plan)
                    except ValueError:
                        pass
                tests_path = round_dir / "verify" / "tests" / "test-results.json"
                if tests_path.is_file():
                    try:
                        outcomes = json.loads(tests_path.read_text(encoding="utf-8"))
                        feedback["candidate_tests"] = [
                            {"id": o.get("id"), "passed": o.get("passed"),
                             "reason": o.get("reason")}
                            for o in outcomes if not o.get("passed")]
                    except ValueError:
                        pass
                if candidate_exits:
                    feedback["candidate_runtime_exits"] = candidate_exits
                if debug_context is not None:
                    feedback["fault_context"] = debug_context
                if triage.get("category") == "marker_still_created":
                    feedback["failed_wrapper_sites"] = [
                        {"site": edit.get("site"), "mode": edit.get("mode", "leaf")}
                        for edit in (proposal.get("edits", [])
                                     if isinstance(proposal, dict) else [])
                        if isinstance(edit, dict)
                        and edit.get("mode", "leaf") == "wrapper"
                    ]
                self.report["rounds"].append(record)
                save_json(round_dir / "record.json", record)
                internal_context = (
                    self._relocalization_internal_context or {}).get(
                    "previous_patch_context")
                if triage.get("category") == "validation_failed_equivalence":
                    edits_list = (
                        proposal.get("edits", [])
                        if isinstance(proposal, dict) else [])
                    effective_sites = sorted({
                        site for site in (
                            self._query_address(edit.get("site"))
                            for edit in edits_list
                            if isinstance(edit, dict))
                        if site is not None
                    })
                    if effective_sites:
                        partially = getattr(
                            self, "_partially_effective_sites", None)
                        if not isinstance(partially, set):
                            partially = set()
                            self._partially_effective_sites = partially
                        partially.update(effective_sites)
                        for s in effective_sites:
                            self._semantically_rejected_sites.discard(s)
                        self._release_runtime_solo_rejections()
                        self._runtime_retired_sites.clear()
                        self._runtime_block_only_retired_sites.clear()
                        self._runtime_structured_retired_sites.clear()
                        feedback["partially_effective_sites"] = [
                            f"0x{s:08x}" for s in effective_sites
                        ]
                        feedback["stacked_overflow_guidance"] = (
                            "The previous candidate blocked the original PoC and "
                            "passed functional tests, but equivalence mutations "
                            "triggered another stack/buffer limit. Inspect "
                            "downstream_callee_stack_buffer and earlier copies "
                            "in the handler, then either register a single "
                            "dominating upstream site or batch-register 2 to 4 "
                            "register_patch_site actions pairing the new "
                            "upstream/sibling site with partially_effective_sites "
                            "so propose can bound all of them together.")
                    if internal_context is None and edits_list:
                        first_edit = next((
                            e for e in edits_list if isinstance(e, dict)), None)
                        if first_edit is not None:
                            internal_context = self._previous_patch_context(
                                first_edit, self.ledger_for_target())
                feedback["internal_previous_patch_context"] = internal_context
                rollback_ok = self._rollback_preserving_primary(
                    round_dir, record, exc)
                if not rollback_ok:
                    self._invalidate_localization(
                        "candidate rollback was not confirmed")
                    record["relocalize_status"] = "rollback_unconfirmed"
                    save_json(round_dir / "record.json", record)
                    raise RepairError(
                        exc.status,
                        f"{exc}; subsequent model proposals blocked because "
                        "candidate rollback was not confirmed")
                if triage["retry_scope"] != "relocalize":
                    continue
                self._invalidate_localization(
                    "candidate evidence invalidated the current localization")
                if self._runtime_site_failures:
                    self.report["runtime_site_failures"] = copy.deepcopy(
                        self._runtime_site_failures)
                    save_json(self.root / "report.json", self.report)
                if deployment_rounds >= max_rounds:
                    # Relocalization is preparation for another deployment.
                    # Once that allowance is exhausted, running it only spends
                    # model/query budget on a result this loop can never use.
                    break
                try:
                    self.relocalize(
                        feedback, candidate=(built or {}).get("candidate"),
                        candidate_sha256=candidate_sha)
                except RepairError as loc_exc:
                    record["relocalize_status"] = loc_exc.status
                    record["relocalize_error"] = str(loc_exc)[:4000]
                    save_json(round_dir / "record.json", record)
                    raise
                self._relocalization_internal_context = None
                feedback = self._reset_feedback_after_relocalize(
                    self.root, feedback)
        self.report.update({"status": "rounds_exhausted",
                            "error": feedback.get("error", "")
                            if isinstance(feedback, dict) else ""})

    def _release_runtime_solo_rejections(self) -> None:
        """Restore sites rejected only as solo wrappers for multi-site co-patching."""
        solo = getattr(self, "_runtime_solo_rejected_sites", None)
        if isinstance(solo, set) and solo:
            self._semantically_rejected_sites.difference_update(solo)
            solo.clear()

    @staticmethod
    def _reset_feedback_after_relocalize(
        root: Path, feedback: dict | None,
    ) -> dict | None:
        """Drop stale per-site failure feedback when relocalization switches sites."""
        if not isinstance(feedback, dict):
            return feedback
        loc_data: dict = {}
        for rel in ("relocalize/result.json", "localize/result.json"):
            cand = root / rel
            if cand.is_file():
                try:
                    loaded = json.loads(cand.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    loaded = None
                if isinstance(loaded, dict):
                    loc_data = loaded
                    break
        new_sites: set[int] = set()
        for item in loc_data.get("selected_sites", []) if isinstance(
            loc_data.get("selected_sites"), list
        ) else []:
            if not isinstance(item, dict):
                continue
            raw_site = item.get("site")
            if isinstance(raw_site, int) and not isinstance(raw_site, bool):
                new_sites.add(raw_site)
            elif isinstance(raw_site, str):
                try:
                    new_sites.add(int(raw_site, 0))
                except ValueError:
                    pass
        triage = feedback.get("failure_triage")
        if (isinstance(triage, dict)
                and triage.get("category") == "validation_failed_equivalence"
                and len(new_sites) > 1
                and isinstance(feedback.get("equivalence_feedback"), dict)):
            return {
                "stage": "relocalize",
                "equivalence_feedback": copy.deepcopy(
                    feedback["equivalence_feedback"]),
                "note": (
                    "Relocalized to a multi-site set after equivalence "
                    "failure; propose coordinated wrappers covering every "
                    "selected site."),
            }
        raw_prev = (feedback.get("internal_previous_patch_context") or {}).get("site")
        prev_site: int | None = None
        if isinstance(raw_prev, int) and not isinstance(raw_prev, bool):
            prev_site = raw_prev
        elif isinstance(raw_prev, str):
            try:
                prev_site = int(raw_prev, 0)
            except ValueError:
                prev_site = None
        if prev_site is None or prev_site in new_sites:
            return feedback
        auth = feedback.get("controller_authorized_effect")
        if isinstance(auth, dict):
            raw_auth = auth.get("site") if "site" in auth else auth.get("address")
            auth_site: int | None = None
            if isinstance(raw_auth, int) and not isinstance(raw_auth, bool):
                auth_site = raw_auth
            elif isinstance(raw_auth, str):
                try:
                    auth_site = int(raw_auth, 0)
                except ValueError:
                    auth_site = None
            if auth_site in new_sites:
                return {
                    "stage": "relocalize",
                    "controller_authorized_effect": auth,
                }
        return None

    @classmethod
    def _repair_contract_feedback(cls, exc: RepairError,
                                  proposal: dict | None = None,
                                  base: dict | None = None) -> dict:
        """Return actionable, path-free feedback for model-owned repair code."""
        message = str(exc).lower()
        if "compile" in message:
            category = "source_compile"
            rule = ("Keep the selected site and correct the C source so it "
                    "compiles as a self-contained MIPS32 leaf repair_entry")
        elif "relocation" in message or "external ref" in message \
                or "exactly repair_entry" in message:
            category = "object_contract"
            rule = ("Keep the selected site; use exactly one self-contained "
                    "repair_entry with no external references or unsupported "
                    "relocations")
        elif "padding" in message or "exceed" in message \
                or "invalid size" in message or "empty" in message:
            category = "implant_size"
            rule = ("Keep the selected site and simplify the repair source so "
                    "its compiled leaf code fits the implant size contract")
        elif "bytes changed" in message or "stale" in message:
            category = "evidence_mismatch"
            rule = ("Keep the current localization; regenerate the proposal "
                    "from the selected model_code_site evidence in this prompt")
        else:
            category = "implant_contract"
            rule = ("Keep the current localization and correct only the repair "
                    "source or declared contract")
        feedback = {"stage": "repair", "category": category,
                    "error": "The proposed repair did not satisfy the "
                             "deterministic implant contract",
                    "rule": rule, "retry_scope": "same_localization",
                    "controller_diagnostics": cls._sanitize_feedback_text(str(exc))}
        if category == "source_compile":
            feedback["compiler_diagnostics"] = cls._sanitize_feedback_text(str(exc))
        # These strings are the model's own previous output.  Returning them
        # lets it perform an ordinary compile-fix iteration without exposing a
        # controller-authored repair or hidden local file contents.
        edits = proposal.get("edits") if isinstance(proposal, dict) else None
        if isinstance(edits, list):
            feedback["previous_sources"] = [
                edit.get("source") for edit in edits
                if isinstance(edit, dict) and isinstance(edit.get("source"), str)
            ]
        auth = base.get("inplace_normalization") if isinstance(
            base, dict) else None
        if isinstance(auth, dict) and auth.get("authorized") is True:
            feedback["inplace_normalization"] = copy.deepcopy(auth)
            feedback["controller_required_edits"] = [{
                "site": auth.get("site"), "mode": "wrapper",
            }]
            feedback["previous_sources"] = []
            feedback["structured_only"] = True
            feedback["rule"] += (
                " The patch-IR authorization remains active; retry the "
                "structured effect and do not return C source")
        return feedback

    @staticmethod
    def _proposal_strategy(proposal: dict | None) -> str:
        """Map one proposal to the lifecycle strategy used by the ledger."""
        if not isinstance(proposal, dict):
            return "unknown"
        controller_strategy = proposal.get("controller_strategy")
        if isinstance(controller_strategy, str) and controller_strategy.strip():
            return controller_strategy.strip()
        if isinstance(proposal.get("plan_id"), str):
            return "controller-plan"
        edits = proposal.get("edits")
        if not isinstance(edits, list) or not edits:
            return "semantic-rejection"
        edit = edits[0] if isinstance(edits[0], dict) else {}
        effect = edit.get("effect")
        if isinstance(effect, dict) and effect.get("kind"):
            return f"structured:{effect['kind']}"
        mode = edit.get("mode", "leaf")
        if len(edits) > 1:
            return f"multi-site:{mode}:{len(edits)}"
        if wrapper_source_memory_writes(str(edit.get("source") or "")):
            return f"inplace-normalization:{mode}"
        return f"compatibility:{mode}"

    def _round_proposal_strategy(self, proposal: dict | None) -> str:
        """Isolate fresh-site trials from already-closed base strategies."""
        strategy = self._proposal_strategy(proposal)
        events = getattr(self, "_repair_planning_events", None)
        if not isinstance(events, list) or not events:
            return strategy
        strategies = build_repair_strategy_ledger(events).get("strategies", {})
        record = strategies.get(strategy)
        if not isinstance(record, dict) or record.get("status") != "closed":
            return strategy
        edits = proposal.get("edits") if isinstance(proposal, dict) else None
        if not isinstance(edits, list) or not edits:
            return strategy
        first = edits[0] if isinstance(edits[0], dict) else {}
        site_addr = self._query_address(first.get("site"))
        if site_addr is None or site_addr in record.get("sites_observed", []):
            return strategy
        return f"{strategy}:0x{site_addr:08x}"

    @staticmethod
    def _sanitize_feedback_text(text: str) -> str:
        sanitized = text.replace("private path", "[redacted path]")
        sanitized = re.sub(
            r"(?:[A-Za-z]:[\\/][^\r\n:]*|"
            r"/(?:tmp|mnt|home|root|Users|var|opt|workspace)"
            r"(?:/[^\r\n:]*)?)",
            "[redacted path]", sanitized)
        return sanitized[:4000]

    def _rollback_preserving_primary(self, round_dir: Path, record: dict,
                                     primary: RepairError) -> bool:
        """Rollback best-effort while retaining the stage failure as primary."""
        previous_deadline = getattr(self.control, "deadline", None)
        if self.control is not None:
            self.control.deadline = None
        try:
            self.rollback(round_dir)
            rollback_ok = True
        except RepairError as rollback_exc:
            rollback_ok = False
            secondary = {"status": rollback_exc.status,
                         "error": str(rollback_exc)[:4000]}
            record["rollback_error"] = secondary
            self.report.setdefault("warnings", []).append({
                "stage": f"repair-round-{record.get('number')}",
                "primary_status": primary.status,
                "rollback_status": rollback_exc.status,
                "rollback_error": str(rollback_exc)[:4000],
            })
            save_json(round_dir / "record.json", record)
            save_json(self.root / "report.json", self.report)
        finally:
            if self.control is not None:
                self.control.deadline = previous_deadline
        return rollback_ok

    def propose(self, round_dir: Path, feedback: dict | None, *,
                deadline: float | None = None) -> dict:
        """Return a validated proposal for the current round and archive its review inputs."""
        ledger = self.ledger_for_target()
        if not self._localization_state_valid():
            raise RepairError(
                "integrity_failed",
                "A valid baseline localization is required before a repair "
                "proposal; stale or missing localization was not re-derived")
        if self.cfg["repair"].get("firmware_managed_primitives_only", False):
            return managed_workflow_proposal(self, round_dir, deadline)
        view = localization_view(ledger, None)
        fault = self.fault_summary()
        planning_constraints = self._shared_constraint_view()
        planning_analogies = retrieve_repair_analogies({
            "protocol": fault.get("protocol"),
            "outcome": fault.get("outcome"),
            "source": self._confirmed_request_source_field(),
        })
        localization = json.loads((self.root / "localize" / "result.json").read_text())
        localization["queries"] = EvidenceSession.compact_answers(
            localization.get("queries", []))
        selected = set(localization["evidence"])
        selected_sites = [site for site in view["model_code_sites"]
                          if site["evidence"] in selected]
        if isinstance(feedback, dict) and isinstance(
                feedback.get("controller_authorized_effect"), dict):
            auth_effect = feedback["controller_authorized_effect"]
            auth_site = self._query_address(auth_effect.get("site"))
            auth_evidence = auth_effect.get("controller_anchor_evidence")
            if auth_site is not None and not any(
                self._query_address(item.get("site")) == auth_site
                for item in selected_sites
            ):
                anchor_item = next((
                    item for item in view["model_code_sites"]
                    if (isinstance(auth_evidence, str)
                        and item.get("evidence") == auth_evidence)
                    or self._query_address(item.get("site")) == auth_site
                ), None)
                if anchor_item is not None:
                    selected_sites.append(anchor_item)
        for index, site in enumerate(selected_sites):
            site_address = self._query_address(site.get("site"))
            site_evidence_id = site.get("evidence")
            site_ledger_entry = (
                ledger.get(site_evidence_id)
                if isinstance(site_evidence_id, str) else None)
            callee_name = str(
                (site_ledger_entry.get("callee")
                 if isinstance(site_ledger_entry, dict) else None)
                or site.get("callee")
                or "").lower()
            # argument_flow is the stronger evidence for the same call: it
            # carries request-source class, destination capacity and the
            # wrapper guard.  Prefer the most recent answer of either kind
            # so a model that upgraded call_arguments to argument_flow is
            # not handed back the weaker record in the repair proposal.
            argument_evidence = next((
                entry for entry in reversed(ledger.entries)
                if isinstance(entry, dict)
                and entry.get("kind") in {"model_query", "controller_query"}
                and entry.get("target_kind") in {None, "baseline"}
                and entry.get("target_sha256") in {None, ledger.target_sha}
                and entry.get("status") in {None, "answered"}
                and isinstance(entry.get("query"), dict)
                and entry["query"].get("op") in {
                    "argument_flow", "call_arguments"}
                and self._query_address(entry["query"].get("address"))
                == site_address
                and isinstance(entry.get("answer"), dict)
                and isinstance(entry["answer"].get("arguments"), list)
            ), None)
            if argument_evidence is None and site_address is not None \
                    and callee_name in FATAL_COPY_CALLEE_NAMES:
                seeded = self._seed_missing_call_arguments(
                    site_address, "repair_proposal_missing_arguments")
                if (isinstance(seeded, dict)
                        and seeded.get("status") in {None, "answered"}
                        and isinstance(seeded.get("answer"), dict)
                        and isinstance(seeded["answer"].get("arguments"), list)):
                    argument_evidence = seeded
            if argument_evidence is not None:
                argument_answer = argument_evidence.get("answer", {})
                frame_capacity = getattr(
                    self, "_call_arguments_frame_capacity",
                    lambda _a: None)(argument_answer)
                selected_sites[index] = {
                    **site,
                    "call_arguments": {
                        "evidence": argument_evidence.get("id"),
                        "op": argument_evidence["query"].get("op"),
                        "site": argument_answer.get("site"),
                        "site_hex": argument_answer.get("site_hex"),
                        "callee": argument_answer.get("callee"),
                        "arguments": argument_answer["arguments"],
                        **({"destination_stack_capacity": frame_capacity}
                           if isinstance(frame_capacity, int)
                           and frame_capacity > 0 else {}),
                        **({"capacity": argument_answer.get("capacity")}
                           if isinstance(argument_answer.get("capacity"), dict)
                           else {}),
                        **({key: argument_answer[key]
                            for key in ("callee_internal_stack_buffer",
                                        "downstream_callee_stack_buffer")
                            if isinstance(argument_answer.get(key), dict)}),
                        **({"request_source_decision": argument_answer.get(
                            "request_source_decision"),
                           "request_source_warnings": argument_answer.get(
                            "request_source_warnings"),
                           "wrapper_guard_evidence": argument_answer.get(
                            "wrapper_guard_evidence")}
                          if argument_evidence["query"].get("op")
                          == "argument_flow" else {}),
                    },
                }
        for index, site in enumerate(selected_sites):
            probe = next((entry for entry in reversed(
                self._effective_patch_site_probes(ledger))
                if entry.get("site") == site.get("site")), None)
            if probe is not None:
                selected_sites[index] = {
                    **site,
                    "runtime_probe": {
                        "evidence": probe.get("id"),
                        "site": probe.get("site"),
                        "site_hex": probe.get("site_hex"),
                        "outcome": probe.get("outcome"),
                    },
                }
        if not selected_sites:
            raise RepairError(
                "model_output_invalid",
                "Localization selected no registered model_code_site")
        proposal_view = {"target_sha256": view["target_sha256"],
                         "model_code_sites": selected_sites}
        baseline = getattr(self, "baseline_bytes", None)
        if isinstance(baseline, Path) and baseline.is_file():
            target_e_flags = elf_e_flags(baseline.read_bytes()[:64])
            if target_e_flags is not None:
                proposal_view["target_e_flags"] = target_e_flags
        anomalous_fields = self._anomalous_request_fields()
        if anomalous_fields:
            proposal_view["anomalous_request_fields"] = anomalous_fields
        fmt_guidance = format_string_repair_guidance(
            selected_sites, getattr(self, "plan", None),
            getattr(self, "reproduction", None))
        if fmt_guidance is not None:
            proposal_view["format_string_constraints"] = fmt_guidance
        sem_guidance = semantic_repair_guidance(fault)
        if sem_guidance is not None:
            proposal_view["semantic_repair_guidance"] = sem_guidance
        if isinstance(feedback, dict) and isinstance(
                feedback.get("controller_authorized_effect"), dict):
            controller_plan_doc = copy.deepcopy(
                self._controller_repair_plans_by_site.get(
                    self._query_address(
                        feedback["controller_authorized_effect"].get("site")),
                    {}).get("plan"))
            if isinstance(controller_plan_doc, dict):
                controller_plan_doc.pop("plan_id", None)
            proposal_view["controller_repair_plan"] = controller_plan_doc
        max_rounds = min(
            int(self.cfg["repair"]["max_rounds"]),
            int(self.cfg["repair"]["firmware_max_rounds"]))
        stage_deadline = self._stage_deadline(
            "firmware_repair_timeout_seconds") if deadline is None else min(
            self.deadline, deadline)
        repair_max_tokens = int(self.cfg["repair"].get(
            "firmware_repair_max_output_tokens", 32768))
        repair_reasoning_effort = self.cfg["repair"].get(
            "firmware_repair_reasoning_effort")
        payload = {"prompt": proposal_prompt(
            proposal_view, fault, rounds_left=max_rounds -
            int(round_dir.name) + 1, feedback=feedback,
            architecture=self.architecture_backend.name),
            "localization_result": localization,
            "repair_shared_constraints": planning_constraints,
            "repair_analogies": planning_analogies,
            **({"repair_planning_view":
                 self._attach_repair_planning_view()}
               if not (isinstance(feedback, dict)
                       and isinstance(
                           feedback.get("controller_authorized_effect"),
                           dict)) else {}),
            "public_tests": self.tests,
            "feedback": feedback}
        if isinstance(feedback, dict) and isinstance(
                feedback.get("controller_authorized_effect"), dict):
            auth_site = self._query_address(
                feedback["controller_authorized_effect"].get("site"))
            bound = self._controller_repair_plans_by_site.get(auth_site)
            auth_rec = bound.get("authorization") \
                if isinstance(bound, dict) else None
            if (isinstance(auth_rec, dict)
                    and auth_rec.get("controller_generated") is True):
                controller_proposal = self._controller_proposal_from_plan(
                    auth_rec)
                save_json(round_dir / "controller-proposal.json", {
                    **controller_proposal,
                    "controller_generated": True,
                    "strategy": auth_rec.get("strategy"),
                    "action_sites": (
                        [auth_rec.get("site")]
                        if auth_rec.get("site") is not None
                        else auth_rec.get("action_sites", [])),
                })
                return controller_proposal
        if self._effective_feedback_category(feedback) == (
                "trigger_still_crashes"):
            controller_plan = self._maybe_controller_source_transaction_plan(
                round_dir / "controller-planning", feedback, payload)
            if isinstance(controller_plan, dict) and controller_plan.get(
                    "controller_generated") is True:
                controller_proposal = self._controller_proposal_from_plan(
                    controller_plan)
                save_json(round_dir / "controller-proposal.json", {
                    **controller_proposal,
                    "controller_generated": True,
                    "strategy": controller_plan.get("strategy"),
                    "action_sites": (
                        [controller_plan.get("site")]
                        if controller_plan.get("site") is not None
                        else controller_plan.get("action_sites", [])),
                })
                return controller_proposal
        # Format/schema violations are local to proposal generation and do not
        # consume a deployment round. A semantic rejection is deliberately a
        # separate controller decision, not an ordinary validator failure.
        attempts = []
        model_dir = round_dir / "model"
        existing = [int(path.name) for path in model_dir.iterdir()
                    if path.is_dir() and path.name.isdigit()] \
            if model_dir.is_dir() else []
        first_attempt = max(existing, default=0) + 1
        required_edits = None
        if isinstance(feedback, dict):
            controller_required = feedback.get("controller_required_edits")
            if isinstance(controller_required, list):
                required_edits = controller_required
        for attempt in range(1, 3):
            if self._loop_attr("time", time).monotonic() >= stage_deadline:
                raise RepairError(
                    "stage_timeout",
                    "repair exceeded its firmware stage time budget")
            try:
                data = self.ask("repair", payload, round_dir / "model" /
                                str(first_attempt + attempt - 1),
                                deadline=stage_deadline,
                                max_output_tokens=repair_max_tokens,
                                reasoning_effort=repair_reasoning_effort)
            except RepairError as exc:
                if exc.status != "model_output_invalid":
                    raise
                attempts.append(str(exc)[:600])
                if attempt == 2:
                    raise
                payload = {**payload,
                           "feedback": {
                               "stage": "repair",
                               "category": "proposal_format",
                               "error": str(exc)[:600],
                               "rule": "Return one compact strict JSON object "
                                       "matching the proposal or semantic "
                                       "rejection schema",
                               "previous_attempts": attempts}}
                if isinstance(feedback, dict) and isinstance(
                        feedback.get("controller_authorized_effect"), dict):
                    payload["feedback"]["controller_authorized_effect"] = (
                        feedback["controller_authorized_effect"])
                if required_edits is not None:
                    payload["feedback"][
                        "controller_required_edits"] = required_edits
                continue
            try:
                auth_kind = (
                    feedback.get("controller_authorized_effect", {}).get("kind")
                    if isinstance(feedback, dict)
                    and isinstance(
                        feedback.get("controller_authorized_effect"), dict)
                    else None
                )
                proposal = validate_proposal(
                    data, ledger,
                    authorized_effects={auth_kind}
                    if auth_kind in {
                        "capacity_guard", "bounded_normalization",
                        "return_normalization"} else set(),
                    require_runtime_hit=(
                        self.cfg["repair"].get(
                            "firmware_patch_site_hit_gate", True) is True
                        and self.fault_summary().get("outcome") == "fatal_exit"))
                for edit in proposal["edits"]:
                    selected_anchors = [
                        ledger.get(evidence_id)
                        for evidence_id in edit["evidence"]
                        if evidence_id in selected]
                    plan_authorized = (
                        isinstance(edit.get("effect"), dict)
                        and bool(proposal.get("plan_id"))
                        and isinstance(feedback, dict)
                        and isinstance(
                            feedback.get("controller_authorized_effect"), dict)
                        and feedback["controller_authorized_effect"].get(
                            "plan_id") == proposal.get("plan_id")
                        and self._query_address(
                            feedback["controller_authorized_effect"].get(
                                "site")) == edit.get("site"))
                    if not plan_authorized and not any(
                            anchor is not None
                            and anchor["kind"] == "model_code_site"
                            and anchor["site"] == edit["site"]
                            and anchor["bytes_hex"].lower()
                            == edit["expected_hex"].lower()
                            for anchor in selected_anchors):
                        raise RepairError(
                            "model_output_invalid",
                            "edit must match and cite a model_code_site "
                            "selected by the current localization result")
                if required_edits is not None:
                    required = [
                        {"site": item.get("site"),
                         "mode": item.get("mode", "leaf")}
                        for item in required_edits if isinstance(item, dict)
                    ]
                    actual = [
                        {"site": edit.get("site"),
                         "mode": edit.get("mode", "leaf")}
                        for edit in proposal["edits"]
                    ]
                    if actual != required:
                        raise RepairError(
                            "model_output_invalid",
                            "Controller requires the previous wrapper sites "
                            "unchanged with mode=wrapper; use semantic "
                            "rejection only when that call layer cannot "
                            "preserve required behavior")
                self._validate_inplace_normalization_proposal(
                    proposal, feedback)
                self._validate_capacity_guard_proposal(proposal, feedback)
                return proposal
            except RepairError as exc:
                if exc.status == "infrastructure_failed":
                    raise
                attempts.append(str(exc)[:600])
                if attempt == 2:
                    raise
                payload = {**payload,
                           "feedback": {"stage": "repair",
                                        "error": str(exc)[:600],
                                        "rule": "Return exactly "
                                                '{"edits": [...], "rationale": '
                                                '"..."} -- no other top-level '
                                                "keys, every edit needs site, "
                                                "expected_hex, evidence, "
                                                "contract, and source or "
                                                "controller-authorized effect.",
                                        "previous_attempts": attempts}}
                auth = feedback.get("inplace_normalization") \
                    if isinstance(feedback, dict) else None
                if isinstance(auth, dict) and auth.get("patch_ir") is True:
                    payload["feedback"]["inplace_normalization"] = auth
                    payload["feedback"]["rule"] += (
                        " This authorization is structured-only: reuse the "
                        "authorized edit.evidence and effect.evidence "
                        "contract; do not return C source.")
                if isinstance(feedback, dict) and isinstance(
                        feedback.get("controller_authorized_effect"), dict):
                    payload["feedback"]["controller_authorized_effect"] = (
                        feedback["controller_authorized_effect"])
                if required_edits is not None:
                    payload["feedback"][
                        "controller_required_edits"] = required_edits

    def implant(self, proposal: dict, round_dir: Path, *,
                deadline: float | None = None) -> dict:
        """Build the candidate and archive its patch record under round_dir.

        Raises:
            RepairError: The deadline expires or the target no longer matches the baseline.
        """
        fw = self.cfg["firmware"]
        stage_deadline = self._stage_deadline(
            "firmware_repair_timeout_seconds") if deadline is None else min(
            self.deadline, deadline)
        if self._loop_attr("time", time).monotonic() >= stage_deadline:
            raise RepairError(
                "stage_timeout",
                "repair exceeded its firmware stage time budget")
        target = self.session_dir / "rootfs" / fw["target"]
        expected_baseline_sha = sha(self.baseline_bytes)
        live_sha = sha(target)
        if live_sha != expected_baseline_sha:
            raise RepairError(
                "integrity_failed",
                "Live target no longer matches the archived baseline before "
                "candidate construction")
        save_json(round_dir / "proposal.json", proposal)
        try:
            built = self._loop_attr("build_candidate", build_candidate)(
                target, proposal["edits"], round_dir / "build",
                deadline=stage_deadline)
        except RepairError as exc:
            if exc.status == "infrastructure_failed" \
                    and self._loop_attr("time", time).monotonic() >= stage_deadline:
                raise RepairError(
                    "stage_timeout",
                    "repair exceeded its firmware stage time budget") from exc
            raise
        if built["record"].get("target_sha256") != expected_baseline_sha \
                or sha(target) != expected_baseline_sha:
            raise RepairError(
                "integrity_failed",
                "Live target changed during candidate construction")
        save_json(round_dir / "patch-record.json", built["record"])
        return built

    def deploy_and_verify(self, built: dict, round_dir: Path) -> dict:
        """Deploy the built candidate to the session and record verification in round_dir."""
        fw = self.cfg["firmware"]
        transaction = self.lock.id
        self._deploy_verified_target(
            built["candidate"], built["record"]["candidate_sha256"],
            phase="deploy_repair_candidate", layer="candidate",
            audit_path=round_dir / "probe-audit.jsonl")
        logs = round_dir / "verify"
        full_observation = float(fw["poc_request_timeout"])
        eq_evidence = self._collect_equivalence_evidence(built, fw)
        if isinstance(eq_evidence, dict):
            self._last_equivalence_evidence = copy.deepcopy(eq_evidence)
        extra_kwargs = {"patch_record": built["record"]}
        if eq_evidence is not None:
            extra_kwargs.update({
                "equivalence_evidence": eq_evidence,
                "baseline": self.baseline_bytes,
                "candidate": built["candidate"],
                "target_rel": fw["target"],
            })
        verification = self._loop_attr("verify_candidate", verify_candidate)(
            self.control, checks=fw["checks"], plan=self.plan,
            tests=self.tests, logs=logs,
            # Functional verdicts must use the same transport budget as the
            # confirmed reproduction.  A shorter exploratory window mislabeled
            # slow-but-valid command side effects as candidate failures.
            exit_timeout=full_observation,
            transaction=transaction, deadline=self.deadline,
            default_protocol=fw.get("protocol",
                                    HTTP_ASCII_GET_HEAD_PORT80),
            **extra_kwargs)
        verification_summary = {
            "fixed": verification["fixed"]["passed"],
            "replay_stable": verification["replay"]["stable_identity"],
            "tests": verification["tests"],
        }
        if "equivalence" in verification:
            verification_summary["equivalence"] = verification["equivalence"]
            eq_report = verification["equivalence"]
            if isinstance(eq_report, dict) and eq_report.get(
                    "status") == "skipped_incomplete_evidence":
                tier = eq_report.get("coverage_tier")
                warn_status = "partial" if tier == "partial" else "skipped"
                self.report.setdefault("warnings", []).append({
                    "stage": "equivalence-validation",
                    "status": warn_status,
                    "coverage_tier": tier,
                    "attack_count": eq_report.get("attack_count"),
                    "missing_reasons": eq_report.get("missing_reasons"),
                    "uncovered_classes": eq_report.get("uncovered_classes"),
                    "notice": ("candidate verified with partial equivalence coverage"
                               if warn_status == "partial" else
                               "candidate accepted on fixed/replay/tests; the "
                               "equivalence stage could not derive field-wise "
                               "cases for this trigger shape"),
                })
        return {"candidate_sha256": built["record"]["candidate_sha256"],
                "observation_seconds": full_observation,
                # Legacy report field: consumers still treat this as the
                # candidate verification window.
                "exploratory_observation_seconds": full_observation,
                "verification": verification_summary}

    def _collect_equivalence_evidence(self, built: dict, fw: dict) -> dict | None:
        eq_cfg = fw.get("equivalence_validation")
        if eq_cfg is False or (isinstance(eq_cfg, dict) and not eq_cfg.get("enabled", True)):
            return None
        evidence: dict = dict(eq_cfg) if isinstance(eq_cfg, dict) else {}
        evidence.pop("enabled", None)
        capacity = evidence.get("capacity")
        capacity_status = evidence.get("capacity_status")
        if capacity is None:
            edits = built.get("record", {}).get("edits", [])
            for edit in edits if isinstance(edits, list) else []:
                if not isinstance(edit, dict):
                    continue
                claim = edit.get("capacity_claim")
                if isinstance(claim, dict):
                    limit = claim.get("safe_write_limit") or claim.get("capacity_bytes")
                    if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0:
                        capacity = limit
                        capacity_status = "established"
                        break
        if capacity is None:
            # Static stack-frame capacity from the ledger: the same fact the
            # model used to size its leaf/wrapper.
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

    def _static_destination_capacity(self) -> int | None:
        """Latest statically recovered destination capacity from the ledger.

        Reads ``destination_stack_frame_established.bytes`` from the most
        recent answered ``call_arguments`` / ``argument_flow`` query for the
        patched site.  This is the same fact shown to the model; it is used
        only as a last resort after config and ``capacity_claim``.
        """
        try:
            entries = self.ledger_for_target().entries
        except (RepairError, AttributeError, OSError):
            return None
        patched = {
            self._query_address(edit.get("site"))
            for edit in self.localization.get("selected_sites", [])
            if isinstance(edit, dict)} if isinstance(
                getattr(self, "localization", None), dict) else set()
        for entry in reversed(entries):
            if (not isinstance(entry, dict)
                    or entry.get("kind") not in {"model_query", "controller_query"}
                    or entry.get("status") not in {None, "answered"}
                    or not isinstance(entry.get("query"), dict)
                    or entry["query"].get("op") not in {
                        "call_arguments", "argument_flow"}):
                continue
            site = self._query_address(entry["query"].get("address")
                                       or entry["query"].get("site"))
            if patched and site not in patched:
                continue
            answer = entry.get("answer")
            if not isinstance(answer, dict):
                continue
            frame_capacity = getattr(
                self, "_call_arguments_frame_capacity", lambda _a: None)(answer)
            if frame_capacity is not None:
                return frame_capacity
            for capacity in (
                    *(argument.get("capacity") for argument in
                      answer.get("arguments", []) if isinstance(argument, dict)),
                    answer.get("destination_capacity"),
                    answer.get("capacity")):
                if (isinstance(capacity, dict)
                        and capacity.get("decision")
                        == "destination_stack_frame_established"
                        and type(capacity.get("bytes")) is int
                        and capacity["bytes"] > 0):
                    return capacity["bytes"]
        return None

    def _call_arguments_frame_capacity(self, answer: dict) -> int | None:
        """Frame-bounded capacity of a ``call_output_buffer`` destination.

        In one case the model ran ``call_arguments`` on the sprintf sink and
        saw ``$a0 = sp+284`` produced by ``memset(buf, 0, 64)``, but never
        ``argument_flow``; the sink therefore had no established capacity
        and in-place bounded normalization stayed unauthorized.  The same
        prologue analysis ``argument_flow`` uses applies to the
        ``call_arguments`` answer directly.
        """
        if (answer.get("op") not in {None, "call_arguments"}
                or not isinstance(answer.get("arguments"), list)):
            return None
        output = next((
            argument for argument in answer["arguments"]
            if isinstance(argument, dict)
            and argument.get("name") == "$a0"
            and argument.get("kind") in {"call_output_buffer", "register_offset"}),
            None)
        if output is None:
            return None
        produced = output.get("produced_by")
        if isinstance(produced, dict) and str(
                produced.get("callee") or "").lower() == "memset":
            for argument in produced.get("arguments", []):
                if (isinstance(argument, dict) and argument.get("register") == 6
                        and type(argument.get("value")) is int
                        and argument["value"] > 0):
                    return int(argument["value"])
        try:
            with self.architecture_backend.analyze_elf(
                    self.baseline_bytes) as analysis:
                capacity = analysis._stack_destination_capacity(answer)
        except (RepairError, OSError, ValueError):
            return None
        if (isinstance(capacity, dict)
                and capacity.get("decision") == "destination_stack_frame_established"
                and type(capacity.get("bytes")) is int
                and capacity["bytes"] > 0):
            return int(capacity["bytes"])
        return None

    def _argument_flow_sibling_fields(self) -> list[str]:
        """Recover request-field names the model traced through the same
        copy path (``argument_flow`` / ``request_source_dataflow`` queries in
        the evidence ledger).  The model never asserts "sibling"; the field
        list is the set of fields that reached the traced call, which is the
        design's definition of a same-path sibling."""
        siblings: list[str] = []
        try:
            entries = self.ledger_for_target().entries
        except (RepairError, AttributeError, OSError):
            return siblings
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            query = entry.get("query")
            if not isinstance(query, dict):
                continue
            if query.get("op") in {"argument_flow", "request_source_dataflow"}:
                field = query.get("field") or query.get("text")
                if isinstance(field, str) and field and field not in siblings:
                    siblings.append(field)
        return siblings

    def rollback(self, round_dir: Path) -> None:
        """Restore the baseline bytes whenever a round ends without an
        accepted candidate; every failure path passes through here."""
        fw = self.cfg["firmware"]
        if self.control is None:
            return
        self._loop_attr("restore", restore)(self.control, self.baseline_bytes, fw["target"],
                transaction=self.lock.id if self.lock else None)
        # Post-restore fixed checks are diagnostic, not gating: a service
        # left hung by the fault may still recover slowly (or the checks
        # may race the restart). Record the outcome; do not escalate a
        # failed check into rollback_failed -- the BYTES are restored, which
        # is the rollback contract.
        try:
            self._loop_attr("run_fixed_checks", run_fixed_checks)(self.control, fw["checks"],
                             round_dir / "rollback-checks",
                             default_protocol=fw.get(
                                 "protocol", HTTP_ASCII_GET_HEAD_PORT80))
        except RepairError as exc:
            save_json(round_dir / "rollback-checks" / "degraded.json",
                      {"warning": str(exc)[:800],
                       "note": "baseline bytes restored; post-restore check "
                               "did not pass (service may need a restart)"})
