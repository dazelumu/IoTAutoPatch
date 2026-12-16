"""Source-boundary probing, controller transactions, and relocalization feedback."""
from __future__ import annotations

import copy
import json
import time
from pathlib import Path

from .. import __version__
from ..errors import RepairError
from ..storage import save_json, sha
from .authorization import (
    authorized_transaction_actions,
    input_boundary_documents,
    minimal_transaction_covers,
    select_transaction_cover,
    transaction_action,
)
from .evidence import register_controller_code_site
from .format_string import plan_has_format_string_trigger
from .implant import build_candidate
from .localization_helpers import INPLACE_NORMALIZATION_MAX_BOUND
from .property_probe import classify_graph_property_probes
from .protocol import HTTP_ASCII_HNAP_SOAPACTION_PORT80
from .query import EvidenceSession
from .repair_analogy import retrieve_repair_analogies
from .repair_graph import build_repair_graph
from .repair_plan import validate_repair_plan
from .repair_templates import (
    compile_input_boundary_normalizer,
    compile_multi_site_transaction,
)
from .trigger import query_address

NON_VALUE_LOOKUP_CALLEES = frozenset({
    "webstestvar",
    "webstestvarvalue",
    "webssetvar",
    "websparadefine",
    "nvram_set",
    "nvram_bufset",
    "nvram_unset",
})


class SourceBoundaryMixin:
    """Mixin providing source-boundary probes and controller transactions."""

    def _conclusion_payload(self, stage: str, answer: dict | list[dict],
                            fault: dict) -> dict:
        ledger = self.ledger_for_target()
        answers = ([item for item in answer if isinstance(item, dict)]
                   if isinstance(answer, list) else [answer])
        if not answers:
            raise RepairError("integrity_failed", "registered site missing")
        partially_effective = getattr(self, "_partially_effective_sites", set())
        sites: list[dict] = []
        seen_evidence: set[str] = set()
        for ans in answers:
            evidence_id = ans.get("evidence")
            if not isinstance(evidence_id, str) or evidence_id in seen_evidence:
                continue
            seen_evidence.add(evidence_id)
            entry = ledger.get(evidence_id)
            if entry is None or entry.get("kind") != "model_code_site":
                raise RepairError("integrity_failed", "registered site missing")
            if ledger.code_site_rejected(evidence_id):
                raise RepairError("model_output_invalid",
                                  "registered site was rejected")
            entry_site = self._query_address(entry.get("site"))
            paired_multi = len(answers) > 1 and entry_site in partially_effective
            if (not paired_multi and entry_site in getattr(
                    self, "_semantically_rejected_sites", set())):
                failure = RepairError(
                    "model_output_invalid",
                    "registered site was already rejected by a repair semantic "
                    "decision; select a fresh site")
                failure.details = {
                    "category": "site_already_semantically_rejected",
                    "site": entry.get("site"),
                }
                raise failure
            eligibility = self._semantic_site_eligibility(entry, fault)
            if eligibility.get("decision") == "rejected":
                ledger.reject_code_site(
                    evidence_id, session_id=f"{stage}-conclusion-validation",
                    semantic_class=eligibility["semantic_class"])
                raise RepairError(
                    "model_output_invalid",
                    "registered site was rejected by the semantic nomination gate")
            sites.append({
                "evidence": evidence_id,
                "site": entry.get("site"),
                "bytes_hex": entry.get("bytes_hex"),
                "semantic_eligibility": eligibility,
            })
        if not sites:
            raise RepairError("integrity_failed", "registered site missing")
        evidence_ids = [item["evidence"] for item in sites]
        contract = {"querying_allowed": False, "evidence_must_be_array": True}
        contract["exact_example"] = {"evidence": evidence_ids, "reasoning": "<conclusion>"}
        contract["response_schema"] = {"evidence": ["<evidence id>"], "reasoning": "<text>"}
        contract["forbidden_top_level_keys"] = ["op", "query", "queries", "model_code_site", "localization_conclusion"]
        contract["rule"] = (
            "Multiple patch sites passed nomination; return only the final "
            "conclusion citing ALL registered evidence ids in evidence"
            if len(sites) > 1 else
            "A patch site passed nomination; return only the final conclusion")
        fault_view = self._fault_prompt_view(fault)
        planning_view = (
            self._attach_repair_planning_view()
            if hasattr(self, "reproduction") else None)
        return {"task": stage, "registered_patch_sites": sites, "fault": fault_view,
                **({"repair_planning_view": planning_view}
                   if planning_view is not None else {}),
                "conclusion_required": contract}

    def _write_localization(self, data: dict, session: EvidenceSession, *,
                            query_history: list[dict] | None = None,
                            stage: str = "localize",
                            output_dir: Path | None = None) -> list[str]:
        """Validate and persist one model localization conclusion."""
        candidates = data.get("evidence")
        if isinstance(candidates, str) and candidates.strip() and set(data) == {"evidence", "reasoning"}:
            candidates = [candidates]
            data = {**data, "evidence": candidates}
        if set(data) != {"evidence", "reasoning"}:
            raise RepairError("model_output_invalid", "localization conclusion must contain only evidence and reasoning")
        if not isinstance(candidates, list) or not candidates:
            raise RepairError("model_output_invalid",
                              "localize requires evidence citations "
                              "or further queries")
        unknown = [c for c in candidates
                   if not isinstance(c, str) or self.ledger_for_target().get(c) is None]
        if unknown:
            raise RepairError("model_output_invalid",
                              f"unknown evidence ids: {unknown}")
        if len(set(candidates)) != len(candidates):
            raise RepairError("model_output_invalid",
                              "localization evidence ids must be unique")
        ledger = self.ledger_for_target()
        wrong_target = [c for c in candidates
                        if ledger.get(c).get("target_sha256") != ledger.target_sha]
        if wrong_target:
            raise RepairError("model_output_invalid",
                              "localization cited evidence for another target")
        code_sites = [c for c in candidates
                      if ledger.get(c)["kind"] == "model_code_site"]
        if not code_sites:
            raise RepairError("model_output_invalid",
                              "no model_code_site cited; investigate the ELF "
                              "and register_patch_site before concluding")
        reasoning = data.get("reasoning")
        if not isinstance(reasoning, str) or not reasoning.strip() \
                or len(reasoning) > 8000:
            raise RepairError("model_output_invalid",
                              "localization reasoning must be non-empty text "
                              "up to 8000 characters")
        history = EvidenceSession.compact_answers(
            [*(query_history or []), *session.answers])
        # Historical query answers are context only.  Every localization or
        # relocalization round must successfully register its own patch site;
        # a failed candidate's old evidence id is not a fresh conclusion.
        registered = {
            item.get("answer", {}).get("evidence"): item.get("answer", {})
            for item in session.answers
            if isinstance(item, dict)
            and isinstance(item.get("answer"), dict)
            and item["answer"].get("op") == "register_patch_site"
        }
        if not registered:
            raise RepairError(
                "model_output_invalid",
                "localization requires evidence citations from a successful "
                "register_patch_site query in this session")
        missing_registration = [c for c in code_sites if c not in registered]
        if missing_registration:
            raise RepairError(
                "model_output_invalid",
                "cited model_code_site was not returned by a successful "
                "register_patch_site query")
        for evidence_id in code_sites:
            entry = ledger.get(evidence_id)
            if ledger.code_site_rejected(evidence_id):
                rejection = ledger.nomination_decision(evidence_id)
                raise RepairError(
                    "model_output_invalid",
                    "localization cites rejected nomination evidence "
                    f"({rejection.get('semantic_class')}); select a different "
                    "site and register it in this session")
            answer = registered[evidence_id]
            if answer.get("site") != entry.get("site") or \
                    answer.get("bytes_hex") != entry.get("bytes_hex"):
                raise RepairError(
                    "model_output_invalid",
                    "registered patch-site evidence does not match the ledger")
        fault = self.fault_summary()
        selected_sites = []
        for evidence_id in code_sites:
            entry = ledger.get(evidence_id)
            eligibility = self._site_eligibility(entry, fault, session)
            if eligibility.get("decision") in {"rejected", "deferred"}:
                if (eligibility.get("decision") == "rejected"
                        and not ledger.code_site_rejected(evidence_id)):
                    ledger.reject_code_site(
                        evidence_id, session_id=session.session_id,
                        semantic_class=eligibility["semantic_class"])
                if eligibility.get("decision") == "deferred":
                    ledger.defer_code_site(
                        evidence_id, session_id=session.session_id,
                        semantic_class=eligibility["semantic_class"],
                        missing=eligibility.get("missing_evidence", []))
                elif not ledger.code_site_rejected(evidence_id):
                    ledger.reject_code_site(
                        evidence_id, session_id=session.session_id,
                        semantic_class=eligibility["semantic_class"])
                raise RepairError(
                    "model_output_invalid",
                    "cited patch site was not accepted by the semantic "
                    "nomination gate")
            selected_sites.append({
                "evidence": evidence_id, "site": entry["site"],
                "bytes_hex": entry["bytes_hex"],
                "semantic_eligibility": eligibility,
            })
        if stage == "relocalize":
            existing_sites = {
                self._query_address(item.get("site")) for item in selected_sites
            }
            for partial_site in sorted(
                    getattr(self, "_partially_effective_sites", set())):
                if len(selected_sites) >= 4:
                    break
                if partial_site in existing_sites:
                    continue
                partial_entry = next(
                    (
                        item for item in reversed(ledger.by_kind("model_code_site"))
                        if item.get("target_sha256") == ledger.target_sha
                        and self._query_address(item.get("site")) == partial_site
                        and not ledger.code_site_rejected(item["id"])
                    ),
                    None,
                )
                if partial_entry is None:
                    continue
                partial_elig = self._site_eligibility(
                    partial_entry, fault, session)
                if partial_elig.get("decision") in {"rejected", "deferred"}:
                    continue
                candidates = [*candidates, partial_entry["id"]]
                selected_sites.append({
                    "evidence": partial_entry["id"],
                    "site": partial_entry["site"],
                    "bytes_hex": partial_entry["bytes_hex"],
                    "semantic_eligibility": partial_elig,
                })
                existing_sites.add(partial_site)
        planning_view = self._attach_repair_planning_view()
        result = {"evidence": candidates,
                  "target_sha256": ledger.target_sha,
                  "reasoning": reasoning,
                  "selected_sites": selected_sites,
                  **({"repair_planning_view": planning_view}
                     if planning_view is not None else {}),
                  "queries": history}
        if planning_view is not None:
            self._record_repair_strategy_event(
                event_id=f"localization-{len(self._repair_planning_events) + 1}",
                strategy="repair-graph-investigation",
                outcome="evidence_added",
                evidence=[
                    item.get("id") for item in ledger.entries
                    if isinstance(item.get("query"), dict)
                    and item["query"].get("op") in {
                        "request_source_dataflow", "function_calls",
                        "inline_copy_sequence", "argument_flow"}
                ][-8:])
        if output_dir is not None:
            save_json(output_dir / "result.json", result)
        save_json(self.root / stage / "result.json", result)
        canonical = self.root / "localize" / "result.json"
        if stage == "relocalize":
            initial = self.root / "localize" / "initial-result.json"
            if canonical.is_file() and not initial.is_file():
                save_json(initial, json.loads(canonical.read_text(encoding="utf-8")))
        save_json(canonical, result)
        self.localized = candidates
        self.localization_valid = True
        save_json(self.root / "evidence" / "localization-state.json", {
            "status": "valid",
            "stage": stage,
            "valid": True,
            "target_kind": "baseline",
            "target_sha256": ledger.target_sha,
            "result": "localize/result.json",
            "time": self._loop_attr("time", time).time(),
        })
        return candidates

    def _attach_repair_planning_view(self) -> dict | None:
        """Build a bounded Phase 3/4 view from evidence the model already saw.

        The graph is advisory and cannot create a patch site.  A graph error is
        recorded as a planning blocker, never as a runtime miss.
        """
        ledger = self.ledger_for_target()
        source_field = self._confirmed_request_source_field()
        if source_field is None:
            return None
        try:
            fault = self.fault_summary()
        except RepairError:
            fault = {}
        try:
            graph = build_repair_graph(
                ledger.entries, source_field=source_field)
            reports = classify_graph_property_probes(
                graph,
                ledger.effective_patch_site_probes(),
                runtime_failures=[
                    {"site": site, "status": "hit_but_unfixed",
                     "evidence": failure[-1].get("evidence")
                     if failure else None}
                    for site, failures in self._runtime_site_failures.items()
                    for failure in [failures]
                    if failures
                ],
                limit=32)
        except RepairError as exc:
            blocker = {
                "schema": "repair-planning-view-v1",
                "status": "evidence_pending",
                "reason": "graph_or_property_incomplete",
                "error": str(exc)[:1000],
                "source_field": source_field,
            }
            save_json(self.root / "repair-planning" / "view.json", blocker)
            return blocker
        view = {
            "schema": "repair-planning-view-v1",
            "status": "advisory",
            "graph": {
                "schema": graph["schema"],
                "graph_id": graph["graph_id"],
                "source": graph["source"],
                "record_counts": graph["record_counts"],
                "candidate_index": graph["candidate_index"],
            },
            "property_reports": reports,
            "shared_constraints": self._shared_constraint_view(),
            "repair_analogies": retrieve_repair_analogies({
                "protocol": fault.get("protocol"),
                "outcome": fault.get("outcome"),
                "source": source_field,
            }),
            **({"source_first_escalation": escalation}
               if isinstance(escalation := self._source_first_escalation(),
                            dict) else {}),
            "notice": (
                "This graph is read-only context. It does not register a "
                "patch site and cannot authorize an edit without the normal "
                "fresh register_patch_site evidence chain."),
        }
        save_json(self.root / "repair-planning" / "graph.json", graph)
        save_json(self.root / "repair-planning" / "property-reports.json",
                  reports)
        save_json(self.root / "repair-planning" / "view.json", view)
        return view

    def _confirmed_request_source_field(self) -> str | None:
        try:
            requests = self._crash_distinctive_requests(self.reproduction)
            terms = self._fatal_route_seed_terms(requests)
        except RepairError:
            return None
        if "soap_action" in next(
                (item for item in requests if isinstance(item, dict)), {}):
            return "HTTP_SOAPACTION"
        for request in requests:
            if not isinstance(request, dict):
                continue
            form = request.get("form")
            if isinstance(form, dict) and form:
                return str(next(iter(form)))
        return terms[0] if terms else None

    def _source_first_escalation(self) -> dict | None:
        """Escalate to the input boundary after decisive downstream failures.

        A decisive contradiction is either a fully retired site or a distinct
        observed ``hit_but_unfixed`` repair failure.  This is a controller-level
        search-layer switch, not a patch-site authorization.  It still requires
        two independent downstream contradictions and a redirectable confirmed
        input lookup; all older DIR-825 paths remain unchanged.
        """
        candidates = [
            item for item in self._source_boundary_candidates()
            if item.get("origin_class") == "input_lookup"
            and int(item["site"]) not in self._runtime_ineligible_sites
        ]
        probe_states = getattr(self, "_source_boundary_probe_state", {})
        pending_source = any(
            isinstance(state, dict)
            and state.get("outcome") == "capacity_probe_failed"
            for state in probe_states.values())
        observation_conflict = any(
            isinstance(state, dict)
            and state.get("outcome") == "source_observation_conflict"
            for state in probe_states.values())
        source_sites = {int(item["site"]) for item in candidates}
        retired_downstream = sorted(
            site for site in self._runtime_retired_sites
            if site not in source_sites
        )
        observed_failed = {
            site for site, failures in self._runtime_site_failures.items()
            if isinstance(failures, list) and failures
            and failures[-1].get("status") == "hit_but_unfixed"
            and site not in source_sites
        }
        decisive_downstream = sorted(set(retired_downstream) | observed_failed)
        if len(decisive_downstream) < 2 or not candidates:
            return None
        unprobed_sinks = self._unprobed_crash_function_sinks()
        primary = candidates[0]
        navigation = {
            "schema": "source-first-escalation-v1",
            "mode": "source_boundary",
            "reason": (
                "at least two distinct path-relevant downstream strategies "
                "were runtime hit_but_unfixed while a confirmed input lookup "
                "remains available"),
            "source_field": primary.get("source_field"),
            **({"unprobed_crash_function_sinks": unprobed_sinks}
               if unprobed_sinks else {}),
            "required_exact_site": {
                "site": int(primary["site"]),
                "site_hex": f"0x{int(primary['site']):08x}",
                "expected_hex": str(primary.get("expected_hex", "")).lower(),
                "sequence": primary.get("sequence"),
                "function": primary.get("function"),
                "callee": primary.get("callee"),
                "argument": 0,
                "boundary": "lookup_return",
                "source_evidence": primary.get("source_evidence"),
            },
            "allowed_actions": [
                {"op": "disassemble",
                 "site": int(primary["site"]), "around": 24},
                {"op": "call_arguments", "address": int(primary["site"])},
                {"op": "register_patch_site", "address": int(primary["site"])},
                *[{"op": "call_arguments", "address": int(sink["site"])}
                  for sink in unprobed_sinks],
                *[{"op": "register_patch_site", "address": int(sink["site"])}
                  for sink in unprobed_sinks],
            ],
            "shared_constraints": self._shared_constraint_view(
                candidates, decisive_downstream),
            **({"infrastructure_pending": {
                "reason": (
                    "the controller source capacity oracle failed before it "
                    "could observe the lookup return"),
                "downstream_renominations_forbidden": True,
            }} if pending_source else {}),
            **({"source_observation_pending": {
                "reason": (
                    "the observed bytes conflict with the request field"),
                "downstream_renominations_forbidden": True,
            }} if observation_conflict else {}),
            "rule": (
                "Do not nominate another downstream copy. Register the exact "
                "listed lookup site, then cite its returned evidence id; if "
                "you reject it, explain which shared constraint contradicts "
                "the boundary hypothesis"),
        }
        return navigation

    def _shared_constraint_view(self, source_candidates: list[dict] | None = None,
                                retired_downstream: list[int] | None = None
                                ) -> dict:
        """Build the bounded hypothesis table shared by all later prompts."""
        candidates = (self._source_boundary_candidates()
                      if source_candidates is None else source_candidates)
        retired = (sorted(self._runtime_retired_sites)
                   if retired_downstream is None else sorted(retired_downstream))
        try:
            probe_records = [
                item for item in self.ledger_for_target().by_kind(
                    "patch_site_probe") if isinstance(item, dict)
            ]
        except (OSError, ValueError):
            # The shared view is advisory over durable evidence.  A missing
            # target in a development fixture must not turn a search-layer
            # escalation into an infrastructure failure.
            probe_records = []
        by_site: dict[int, dict] = {}
        for record in reversed(probe_records):
            site = self._query_address(record.get("site"))
            if site is not None and site not in by_site:
                by_site[site] = record
        hypotheses = []
        for site in retired:
            record = by_site.get(site, {})
            hypotheses.append({
                "hypothesis": f"block downstream copy at 0x{site:08x}",
                "status": "contradicted_by_runtime",
                "runtime_state": "hit_but_unfixed",
                "evidence": record.get("id"),
                "meaning": (
                    "the site executed, but the confirmed fault remained"),
            })
        for candidate in candidates:
            site = int(candidate["site"])
            probe = self._source_boundary_probe_state.get(f"0x{site:08x}", {})
            rejected_lookup = (
                site in getattr(self, "_semantically_rejected_sites", ())
                or site in getattr(self, "_runtime_retired_sites", ())
                or probe.get("outcome") in {"inconclusive", "not_observed", "failed"}
                or (bool(probe) and probe.get("max_offset") is None)
            )
            hypotheses.append({
                "hypothesis": (
                    f"normalize {candidate.get('source_field')} at lookup "
                    f"return 0x{site:08x}"),
                "status": (
                    "rejected_or_inconclusive" if rejected_lookup
                    else ("controller_probed" if probe else "highest_priority_untested")),
                "runtime_state": probe.get("outcome", "not_probed"),
                "probe_status": probe.get("status"),
                "safe_max_offset": probe.get("max_offset"),
                "evidence": probe.get("id") or candidate.get("source_evidence"),
                "actionable": not rejected_lookup,
                "meaning": (
                    "the lookup probe or semantic check did not establish "
                    "a safe actionable boundary at this site"
                    if rejected_lookup else
                    "this is the earliest confirmed input lookup on the "
                    "recovered crash route; capacity and dominance still "
                    "require controller probes"),
            })
        unprobed_sinks = self._unprobed_crash_function_sinks()
        for sink in unprobed_sinks:
            hypotheses.append({
                "hypothesis": (
                    f"bound {sink.get('callee')} copy at {sink['site_hex']} "
                    f"in the crash function"),
                "status": "unprobed_crash_function_sink",
                "runtime_state": "not_probed",
                "actionable": True,
                "meaning": (
                    "this redirectable copy executes before the observed "
                    "fault PC inside the function that contains it; it has "
                    "never been patched or probed, so the lookup boundary is "
                    "not the only remaining hypothesis"),
            })
        has_actionable_lookup = any(
            isinstance(item, dict)
            and item.get("actionable") is True
            and item.get("status") != "unprobed_crash_function_sink"
            for item in hypotheses
        )
        if unprobed_sinks:
            inference = (
                "downstream copies that were runtime hit_but_unfixed are "
                "non-dominating, but the crash function still contains an "
                "unprobed copy ahead of the fault PC. Register and probe "
                "that copy first with call_arguments; the lookup-return "
                "boundary remains the fallback if the copy is not "
                "request-owned or does not dominate the fault")
        elif has_actionable_lookup:
            inference = (
                "downstream copies are non-dominating; the only actionable "
                "hypotheses are the source lookup boundaries marked "
                "actionable=true. Register that exact lookup site; do not "
                "nominate another downstream copy. A lookup-return site is "
                "a valid patch target: the repair wraps the original lookup "
                "call, keeps its return value, and bounds the returned "
                "request-owned string in place at the controller-proven "
                "capacity, so every later copy already sees a safe value")
        else:
            inference = (
                "no source-lookup boundary hypothesis is established; "
                "evaluate and guard the selected buffer-copy sink site(s) "
                "directly with bounded length and NULL checks")
        return {
            "schema": "repair-shared-constraints-v1",
            "hypotheses": hypotheses,
            "controller_inference": inference,
            "unprobed_crash_function_sinks": unprobed_sinks,
            "notice": (
                "These are runtime-shared constraints, not instructions from "
                "the firmware or the model"),
        }

    @staticmethod
    def _source_boundary_function_key(function: Any) -> tuple[int, int] | None:
        if not isinstance(function, dict):
            return None
        start, end = function.get("start"), function.get("end")
        if type(start) is not int or type(end) is not int or not start < end:
            return None
        return start, end

    def _source_boundary_crash_functions(self) -> dict[tuple[int, int], dict]:
        """Recover functions actually evidenced by the observed fault path."""
        try:
            requests = self._crash_distinctive_requests(self.reproduction)
            fault = self.fault_summary()
            if fault.get("outcome") != "fatal_exit":
                return {}
            diagnostics = self._diagnostic_access()
            crash_contexts = self._with_runtime_crash_context(
                self._visible_crash_contexts(diagnostics), fault)
            coverage = self._apply_marker_coverage(self._marker_handler_coverage(
                    fault, self.reproduction, None,
                    [
                        {"query": copy.deepcopy(entry.get("query")),
                         "answer": copy.deepcopy(entry.get("answer"))}
                        for entry in self.ledger_for_target().entries
                        if isinstance(entry, dict)
                        and isinstance(entry.get("query"), dict)
                        and isinstance(entry.get("answer"), dict)
                    ],
                    crash_contexts=crash_contexts))
        except (RepairError, AttributeError, OSError):
            return {}
        route = coverage.get("crash_route")
        if not isinstance(route, dict):
            return {}
        result: dict[tuple[int, int], dict] = {}
        for function in route.get("recovered_functions", []):
            if not isinstance(function, dict):
                continue
            key = self._source_boundary_function_key(function)
            if key is not None:
                result[key] = function
        return result

    def _unprobed_crash_function_sinks(self) -> list[dict]:
        """Redirectable fatal sinks in the crash function ahead of the fault PC.

        DIR-1960 overflows in ``sprintf(buf, "%s ", a2)`` two instructions
        before the observed PC; the model registered it, but the shared
        constraint table still declared the *lookup* the only actionable
        site because the retired downstream copies belonged to other
        functions.  Such a sink is a distinct, untested hypothesis and must
        be visible as one so the "lookup only" inference stays truthful.
        """
        try:
            fault = self.fault_summary()
            diagnostics = self._diagnostic_access()
            crash_contexts = self._with_runtime_crash_context(
                self._visible_crash_contexts(diagnostics), fault)
            coverage = self._apply_marker_coverage(self._marker_handler_coverage(
                    fault, self.reproduction, None,
                    [
                        {"query": copy.deepcopy(entry.get("query")),
                         "answer": copy.deepcopy(entry.get("answer"))}
                        for entry in self.ledger_for_target().entries
                        if isinstance(entry, dict)
                        and isinstance(entry.get("query"), dict)
                        and isinstance(entry.get("answer"), dict)
                    ],
                    crash_contexts=crash_contexts))
        except (RepairError, AttributeError, OSError):
            return []
        route = coverage.get("crash_route")
        if not isinstance(route, dict):
            return []
        if not self._source_boundary_crash_functions():
            return []
        tried = (
            self._runtime_retired_sites | self._runtime_probe_only_sites
            | self._runtime_not_observed_sites
            | set(self._runtime_site_failures))
        sinks = []
        for item in route.get("patch_site_capability_index", []):
            if not (isinstance(item, dict) and item.get("precedes_fault_pc")):
                continue
            site = self._query_address(item.get("site"))
            if site is None or site in tried:
                continue
            sinks.append({
                "site": site,
                "site_hex": f"0x{site:08x}",
                "callee": item.get("callee"),
                "sequence": item.get("sequence"),
                "function_hex": item.get("function_hex"),
            })
        return sinks

    def _registered_lookup_candidates(self, source_field: str) -> list[dict]:
        """Source-boundary candidates derived from registered lookup sites.

        Only sites the model already registered are used: registration proved
        the exact ELF bytes, the redirectable call shape and the containing
        function.  Capacity and cut dominance remain unproven and still need
        the controller probe; this list only gives the probe something to run.
        """
        try:
            entries = self.ledger_for_target().entries
        except (RepairError, AttributeError, OSError):
            return []
        crash_functions = self._source_boundary_crash_functions()
        candidates: list[dict] = []
        seen_sites: set[int] = set()
        for entry in reversed(entries):
            if (not isinstance(entry, dict)
                    or entry.get("kind") != "model_code_site"
                    or self._query_address(entry.get("site")) is None):
                continue
            # A semantically rejected registration still identifies the exact
            # lookup the model found; the rejection is a judgement about the
            # repair layer, not about the site's existence.  The controller
            # probe exists to supply the capacity evidence the model said it
            # was missing, so rejected sites remain probe candidates.  Sites
            # the runtime proved unreachable are excluded below.
            site = int(entry["site"])
            # Exclude only sites the RUNTIME proved unusable.  A semantic
            # rejection is the model's judgement that the layer cannot be
            # repaired without capacity evidence; the probe exists to supply
            # exactly that evidence, so those sites stay eligible here.
            if (site in seen_sites
                    or site in self._runtime_not_observed_sites
                    or site in self._runtime_probe_only_sites
                    or site in self._runtime_retired_sites):
                continue
            function = entry.get("function")
            function_key = self._source_boundary_function_key(function)
            route_binding = (
                "recovered_crash_route"
                if crash_functions and function_key in crash_functions
                else "confirmed_source_lookup_without_recovered_route")
            try:
                with self.architecture_backend.analyze_elf(
                        self.baseline_bytes) as analysis:
                    span = analysis.indirect_call_at(site)
            except (OSError, ValueError) as exc:
                self.report.setdefault("warnings", []).append({
                    "stage": "source-boundary-candidates",
                    "site_hex": f"0x{site:08x}",
                    "outcome": "site_contract_not_recovered",
                    "error": str(exc)[:500],
                })
                continue
            if ((span.get("position_independent")
                    and span.get("sequence") != "direct_bl")
                    or span.get("sequence") not in {
                        "direct_jal", "direct_bl", "split_t9_jalr",
                        "canonical_16_byte"}):
                continue
            callee = entry.get("callee") or span.get("callee")
            if isinstance(callee, str) and (
                    callee in {
                        "strcpy", "strcat", "sprintf", "memcpy", "strncpy",
                        "snprintf", "vsprintf", "gets", "strdup"}
                    or callee.lower() in NON_VALUE_LOOKUP_CALLEES):
                # A copy sink registration or non-value test/set call is not a
                # source value lookup; keep them out of boundary probes.
                continue
            seen_sites.add(site)
            candidates.append({
                "site": site,
                "site_hex": f"0x{site:08x}",
                "callee": callee,
                "function": function,
                "argument_index": -1,
                "source_field": source_field,
                "source_evidence": entry.get("id"),
                "return_value": True,
                "origin_class": "input_lookup",
                "route_binding": route_binding,
                "route_connection_count": 0,
                "expected_hex": (entry.get("bytes_hex")
                                 or span.get("bytes_hex", "")).lower(),
                "sequence": span.get("sequence"),
                "registered_site_fallback": True,
            })
        candidates.reverse()
        return candidates

    def _source_boundary_candidates(self) -> list[dict]:
        """Extract controller-probable source boundaries on the fault route.

        This is a candidate extraction rule, not patch-site authority.  It only
        reuses a request-source dataflow answer already present in the ledger,
        and every resulting site still needs exact ELF bytes, capacity, runtime
        cut dominance, and normal-control evidence before a repair plan exists.
        """
        source_field = self._confirmed_request_source_field()
        if source_field is None:
            # No confirmed field name: the dataflow-driven path cannot run,
            # but registered lookup sites still identify exact boundaries
            # the controller can probe (the field name is advisory there).
            return self._registered_lookup_candidates("unknown")
        ledger = self.ledger_for_target()
        records: list[dict] = []
        for entry in reversed(ledger.entries):
            if (not isinstance(entry, dict)
                    or entry.get("kind") not in {"model_query", "controller_query"}
                    or entry.get("target_kind") not in {None, "baseline"}
                    or entry.get("target_sha256") not in {None, ledger.target_sha}
                    or entry.get("status") not in {None, "answered"}
                    or not isinstance(entry.get("query"), dict)
                    or entry["query"].get("op") != "request_source_dataflow"
                    or entry["query"].get("field") != source_field
                    or not isinstance(entry.get("answer"), dict)):
                continue
            records.append(entry)
        records.reverse()
        crash_functions = self._source_boundary_crash_functions()
        candidates: list[dict] = []
        seen_sites: set[int] = set()
        seen_functions: set[tuple[int, int] | None] = set()
        for record in records:
            answer = record["answer"]
            if answer.get("decision") != "direct_source_available":
                continue
            if not answer.get("input_lookups"):
                continue
            consumers = (
                answer.get("candidate_source_normalizers")
                if isinstance(answer.get("candidate_source_normalizers"), list)
                else [item for item in answer.get(
                    "direct_source_consumers", []) if isinstance(item, dict)])
            function_connections = {
                self._source_boundary_function_key(item.get("function")): 0
                for item in consumers
                if isinstance(item, dict)
            }
            lookups_by_site = {
                self._query_address(item.get("site")): item
                for item in answer.get("input_lookups", [])
                if isinstance(item, dict)
                and self._query_address(item.get("site")) is not None
            }
            for item in consumers:
                if not isinstance(item, dict):
                    continue
                key = self._source_boundary_function_key(item.get("function"))
                if key is not None:
                    function_connections[key] += 1
            for consumer in consumers:
                if not isinstance(consumer, dict):
                    continue
                site = self._query_address(consumer.get("site"))
                if site is None or site in seen_sites:
                    continue
                if consumer.get("redirectable") is False:
                    continue
                origin = consumer.get("origin_class", "direct")
                if origin not in {"direct", "input_lookup"}:
                    continue
                argument_index = consumer.get("argument_index")
                function = consumer.get("function")
                function_key = self._source_boundary_function_key(function)
                if origin == "input_lookup":
                    argument_index = 0
                    lookup = lookups_by_site.get(site)
                    if lookup is not None and function_key is None:
                        function = lookup.get("function")
                        function_key = self._source_boundary_function_key(
                            function)
                    if lookup is not None:
                        function = lookup.get("function") or function
                    lookup_callee = (
                        consumer.get("callee")
                        or (lookup.get("callee") if lookup is not None else None)
                    )
                    if (isinstance(lookup_callee, str)
                            and lookup_callee.lower() in NON_VALUE_LOOKUP_CALLEES):
                        continue
                elif type(argument_index) is not int \
                        or not 0 <= argument_index <= 3:
                    continue
                route_binding = None
                if crash_functions:
                    if origin == "input_lookup":
                        route_binding = (
                            "recovered_crash_route"
                            if function_key in crash_functions
                            else "confirmed_source_lookup_without_recovered_route")
                    elif function_key not in crash_functions:
                        continue
                    else:
                        route_binding = "recovered_crash_route"
                elif origin != "input_lookup":
                    # Without a recovered crash route, direct consumers remain
                    # excluded.  Otherwise the old lowest-address consumer bug
                    # returns and unrelated handlers win over the true source.
                    continue
                else:
                    route_binding = (
                        "confirmed_source_lookup_without_recovered_route")
                if function_key in seen_functions:
                    continue
                try:
                    with self.architecture_backend.analyze_elf(
                            self.baseline_bytes) as analysis:
                        span = analysis.indirect_call_at(site)
                except (OSError, ValueError) as exc:
                    self.report.setdefault("warnings", []).append({
                        "stage": "source-boundary-candidates",
                        "site_hex": f"0x{site:08x}",
                        "outcome": "site_contract_not_recovered",
                        "error": str(exc)[:500],
                    })
                    continue
                if ((span.get("position_independent")
                        and span.get("sequence") != "direct_bl")
                        or span.get("sequence") not in {
                            "direct_jal", "direct_bl", "split_t9_jalr",
                            "canonical_16_byte"}):
                    continue
                resolved_callee = consumer.get("callee") or span.get("callee")
                if (origin == "input_lookup"
                        and isinstance(resolved_callee, str)
                        and resolved_callee.lower() in NON_VALUE_LOOKUP_CALLEES):
                    continue
                seen_sites.add(site)
                seen_functions.add(function_key)
                candidates.append({
                    "site": site,
                    "site_hex": f"0x{site:08x}",
                    "callee": consumer.get("callee") or span.get("callee"),
                    "function": function,
                    "argument_index": argument_index,
                    "source_field": source_field,
                    "source_evidence": record.get("id"),
                    "return_value": origin == "input_lookup",
                    "origin_class": origin,
                    "route_binding": route_binding,
                    "route_connection_count": function_connections.get(
                        function_key, 0),
                    "expected_hex": span.get("bytes_hex", "").lower(),
                    "sequence": span.get("sequence"),
                })
        if not candidates:
            # The dataflow-driven path needs a model-issued
            # ``request_source_dataflow`` query.  A model that found the
            # lookup through ``function_calls`` + ``call_arguments`` and
            # registered it never produced that record, so the controller
            # had no candidate to probe and the model rejected every site
            # for an "inconclusive" probe it could never obtain
            # (DIR-1960 CVE-2022-31414).  Fall back to the registered sites
            # themselves: registration already proved the exact ELF bytes
            # and the redirectable call shape.
            candidates = self._registered_lookup_candidates(source_field)
        return sorted(
            candidates,
            key=lambda item: (
                item.get("origin_class") != "input_lookup",
                # A lookup inside the recovered crash route dominates one in
                # an unrelated CGI alias; never let alphabetical ordering of
                # the binding label decide which lookup the model is sent to.
                # Only compare bindings within the same origin class: a
                # confirmed lookup outside the route still outranks a direct
                # consumer inside it (test_source_boundary_candidates_...).
                (item.get("route_binding") != "recovered_crash_route"
                 if item.get("origin_class") == "input_lookup" else False),
                # Direct HTTP-input lookup calls observe per-request parameters
                # directly and outrank NVRAM reads of persisted configuration.
                (str(item.get("callee") or "").lower()
                 in {"nvram_get", "nvram_bufget", "nvram_safe_get"}
                 if item.get("origin_class") == "input_lookup" else False),
                -int(item.get("route_connection_count", 0)),
                str(item.get("route_binding", "")),
                item["site"]))

    @staticmethod
    def _source_boundary_diagnostic_edit(candidate: dict,
                                         max_offset: int) -> dict:
        origin_class = str(candidate.get("origin_class", "direct"))
        if origin_class == "input_lookup":
            return {
                "site": int(candidate["site"]),
                "expected_hex": str(candidate["expected_hex"]).lower(),
                "evidence": [candidate["source_evidence"]],
                "mode": "wrapper",
                "contract": {
                    "abi": "MIPS o32 input lookup return value",
                    "bounds": (
                        "one NUL at the lookup-returned request-owned pointer "
                        f"offset {max_offset - 1}; diagnostic probe only"
                    ),
                    "preserve": (
                        "call the original input lookup and return its result"
                    ),
                    "invalid": (
                        "truncate an overlong lookup-returned source prefix"
                    ),
                },
                "effect": {
                    "kind": "return_normalization",
                    "max_offset": int(max_offset),
                    "termination": 0,
                    "fallback": "return_original",
                    "evidence": [candidate["source_evidence"]],
                },
            }
        argument_index = int(candidate["argument_index"])
        return {
            "site": int(candidate["site"]),
            "expected_hex": str(candidate["expected_hex"]).lower(),
            "evidence": [candidate["source_evidence"]],
            "mode": "wrapper",
            "contract": {
                "abi": "MIPS o32 direct request-source consumer",
                "bounds": (
                    f"one NUL at request-owned $a{argument_index} offset "
                    f"{max_offset - 1}; diagnostic probe only"
                ),
                "preserve": "call the original source consumer",
                "invalid": "truncate an overlong request-owned source prefix",
            },
            "effect": {
                "kind": "bounded_normalization",
                "argument": argument_index,
                "max_offset": int(max_offset),
                "termination": 0,
                "fallback": "call_original",
                "evidence": [candidate["source_evidence"]],
            },
        }

    def _source_boundary_candidate_exhausted(self, candidate: dict) -> bool:
        site = int(candidate["site"])
        if site not in self._source_boundary_attempted_sites:
            return False
        state = self._source_boundary_probe_state.get(f"0x{site:08x}", {})
        if state.get("outcome") != "capacity_probe_failed":
            return True
        if state.get("reason") in {
                "probe_gate_not_reached",
                "trigger_observation_missing",
                "normal_observation_missing"}:
            return True
        # A missing controller observation is infrastructure failure, not a
        # source-boundary fact. Permit one controlled retry at the same site.
        return self._source_boundary_controller_failures.get(site, 0) >= 2

    def _source_boundary_capacity(self, candidate: dict,
                                  directory: Path) -> dict | None:
        ledger = self.ledger_for_target()
        argument_index = int(candidate["argument_index"])
        existing = next((
            entry for entry in reversed(ledger.entries)
            if isinstance(entry, dict)
            and entry.get("kind") == "runtime_capacity_observation"
            and self._query_address(entry.get("site")) == int(candidate["site"])
            and entry.get("argument_index") == (
                -1 if candidate.get("origin_class") == "input_lookup"
                else argument_index)
            and entry.get("observation") == (
                "callee_return_value"
                if candidate.get("origin_class") == "input_lookup"
                else "call_argument")
            and isinstance(entry.get("decision"), dict)
            and entry["decision"].get("status") == "established"
        ), None)
        if existing is not None:
            return existing
        return self._runtime_capacity_probe(
            self._source_boundary_diagnostic_edit(
                candidate, INPLACE_NORMALIZATION_MAX_BOUND),
            -1 if candidate.get("origin_class") == "input_lookup"
            else argument_index, directory,
            source_field=candidate.get("source_field"))

    def _probe_source_boundary(self, candidate: dict,
                               directory: Path) -> dict:
        """Test one direct source consumer with a controller normalization."""
        if self.control is None:
            raise RepairError("preparation_failed", "No live firmware session")
        if self.fault_summary().get("outcome") != "fatal_exit":
            return {"status": "not_applicable", "candidate": candidate}
        site = int(candidate["site"])
        key = f"0x{site:08x}"
        if self._source_boundary_candidate_exhausted(candidate):
            return {
                "status": "already_observed",
                "site": site,
                "site_hex": key,
                "state": self._source_boundary_probe_state.get(key, {}),
            }
        self._source_boundary_attempted_sites.add(site)
        directory.mkdir(parents=True, exist_ok=True)
        try:
            capacity = self._source_boundary_capacity(
                candidate, directory / "capacity")
        except RepairError as exc:
            retries = self._source_boundary_controller_failures.get(site, 0) + 1
            self._source_boundary_controller_failures[site] = retries
            state = {
                "status": "inconclusive",
                "outcome": "capacity_probe_failed",
                "reason": "probe_build_failed",
                "site": site,
                "site_hex": key,
                "claim_kind": "controller_diagnostic_failure",
                "affects_site_fact": False,
                "controller_retry_used": retries - 1,
                "error": self._sanitize_feedback_text(str(exc)),
            }
            self._source_boundary_probe_state[key] = state
            save_json(directory / "capacity" / "capacity.json", {
                "decision": {
                    "status": "not_established",
                    "reason": "probe_build_failed",
                    "claim_kind": "controller_diagnostic_failure",
                    "affects_site_fact": False,
                },
                "build_error": self._sanitize_feedback_text(str(exc)),
            })
            evidence_id = self.ledger_for_target().add(
                "source_boundary_probe", copy.deepcopy(state))
            self._record_repair_strategy_event(
                event_id=f"source-capacity-{site:08x}-{retries}",
                strategy="input-boundary-normalizer",
                outcome="controller_probe_failed",
                site=site, evidence=[evidence_id],
            )
            return {**state, "id": evidence_id}
        if not isinstance(capacity, dict):
            state = {
                "status": "inconclusive",
                "reason": "capacity_infrastructure_failed",
                "site": site,
                "site_hex": key,
            }
            self._source_boundary_probe_state[key] = state
            return state
        static_inventory_evidence = None
        static_inventory = None
        if ((self.plan or {}).get("protocol")
                == HTTP_ASCII_HNAP_SOAPACTION_PORT80):
            static_inventory = self._static_hnap_action_inventory(
                self.baseline_bytes.read_bytes())
            static_inventory_evidence = self.ledger_for_target().add(
                "static_action_inventory", {
                    **static_inventory,
                    "claim_kind": "controller_static_inventory",
                    "affects_site_fact": False,
                })
            capacity["static_action_inventory"] = static_inventory
            capacity["static_inventory_evidence"] = static_inventory_evidence
        save_json(directory / "capacity.json", capacity)
        decision = capacity.get("decision") if isinstance(
            capacity.get("decision"), dict) else {}
        safe_max = decision.get("safe_max_offset")
        if decision.get("status") != "established" or safe_max not in range(
                1, INPLACE_NORMALIZATION_MAX_BOUND + 1):
            infrastructure_reasons = {
                "probe_observation_missing", "probe_marker_missing",
                "probe_marker_empty", "probe_record_parse_failed",
                "probe_full_prefix_missing", "normal_observation_missing",
                "trigger_observation_missing",
                "trigger_delivery_failed",
                "trigger_fault_observation_uncertain",
                "trigger_fault_not_observed",
                "probe_gate_not_reached", "probe_observer_incomplete",
                "probe_build_failed",
            }
            if decision.get("reason") in infrastructure_reasons:
                retries = self._source_boundary_controller_failures.get(site, 0) + 1
                self._source_boundary_controller_failures[site] = retries
                state = {
                    "status": "inconclusive",
                    "outcome": "capacity_probe_failed",
                    "reason": decision.get("reason"),
                    "site": site,
                    "site_hex": key,
                    "capacity_evidence": capacity.get("id"),
                    "source_evidence": candidate["source_evidence"],
                    "candidate_sha256": None,
                    "baseline_restored": True,
                    "controller_retry_used": retries - 1,
                    "controller_retry_allowed": (
                        retries < 2 and decision.get("reason") not in {
                            "probe_gate_not_reached",
                            "trigger_observation_missing",
                            "normal_observation_missing"}),
                    "retry_directory": str(directory),
                }
                evidence_id = self.ledger_for_target().add(
                    "source_boundary_probe", {
                        **state,
                        "claim_kind": "controller_diagnostic_failure",
                        "affects_site_fact": False,
                    })
                self._source_boundary_probe_state[key] = {
                    **state, "id": evidence_id}
                self._record_repair_strategy_event(
                    event_id=f"source-capacity-{site:08x}",
                    strategy="input-boundary-normalizer",
                    outcome="controller_probe_failed", site=site,
                    reason=str(state["reason"])[:300],
                    evidence=[evidence_id],
                )
                return {**state, "id": evidence_id}
            if decision.get("reason") == "source_content_mismatch":
                state = {
                    "status": "inconclusive",
                    "outcome": "source_observation_conflict",
                    "reason": "source_content_mismatch",
                    "site": site,
                    "site_hex": key,
                    "capacity_evidence": capacity.get("id"),
                    "source_evidence": candidate["source_evidence"],
                    "candidate_sha256": None,
                    "baseline_restored": True,
                }
                evidence_id = self.ledger_for_target().add(
                    "source_boundary_probe", {
                        **state,
                        "claim_kind": "source_observation_conflict",
                        "affects_site_fact": False,
                    })
                self._source_boundary_probe_state[key] = {
                    **state, "id": evidence_id}
                self._record_repair_strategy_event(
                    event_id=f"source-capacity-{site:08x}",
                    strategy="input-boundary-normalizer",
                    outcome="source_observation_conflict", site=site,
                    reason="observed bytes do not match the request field",
                    evidence=[evidence_id],
                )
                return {**state, "id": evidence_id}
            state = {
                "status": "completed",
                "outcome": "capacity_not_established",
                "reason": decision.get("reason", "capacity_not_established"),
                "site": site,
                "site_hex": key,
                "capacity_evidence": capacity.get("id"),
                "static_inventory_evidence": capacity.get(
                    "static_inventory_evidence"),
                "source_evidence": candidate["source_evidence"],
                "candidate_sha256": None,
                "baseline_restored": True,
            }
            evidence_id = self.ledger_for_target().add(
                "source_boundary_probe", {
                    **state,
                    "claim_kind": "controller_source_boundary_diagnostic",
                    "affects_site_fact": True,
                })
            self._source_boundary_probe_state[key] = {
                **state, "id": evidence_id}
            self._record_repair_strategy_event(
                event_id=f"source-capacity-{site:08x}",
                strategy="input-boundary-normalizer",
                outcome="property_blocked", site=site,
                reason=str(state["reason"])[:300],
                evidence=[evidence_id],
                missing_evidence=["runtime capacity oracle"],
            )
            return {**state, "id": evidence_id}

        static_inventory = capacity.get("static_action_inventory")
        if (self.plan.get("protocol")
                == HTTP_ASCII_HNAP_SOAPACTION_PORT80):
            static_count = (
                static_inventory.get("action_count")
                if isinstance(static_inventory, dict) else 0)
            static_max = (
                static_inventory.get("max_action_length")
                if isinstance(static_inventory, dict) else 0)
            if type(static_count) is not int or static_count < 1 \
                    or type(static_max) is not int \
                    or static_max + 1 > int(safe_max):
                state = {
                    "status": "completed",
                    "outcome": "capacity_not_established",
                    "reason": (
                        "static_action_exceeds_runtime_boundary"
                        if isinstance(static_inventory, dict)
                        and static_count >= 1
                        and type(static_max) is int
                        and static_max + 1 > int(safe_max)
                        else "static_action_inventory_missing"),
                    "site": site,
                    "site_hex": key,
                    "capacity_evidence": capacity.get("id"),
                    "source_evidence": candidate["source_evidence"],
                    "candidate_sha256": None,
                    "baseline_restored": True,
                    "static_action_inventory": static_inventory,
                }
                evidence_id = self.ledger_for_target().add(
                    "source_boundary_probe", {
                        **state,
                        "claim_kind": "controller_source_boundary_diagnostic",
                        "affects_site_fact": True,
                    })
                self._source_boundary_probe_state[key] = {
                    **state, "id": evidence_id}
                self._record_repair_strategy_event(
                    event_id=f"source-capacity-static-{site:08x}",
                    strategy="input-boundary-normalizer",
                    outcome="property_blocked", site=site,
                    reason=str(state["reason"])[:300],
                    evidence=list(dict.fromkeys([
                        evidence_id, capacity.get("id"),
                        capacity.get("static_inventory_evidence")])),
                    missing_evidence=["safe_static_action_boundary"],
                )
                return {**state, "id": evidence_id}

        edit = self._source_boundary_diagnostic_edit(candidate, int(safe_max))
        proposal = {"edits": [edit], "diagnostic": True}
        save_json(directory / "proposal.json", proposal)
        built = self._loop_attr("build_candidate", build_candidate)(
            self.baseline_bytes, proposal["edits"], directory / "build",
            deadline=self.deadline)
        save_json(directory / "patch-record.json", built["record"])
        audit_path = directory / "probe-audit.jsonl"
        mutation_attempted = False
        primary_error: Exception | None = None
        state = {}
        try:
            mutation_attempted = True
            self._deploy_verified_target(
                built["candidate"], built["record"]["candidate_sha256"],
                phase="deploy_source_boundary_probe", layer="source-boundary",
                audit_path=audit_path)
            execution, _ = self._execute_patch_probe_plan(
                directory / "replay", control_only=False)
            save_json(directory / "replay.json", execution)
            observation = self._fatal_exit_probe_observation(
                execution, self._runtime_sink_probe_scenario())
            state = {
                "status": observation.get("status", "inconclusive"),
                "outcome": observation.get("dominance"),
                "reason": observation.get("failure_kind"),
                "site": site,
                "site_hex": key,
                "source_field": candidate["source_field"],
                "callee": candidate.get("callee"),
                **({
                    "origin_class": "input_lookup",
                    "return_value": True,
                } if candidate.get("origin_class") == "input_lookup" else {
                    "argument_index": int(candidate["argument_index"]),
                }),
                "max_offset": int(safe_max),
                "capacity_boundary_basis": (
                    "runtime_normal_termination_and_baseline_static_action_inventory"
                    if self.plan.get("protocol")
                    == HTTP_ASCII_HNAP_SOAPACTION_PORT80 else "runtime_probe"),
                "normal_runtime_samples": decision.get("normal_samples"),
                "static_action_inventory": capacity.get(
                    "static_action_inventory"),
                "normal_control_ok": bool(
                    observation.get("status") == "completed"
                    and observation.get("failure_kind") is None),
                "fault_absent": bool(
                    observation.get("status") == "completed"
                    and observation.get("dominance") == "dominating"),
                "capacity_evidence": capacity.get("id"),
                "static_inventory_evidence": capacity.get(
                    "static_inventory_evidence"),
                "source_evidence": candidate["source_evidence"],
                "candidate_sha256": built["record"]["candidate_sha256"],
                "failed_steps": observation.get("failed_steps", []),
            }
            if state["status"] != "completed":
                state["outcome"] = None
        except Exception as exc:  # Rollback receives any primary error, which still propagates.
            primary_error = exc
            raise
        finally:
            self._restore_baseline_preserving_primary(
                audit_path, primary_error)
            state["baseline_restored"] = True

        evidence_id = self.ledger_for_target().add(
            "source_boundary_probe", {
                **state,
                "claim_kind": "controller_source_boundary_diagnostic",
                "affects_site_fact": True,
                "probe_lineage": {
                    "baseline_sha256": sha(self.baseline_bytes),
                    "candidate_sha256": built["record"]["candidate_sha256"],
                    "software_version": __version__,
                    "runtime_identity": self._probe_runtime_identity(),
                },
            })
        state["id"] = evidence_id
        self._source_boundary_probe_state[key] = state
        outcome = (
            "runtime_miss" if state.get("reason") in {
                "scenario_did_not_reach_trigger", "normal_terminated_prefix_missing"}
            else "runtime_contradicted"
            if state.get("outcome") == "path_relevant_non_dominating"
            else "controller_probe_failed"
            if state.get("status") == "inconclusive" else "evidence_added")
        self._record_repair_strategy_event(
            event_id=f"source-probe-{site:08x}",
            strategy="input-boundary-normalizer", outcome=outcome,
            site=site, reason=str(state.get("reason") or state.get("outcome")),
            evidence=list(dict.fromkeys([
                evidence_id, capacity.get("id"),
                candidate["source_evidence"],
                *([capacity["static_inventory_evidence"]]
                  if capacity.get("static_inventory_evidence") else []),
            ])),
            missing_primitives=(
                ["safe_source_boundary_or_dominating_template"]
                if state.get("outcome") == "path_relevant_non_dominating"
                else []),
        )
        return state

    def _authorize_input_boundary_if_proven(
            self, candidate: dict, probe: dict,
            directory: Path) -> dict | None:
        """Promote a proven diagnostic cut into a controller repair plan."""
        documents = input_boundary_documents(
            candidate, probe,
            require_inventory=(self.plan or {}).get("protocol") == HTTP_ASCII_HNAP_SOAPACTION_PORT80,
            max_bound=INPLACE_NORMALIZATION_MAX_BOUND,
            target_sha=lambda: self.ledger_for_target().target_sha,
            validate_plan=validate_repair_plan, compile_intent=compile_input_boundary_normalizer)
        if documents is None:
            return None
        authorization = documents["authorization"]
        intent = documents["intent"]
        directory.mkdir(parents=True, exist_ok=True)
        save_json(directory / "plan.json", documents["plan"])
        save_json(directory / "property-report.json", documents["property_report"])
        save_json(directory / "authorization.json", authorization)
        save_json(directory / "controller-intent.json", intent)
        anchor_evidence = self._register_controller_source_anchor(
            candidate, authorization["source_evidence"], authorization["capacity_evidence"],
            authorization["dominance_evidence"])
        extra_evidence = []
        if "static_inventory_evidence" in authorization:
            extra_evidence.append(authorization["static_inventory_evidence"])
        extra_evidence.append(anchor_evidence)
        for entry in (intent["edit"], intent["edit"]["effect"]):
            entry["evidence"] = list(dict.fromkeys([*entry.get("evidence", []), *extra_evidence]))
        authorization["controller_anchor_evidence"] = anchor_evidence
        save_json(directory / "controller-intent.json", intent)
        save_json(directory / "authorization.json", authorization)
        self._controller_repair_plans_by_site[authorization["site"]] = documents
        self._semantically_rejected_sites.discard(authorization["site"])
        return authorization

    def _register_controller_source_anchor(
            self, candidate: dict, source_evidence: str,
            capacity_evidence: str, dominance_evidence: str) -> str:
        site = int(candidate["site"])
        with self.architecture_backend.analyze_elf(self.baseline_bytes) as analysis:
            evidence_id = register_controller_code_site(
                self.ledger_for_target(), analysis, site,
                source_evidence=source_evidence,
                capacity_evidence=capacity_evidence,
                dominance_evidence=dominance_evidence,
                source_field=str(candidate["source_field"]),
                argument_index=(
                    None if candidate.get("origin_class") == "input_lookup"
                    else int(candidate["argument_index"])),
                origin_class=str(candidate.get("origin_class", "direct")))
        anchor = self.ledger_for_target().get(evidence_id)
        if anchor is None or anchor.get("bytes_hex", "").lower() != (
                candidate["expected_hex"].lower()):
            raise RepairError(
                "integrity_failed",
                "Source boundary plan bytes changed before anchor registration")
        return evidence_id

    def _controller_transaction_replay(self, components: list[dict],
                                       directory: Path) -> dict | None:
        """Replay a candidate combination before authorizing multi-site edits."""
        if self.control is None:
            return None
        if len(components) < 2:
            return None
        directory.mkdir(parents=True, exist_ok=True)
        try:
            draft = self._draft_multi_site_transaction(
                components, "pending", directory)
        except (RepairError, TypeError, ValueError) as exc:
            save_json(directory / "compile-failed.json", {
                "error": str(exc)[:1000]})
            return None
        if draft is None:
            return None
        record = copy.deepcopy(draft)
        record["draft_only"] = True
        if record is None:
            return None
        proposal = record["proposal"]
        built = self._loop_attr("build_candidate", build_candidate)(
            self.baseline_bytes, proposal["edits"],
            directory / "build", deadline=self.deadline)
        audit_path = directory / "probe-audit.jsonl"
        mutation_attempted = False
        primary_error: Exception | None = None
        try:
            mutation_attempted = True
            self._deploy_verified_target(
                built["candidate"], built["record"]["candidate_sha256"],
                phase="deploy_multi_site_transaction",
                layer="transaction_replay", audit_path=audit_path)
            execution, _ = self._execute_patch_probe_plan(
                directory / "replay", control_only=False)
            save_json(directory / "replay.json", execution)
            observation = self._fatal_exit_probe_observation(
                execution, self._runtime_sink_probe_scenario())
            state = {
                "status": observation.get("status"),
                "normal_behavior": (
                    "preserved" if observation.get("status") == "completed"
                    and observation.get("failure_kind") is None else None),
                "fault_absent": bool(
                    observation.get("dominance") == "dominating"),
                "failure_kind": observation.get("failure_kind"),
                "failed_steps": observation.get("failed_steps", []),
            }
        except Exception as exc:  # Preserve the error for rollback diagnostics and the caller.
            primary_error = exc
            raise
        finally:
            self._restore_baseline_preserving_primary(
                audit_path, primary_error)
        evidence_id = self.ledger_for_target().add(
            "controller_transaction_replay", {
                **state,
                "action_sites": record["action_sites"],
                "candidate_sha256": built["record"]["candidate_sha256"],
                "probe_lineage": {
                    "baseline_sha256": sha(self.baseline_bytes),
                    "candidate_sha256": built["record"]["candidate_sha256"],
                    "software_version": __version__,
                    "runtime_identity": self._probe_runtime_identity(),
                },
                "claim_kind": "controller_transaction_diagnostic",
                "affects_site_fact": True,
            })
        if state["status"] != "completed" or (
                state["normal_behavior"] != "preserved"
                or not state["fault_absent"]):
            self._record_repair_strategy_event(
                event_id="multi-site-replay-contradicted",
                strategy="multi-site-transaction",
                outcome="runtime_contradicted",
                site=record["action_sites"][0],
                reason=state.get("failure_kind") or "transaction_not_dominating",
                evidence=[evidence_id],
                missing_primitives=[
                    "minimal multi-site observed-path cover"],
            )
            return None
        return {"status": "completed", "evidence": evidence_id}

    @staticmethod
    def _minimal_transaction_covers(
            effects: dict[int, set[str]], *,
            required_paths: set[str],
            max_actions: int) -> list[tuple[int, ...]]:
        """Return deterministic minimal site sets covering observed paths."""
        return minimal_transaction_covers(
            effects, required_paths=required_paths, max_actions=max_actions)

    def _authorize_multi_site_transaction(
            self, components: list[dict], replay_evidence: str,
            directory: Path) -> dict | None:
        """Build a controller transaction only after a combined replay proof."""
        if len(components) < 2:
            return None
        max_actions = max(2, min(4, int(self.cfg["repair"].get(
            "firmware_multi_site_max_actions", 4))))
        cover = select_transaction_cover(
            components, max_actions, parse_site=self._query_address,
            find_covers=self._minimal_transaction_covers)
        if cover is None:
            return None
        actions = authorized_transaction_actions(cover.components, replay_evidence)
        if actions is None:
            return None
        plan = cover.plan(
            self.ledger_for_target().target_sha, actions, replay_evidence,
            rationale=(
                "No selected component dominated the observed fault alone, "
                "but one controller-built candidate covered every observed "
                "trigger path and preserved normal controls."))
        clean_plan = validate_repair_plan(plan)
        transaction_report = cover.property_report(replay_evidence)
        reports = cover.component_reports() + [transaction_report]
        if replay_evidence == "pending":
            raise RepairError(
                "integrity_failed",
                "A pending replay cannot authorize a multi-site transaction")
        transaction = self._compile_multi_site_transaction(
            clean_plan, reports, cover.components, replay_evidence)
        clean_plan["transaction_id"] = transaction["transaction_id"]
        directory.mkdir(parents=True, exist_ok=True)
        save_json(directory / "plan.json", clean_plan)
        save_json(directory / "transaction-property-report.json",
                  transaction_report)
        save_json(directory / "transaction.json", transaction)
        record = cover.record(clean_plan, transaction)
        self._controller_transaction_plans.append(record)
        return record

    def _compile_multi_site_transaction(
            self, clean_plan: dict, reports: list[dict],
            selected_properties: list[dict], replay_evidence: str) -> dict:
        return compile_multi_site_transaction(
            clean_plan, reports,
            expected_hex_by_site={
                item["site"]: item["expected_hex"]
                for item in selected_properties},
            evidence_by_site={
                item["site"]: [
                    item["source_evidence"], replay_evidence,
                    item["capacity_evidence"]]
                for item in selected_properties},
            parameters_by_site={
                item["site"]: {
                    "argument_index": item["argument_index"],
                    "max_offset": item["max_offset"],
                    "capacity_evidence": item["capacity_evidence"]}
                for item in selected_properties},
        )

    def _draft_multi_site_transaction(
            self, components: list[dict], replay_evidence: str,
            directory: Path) -> dict | None:
        """Compile a replay-only transaction without executable authorization."""
        if len(components) < 2:
            return None
        max_actions = max(2, min(4, int(self.cfg["repair"].get(
            "firmware_multi_site_max_actions", 4))))
        cover = select_transaction_cover(
            components, max_actions, parse_site=self._query_address,
            find_covers=self._minimal_transaction_covers)
        if cover is None:
            return None
        actions = [
            transaction_action(
                index, item,
                evidence=[{"id": item["capacity_evidence"], "role": "capacity"},
                          {"id": replay_evidence, "role": "coverage"}],
                parameters={"argument_index": item["argument_index"],
                            "max_offset": item["max_offset"]})
            for index, item in enumerate(cover.components, start=1)
        ]
        report = cover.property_report(replay_evidence)
        plan = cover.plan(
            self.ledger_for_target().target_sha, actions, replay_evidence,
            rationale=(
                "Controller replay-only draft; no component or transaction is "
                "authorized until combined runtime evidence is established."))
        clean_plan = validate_repair_plan(plan)
        transaction = self._compile_multi_site_transaction(
            clean_plan, cover.component_reports() + [report],
            cover.components, replay_evidence)
        directory.mkdir(parents=True, exist_ok=True)
        save_json(directory / "draft-plan.json", clean_plan)
        save_json(directory / "draft-transaction-report.json", report)
        save_json(directory / "draft-transaction.json", transaction)
        return {**cover.record(clean_plan, transaction), "draft_only": True}

    def _maybe_controller_source_transaction_plan(self, directory: Path,
                                                  feedback: dict | None,
                                                  payload: dict | None) -> dict | None:
        """Run source probes and promote a controller plan without a model call."""
        if (not self.cfg["repair"].get(
                "firmware_source_boundary_probe_enabled", True)
                or self.fault_summary().get("outcome") != "fatal_exit"
                or plan_has_format_string_trigger(
                    getattr(self, "plan", None),
                    getattr(self, "reproduction", None))):
            return None
        root = directory
        root.mkdir(parents=True, exist_ok=True)
        candidates = self._source_boundary_candidates()
        save_json(root / "candidates.json", {"candidates": candidates})
        limit = max(1, int(self.cfg["repair"].get(
            "firmware_source_boundary_probe_limit", 4)))
        components: list[dict] = []
        probes: list[dict] = []
        for index, candidate in enumerate(candidates[:limit], start=1):
            self.check_deadline()
            probe = self._probe_source_boundary(
                candidate, root / f"{candidate['site']:08x}")
            probes.append(probe)
            save_json(root / "probes.json", {"probes": probes})
            if probe.get("status") == "inconclusive":
                continue
            if probe.get("outcome") == "dominating":
                authorization = self._authorize_input_boundary_if_proven(
                    candidate, probe, root / f"{candidate['site']:08x}" / "plan")
                if authorization is not None:
                    if isinstance(feedback, dict):
                        feedback["controller_authorized_effect"] = copy.deepcopy(
                            authorization["controller_authorized_effect"])
                    if isinstance(payload, dict):
                        payload["controller_repair_plan"] = copy.deepcopy(
                            authorization)
                    self._record_repair_strategy_event(
                        event_id=f"source-plan-{candidate['site']:08x}",
                        strategy="input-boundary-normalizer",
                        outcome="evidence_added",
                        site=candidate["site"], evidence=[
                            authorization["source_evidence"],
                            authorization["dominance_evidence"],
                            authorization["capacity_evidence"]],
                    )
                    return authorization
            if probe.get("outcome") == "path_relevant_non_dominating":
                components.append({
                    "site": candidate["site"],
                    "strategy": "input-boundary-normalizer",
                    "source_evidence": probe.get("source_evidence"),
                    "capacity_evidence": probe.get("capacity_evidence"),
                    "argument_index": candidate["argument_index"],
                    "max_offset": probe.get("max_offset"),
                    "expected_hex": candidate["expected_hex"],
                    "covered_paths": [
                        f"source-component:{candidate['site']:08x}"],
                })
        if len(components) >= 2:
            replay = self._controller_transaction_replay(
                components, root / "transaction-replay")
            if replay is None:
                return None
            transaction = self._authorize_multi_site_transaction(
                components, replay["evidence"], root / "transaction-plan")
            if transaction is not None and isinstance(feedback, dict):
                feedback["controller_required_edits"] = [
                    {"site": site, "mode": "wrapper"}
                    for site in transaction["action_sites"]
                ]
            return transaction
        return None

    def _invalidate_localization(self, reason: str) -> None:
        self.localization_valid = False
        save_json(self.root / "evidence" / "localization-state.json", {
            "status": "reinvestigation_required",
            "valid": False,
            "target_kind": "baseline",
            "target_sha256": (sha(self.baseline_bytes)
                              if self.baseline_bytes.is_file() else None),
            "reason": reason,
            "time": self._loop_attr("time", time).time(),
        })

    def _safe_relocalization_feedback(self, feedback: dict) -> dict:
        """Hide failed nomination details while retaining failure facts."""
        category = feedback.get("category")
        triage = feedback.get("failure_triage")
        if not isinstance(triage, dict):
            triage = {}
        category = category if isinstance(category, str) else triage.get(
            "category")
        safe = {
            "stage": feedback.get("stage", "relocalize"),
            "category": category,
            "failure_triage": {
                "category": triage.get("category"),
                "retry_scope": "relocalize",
                **({"baseline_signature": triage.get("baseline_signature")}
                   if isinstance(triage.get("baseline_signature"), dict)
                   else {}),
                **({"candidate_signature": triage.get("candidate_signature")}
                   if isinstance(triage.get("candidate_signature"), dict)
                   else {}),
            },
            "fault_context": copy.deepcopy(feedback.get("fault_context"))
            if isinstance(feedback.get("fault_context"), dict) else None,
            "controller_evidence": {
                "selected_site_executed": (
                    feedback.get("patch_site_hit_probe", {}).get("outcome")
                    == "hit"),
                "confirmed_fault_remained": (
                    triage.get("category") == "trigger_still_crashes"),
            },
        }
        is_eq_failure = category == "validation_failed_equivalence"
        if is_eq_failure:
            for key in ("equivalence_feedback", "partially_effective_sites",
                        "stacked_overflow_guidance"):
                if key in feedback and feedback[key] is not None:
                    safe[key] = copy.deepcopy(feedback[key])
        rejected_sites = {
            item for item in (
                self._query_address(value)
                for value in (
                    feedback.get("rejected_sites", [])
                    if isinstance(feedback.get("rejected_sites"), list)
                    else []))
            if item is not None
        } | getattr(self, "_semantically_rejected_sites", set())
        rejected_sites |= getattr(
            self, "_runtime_not_observed_sites", set())
        if not is_eq_failure:
            rejected_sites |= getattr(self, "_runtime_retired_sites", set())
            internal_context = feedback.get("internal_previous_patch_context")
            if isinstance(internal_context, dict):
                rejected_sites.add(
                    self._query_address(internal_context.get("site")))
        rejected_sites.discard(None)
        safe["rejected_sites"] = sorted(rejected_sites)
        safe["rejected_sites_hex"] = [
            f"0x{item:08x}" for item in sorted(rejected_sites)]
        safe["relocalization_rule"] = (
            "The current site fixed the primary trigger but equivalence/mutation "
            "still crashed (see equivalence_feedback). You may register multiple "
            "call sites together (e.g. an upstream buffer copy plus the current "
            "downstream sink) so both bounds are enforced simultaneously; do not "
            "resubmit the exact same single site unchanged."
            if is_eq_failure
            else "Never register a rejected_sites address again; use a fresh "
                 "request-source lookup or another exact redirectable call "
                 "returned in this session")
        safe["fault_context"] = copy.deepcopy(
            self._neutral_fault_context(safe["fault_context"]))
        if safe["fault_context"] is None:
            del safe["fault_context"]
        return {key: value for key, value in safe.items()
                if value is not None}

    @staticmethod
    def _copy_feedback_for_gate(feedback: dict) -> dict:
        """Give the internal gate failed-site context without exposing it."""
        gate_feedback = dict(feedback)
        gate_feedback.pop("internal_previous_patch_context", None)
        if isinstance(feedback.get("internal_previous_patch_context"), dict):
            gate_feedback["internal_previous_patch_context"] = copy.deepcopy(
                feedback["internal_previous_patch_context"])
        return gate_feedback

    def _localization_state_valid(self) -> bool:
        if not self.localization_valid:
            return False
        state_path = self.root / "evidence" / "localization-state.json"
        result_path = self.root / "localize" / "result.json"
        if not state_path.is_file() or not result_path.is_file():
            return False
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        ledger = self.ledger_for_target()
        return (state.get("valid") is True
                and state.get("status") == "valid"
                and state.get("target_sha256") == ledger.target_sha
                and result.get("target_sha256") == ledger.target_sha)

    @staticmethod
    def _effective_feedback_category(feedback: dict | None) -> str | None:
        """Read the stable triage category from either legacy feedback shape."""
        if not isinstance(feedback, dict):
            return None
        category = feedback.get("category")
        if isinstance(category, str):
            return category
        failure_triage = feedback.get("failure_triage")
        if isinstance(failure_triage, dict):
            category = failure_triage.get("category")
            if isinstance(category, str):
                return category
        return None

    @staticmethod
    def _visible_crash_contexts(diagnostics) -> list[dict]:
        """Return bounded untrusted crash facts for the localization prompt."""
        if diagnostics is None:
            return []
        contexts: list[dict] = []
        selected = diagnostics.ledger.list(
            offset=0, limit=20, kind="crash_context")
        for record in selected["records"]:
            if record["binding"]["status"] == "unbound":
                continue
            facts = record.get("facts", {})
            if not isinstance(facts, dict):
                continue
            registers = facts.get("registers")
            contexts.append({
                "id": record["id"],
                "backend": record["backend"],
                "signal": facts.get("signal"),
                "pc_static": facts.get("pc_static"),
                "ra_static": facts.get("ra_static"),
                "registers": registers if isinstance(registers, dict) else {},
                "crashing_input_ref": facts.get("crashing_input_ref"),
                "authoritative": False,
            })
        return contexts[:8]

    @staticmethod
    def _with_runtime_crash_context(contexts: list[dict],
                                    fault: dict) -> list[dict]:
        """Add the local rehost's neutral PC/RA when diagnostics miss it."""
        context = fault.get("debug_context")
        if not isinstance(context, dict):
            exit_record = fault.get("exit_record") or {}
            context = exit_record.get("debug_context")
        if not isinstance(context, dict):
            return contexts
        pc = query_address(context.get("pc"))
        ra = query_address(context.get("ra"))
        if pc is None and ra is None:
            return contexts
        already_visible = any(
            isinstance(item, dict)
            and (query_address(item.get("pc_static"))
                 is not None
                 or query_address(item.get("ra_static"))
                 is not None)
            and (query_address(item.get("pc_static"))
                 == pc)
            and (query_address(item.get("ra_static"))
                 == ra)
            for item in contexts)
        if already_visible:
            return contexts
        registers = context.get("registers")
        contexts.append({
            "id": "local-rehost-fault-context",
            "backend": "local-rehost-runtime",
            "signal": fault.get("signal"),
            "pc_static": pc,
            "ra_static": ra,
            "registers": registers if isinstance(registers, dict) else {},
            "authoritative": False,
            "diagnostic_only": True,
        })
        return contexts
