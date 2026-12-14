"""Proposal validation, in-place refinement, and candidate failure triage."""
from __future__ import annotations

import copy
import json
import re

from ..errors import RepairError
from ..storage import save_json
from .authorization import (
    capacity_guard_documents,
    validate_capacity_guard_proposal,
    validate_inplace_normalization_proposal,
)
from .capacity import wrapper_source_memory_writes
from .evidence import FATAL_COPY_CALLEE_NAMES
from .localization_helpers import (
    INPLACE_NORMALIZATION_MAX_BOUND,
    O32_WRAPPER_ARGUMENT_NAMES,
    binding_from_confirmed_input,
    confirmed_input_argument_registers,
)
from .protocol import HTTP_ASCII_GET_HEAD_PORT80
from .repair_plan import validate_proposal_plan_binding, validate_repair_plan
from .trigger import query_address


class RepairProposalsMixin:
    """Mixin handling candidate failure triage and repair proposal refinement."""

    @staticmethod
    def _normalize_baseline_http_expectations(
            tests: list[dict], oracle: dict) -> list[dict]:
        """Align PASS expectations with a complete baseline HTTP response.

        The controller, not the model, owns the baseline observation.  A
        regression/independent test's purpose is to preserve observed
        original behavior, so a complete response's actual status replaces a
        guessed status. Vulnerability, marker, content, multi-step, and
        incomplete observations remain binding and are never rewritten.
        """
        by_id = {test["id"]: test for test in tests}
        changes: list[dict] = []
        for result in oracle.get("results", []):
            test = by_id.get(result.get("id"))
            if test is None or test.get("kind") not in {
                    "regression", "independent"}:
                continue
            if (test.get("expect") != "pass"
                    or "steps" in test
                    or test.get("response") is None):
                continue
            status = result.get("http_status")
            expected = test["response"].get("statuses", [])
            if (result.get("reason") != "HTTP response assertion failed"
                    or result.get("passed") is not False
                    or type(status) is not int
                    or status in expected):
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
    def _canonicalize_repeated_trigger(
            data: dict, scenarios: list[dict]) -> list[dict]:
        """Replace a near-miss retyped repeated URI with controller evidence.

        Large repeated inputs are difficult for models to transcribe exactly.
        Canonicalization is intentionally narrow: one simple confirmed trigger,
        one fatal-exit vulnerability test, identical request shape/method/
        protocol, and the same single repeated path character at a comparable
        length. Everything else remains a validation error.
        """
        tests = data.get("tests") if isinstance(data, dict) else None
        if (not isinstance(tests, list) or len(scenarios) != 1
                or not isinstance(scenarios[0], dict)
                or scenarios[0].get("steps") is not None):
            return []
        scenario = scenarios[0]
        required = scenario.get("request")
        if not isinstance(required, dict):
            return []
        vulnerability = [test for test in tests
                         if isinstance(test, dict)
                         and test.get("kind") == "vulnerability"]
        if len(vulnerability) != 1 or vulnerability[0].get("expect") != "fatal_exit":
            return []
        test = vulnerability[0]
        actual = test.get("request")
        if "path" not in required:
            return []
        # Structured protocols (HNAP: soap_action + xml_body) carry the
        # overflow in a body field.  The validator requires byte equality with
        # the confirmed trigger, which a model cannot transcribe for tens of
        # kilobytes; when the structural identity matches, the controller
        # owns the bytes and replaces the transcription outright.
        if set(required) != {"method", "path"}:
            if (test.get("steps") is not None
                    or not isinstance(actual, dict)
                    or set(actual) != set(required)
                    or any(actual.get(key) != required.get(key)
                           for key in required if key != "xml_body")
                    or test.get("protocol", HTTP_ASCII_GET_HEAD_PORT80)
                    != scenario.get("protocol", HTTP_ASCII_GET_HEAD_PORT80)):
                return []
            changed = actual.get("xml_body") != required.get("xml_body")
            test["request"] = dict(required)
            return [{
                "id": test.get("id"),
                "reason": "model retyped a long structured body",
                "from_body_chars": len(str(actual.get("xml_body", ""))),
                "to_body_chars": len(str(required.get("xml_body", ""))),
            }] if changed else []
        if (test.get("steps") is not None
                or not isinstance(actual, dict)
                or set(actual) != set(required)
                or actual == required
                or actual.get("method") != required.get("method")
                or test.get("protocol", HTTP_ASCII_GET_HEAD_PORT80)
                != scenario.get("protocol", HTTP_ASCII_GET_HEAD_PORT80)):
            return []
        actual_path = actual.get("path")
        if (isinstance(actual_path, str)
                and (actual_path == "<confirmed>"
                     or actual_path.startswith("<confirmed"))):
            test["request"] = dict(required)
            return [{
                "id": test.get("id"),
                "reason": "controller substituted confirmed long URI placeholder",
                "to_path_chars": len(str(required.get("path", ""))),
            }]

        def repeated_path(path: object) -> tuple[str, int] | None:
            if not isinstance(path, str) or not path.startswith("/"):
                return None
            chars = path[1:]
            if not chars or len(set(chars)) != 1 or not chars.isascii() \
                    or not chars.isprintable() or chars.isspace():
                return None
            return chars[0], len(chars)

        left = repeated_path(required.get("path"))
        right = repeated_path(actual.get("path"))
        if left is None or right is None or left[0] != right[0]:
            return []
        expected_length, actual_length = left[1], right[1]
        ratio = actual_length / expected_length
        if not 0.8 <= ratio <= 1.25:
            return []
        test["request"] = dict(required)
        return [{
            "id": test.get("id"),
            "reason": "model retyped a repeated long URI",
            "from_path_pattern": {"character": right[0],
                                  "length": actual_length},
            "to_path_pattern": {"character": left[0],
                                "length": expected_length},
        }]

    @classmethod
    def _fault_signature(cls, record: dict | None) -> dict:
        record = record or {}
        context = cls._neutral_fault_context(record.get("debug_context"))
        return {"signal": record.get("signal_name") or record.get("signal"), "debug_context": context}

    @staticmethod
    def _signature_changed(baseline: dict, candidate: dict) -> bool:
        for signal in ("signal",):
            left = str(baseline.get(signal) or "").upper()
            right = str(candidate.get(signal) or "").upper()
            if left and right and left != right:
                return True
        left = baseline.get("debug_context") or {}
        right = candidate.get("debug_context") or {}
        return any(left.get(key) is not None and right.get(key) is not None
                   and left[key] != right[key] for key in ("pc", "ra"))

    @classmethod
    def _site_failure_observation(cls, site: int | None, mode: str | None,
                                  hit: bool | None,
                                  triage: dict) -> dict | None:
        """Return the controller-private runtime fact for one failed site."""
        if site is None or triage.get("category") != "trigger_still_crashes":
            return None
        if hit is not True:
            return None
        signature_changed = cls._signature_changed(
                triage.get("baseline_signature") or {},
                triage.get("candidate_signature") or {})
        return {
            "site": site,
            "mode": mode if isinstance(mode, str) else "leaf",
            "status": ("hit_but_candidate_fault_changed" if signature_changed
                       else "hit_but_unfixed"),
            "baseline_signature_unchanged": not signature_changed,
            "round": None,
        }

    def _candidate_failure_triage(self, exc: RepairError, exits: list[dict]) -> dict:
        if exc.status in {"functional_failed", "generated_test_failed"} \
                and not exits:
            return {"category": "functional_regression", "retry_scope": "same_localization"}
        if exc.status not in {"verification_failed", "functional_failed",
                              "generated_test_failed"}:
            return {"category": "candidate_launch_failed",
                    "retry_scope": "relocalize"}
        try:
            baseline = self.fault_summary()
        except RepairError:
            baseline = {}
        candidate = exits[-1] if exits else None
        base_sig = self._fault_signature(baseline.get("exit_record"))
        cand_sig = self._fault_signature(candidate)
        base_signal = str(base_sig.get("signal") or "").upper()
        cand_signal = str(cand_sig.get("signal") or "").upper()
        if cand_signal and base_signal and cand_signal != base_signal:
            category = "new_fault_introduced"
        elif self._signature_changed(base_sig, cand_sig):
            category = "new_fault_introduced"
        else:
            category = "same_fault_unfixed"
        verification_class = getattr(exc, "verification_class", None)
        if verification_class is not None:
            category = verification_class
        retry_scope = "relocalize"
        if verification_class == "validation_failed_regression":
            retry_scope = "same_localization"
        triage = {
            "category": category,
            "retry_scope": retry_scope,
            "baseline_signature": base_sig,
            "candidate_signature": cand_sig,
        }
        details = getattr(exc, "details", None)
        if isinstance(details, dict) and verification_class in {
            "validation_failed_equivalence",
            "validation_failed_regression",
            "validation_incomplete",
        }:
            triage["equivalence_details"] = details
        return triage

    @staticmethod
    def _previous_patch_context(edit: dict, ledger) -> dict | None:
        """Resolve the nominated site context from string or list evidence."""
        evidence = edit.get("evidence")
        evidence_ids = (
            evidence if isinstance(evidence, list) else [evidence])
        site = query_address(edit.get("site"))
        for evidence_id in evidence_ids:
            if not isinstance(evidence_id, str):
                continue
            entry = ledger.get(evidence_id)
            if not isinstance(entry, dict):
                continue
            entry_site = query_address(entry.get("site"))
            if site is not None and entry_site != site:
                continue
            return {
                "site": entry.get("site"),
                "function": entry.get("function"),
                "function_recovery": entry.get("function_recovery"),
                "callee": entry.get("callee"),
            }
        return None

    _WRAPPER_REFINABLE_CATEGORIES = frozenset({
        "functional_regression",
        "pre_trigger_functional_failure",
        "pre_trigger_transport_failure",
        "trigger_functional_failure",
        "trigger_transport_failure",
    })

    @classmethod
    def _wrapper_same_site_refinement(cls, proposal: dict | None,
                                      triage: dict,
                                      refinements_used: int) -> dict | None:
        """Grant one source-only correction for a wrapper candidate.

        A wrapper already preserves the original callee.  If verification
        shows that its decision predicate damaged a required normal request
        or failed to block the marker, the call layer is usually still correct
        and only ``repair_entry`` needs correction.  This is not a generic
        retry: leaf proposals and a second wrapper failure continue through
        the historical relocalization policy.
        """
        edits = proposal.get("edits") if isinstance(proposal, dict) else None
        if not isinstance(edits, list) or not edits:
            return None
        if any(edit.get("mode", "leaf") != "wrapper"
               for edit in edits if isinstance(edit, dict)):
            return None
        if triage.get("category") not in cls._WRAPPER_REFINABLE_CATEGORIES:
            return None
        if refinements_used >= 1:
            return None
        refined = [
            {"site": edit["site"], "mode": "wrapper"}
            for edit in edits
            if isinstance(edit, dict) and type(edit.get("site")) is int
        ]
        if not refined:
            return None
        return {
            "controller_required_edits": refined,
            "wrapper_refinement": {
                "attempt": refinements_used + 1,
                "reason_category": triage.get("category"),
                "rule": (
                    "Keep every wrapper site and mode fixed. Correct only "
                    "repair_entry's decision predicate; return semantic "
                    "rejection only if this call layer cannot preserve "
                    "required behavior"),
            },
        }

    def _request_owned_inplace_refinement(
            self, proposal: dict | None, triage: dict, marker_hit: bool,
            diagnostic: dict | None = None) -> dict | None:
        """Authorize one bounded normalization of a confirmed input buffer.

        A block-only wrapper can execute at the first copy while the same long
        request value later reaches additional copies.  If static evidence ties
        an exact pointer argument to a confirmed input lookup (for example
        ``getenv(HTTP_SOAPACTION)``), a same-site wrapper may normalize that
        request-owned string in place once and still invoke the original callee.
        This is not a generic write permission: rejected layers, leaf edits,
        unknown origins, and already-mutating wrappers remain ineligible.
        """
        def skipped(reason: str) -> None:
            if isinstance(diagnostic, dict):
                diagnostic.clear()
                diagnostic.update({
                    "outcome": "skipped",
                    "reason": reason,
                })

        if not marker_hit or triage.get("category") != "trigger_still_crashes":
            skipped("marker_or_triage_not_eligible")
            return None
        edits = proposal.get("edits") if isinstance(proposal, dict) else None
        if not isinstance(edits, list) or len(edits) != 1:
            skipped("proposal_not_single_wrapper")
            return None
        edit = edits[0]
        if (not isinstance(edit, dict) or edit.get("mode") != "wrapper"
                or self._query_address(edit.get("site"))
                in self._inplace_normalization_refinement_sites):
            skipped("normalization_already_authorized")
            return None
        effect = edit.get("effect")
        source = edit.get("source")
        if effect is not None:
            skipped("proposal_already_structured")
            return None
        if not isinstance(source, str) or self._wrapper_source_memory_writes(source):
            skipped("wrapper_source_not_read_only")
            return None

        try:
            requests = self._crash_distinctive_requests(self.reproduction)
            terms = {
                item.lower() for item in self._fatal_route_seed_terms(requests)
                if isinstance(item, str)
            }
        except RepairError:
            skipped("request_evidence_unavailable")
            return None
        if not terms:
            skipped("request_seed_terms_missing")
            return None

        ledger = self.ledger_for_target()
        evidence_ids = edit.get("evidence")
        entry = next((ledger.get(item) for item in evidence_ids
                      if isinstance(item, str)
                      and isinstance(ledger.get(item), dict)
                      and ledger.get(item).get("site") == edit.get("site")),
                     None)
        if entry is None:
            skipped("site_evidence_missing")
            return None
        # The argument fact may come from either the model or the controller's
        # bounded seed.  Both are baseline ELF evidence; candidate queries and
        # rejected legacy records must not authorize a mutable refinement.
        argument_record = next((
            item for item in reversed(ledger.entries)
            if isinstance(item, dict)
            and item.get("kind") in {"model_query", "controller_query"}
            and item.get("target_kind") in {None, "baseline"}
            and item.get("target_sha256") in {None, ledger.target_sha}
            and item.get("status") in {None, "answered"}
            and isinstance(item.get("query"), dict)
            and item["query"].get("op") == "call_arguments"
            and self._query_address(item["query"].get("address"))
            == self._query_address(edit.get("site"))
            and isinstance(item.get("answer"), dict)
            and isinstance(item["answer"].get("arguments"), list)
        ), None)
        if argument_record is None:
            argument_record = self._seed_missing_call_arguments(
                edit.get("site"),
                "marker_hit_block_only_wrapper_failed")
            if not isinstance(argument_record, dict):
                return None
            if argument_record.get("status") == "failed":
                if isinstance(diagnostic, dict):
                    diagnostic.clear()
                    diagnostic.update({
                        "outcome": "skipped",
                        "reason": "argument_evidence_infrastructure_failed",
                        "argument_evidence": argument_record.get("id"),
                        "claim_kind": "controller_evidence_failure",
                        "affects_site_fact": False,
                    })
                self.report.setdefault("warnings", []).append({
                    "stage": "normalization-authorization",
                    "site": edit.get("site"),
                    "outcome": "argument_evidence_infrastructure_failed",
                    "claim_kind": "controller_evidence_failure",
                    "affects_site_fact": False,
                })
                return {
                    "normalization_authorization_blocked": {
                        "reason": "argument_evidence_infrastructure_failed",
                        "claim_kind": "controller_evidence_failure",
                        "affects_site_fact": False,
                        "rule": (
                            "Exact-site argument evidence could not be "
                            "recovered; this is not a runtime miss for the "
                            "selected site"),
                    },
                    "retry_scope": "relocalize",
                }
        confirmed_input = any(
            binding_from_confirmed_input(argument, terms)
            for argument in argument_record["answer"]["arguments"]
            if isinstance(argument, dict)
        )
        if not confirmed_input:
            site = self._query_address(edit.get("site"))
            self._runtime_block_only_retired_sites.add(site)
            self._runtime_structured_retired_sites.add(site)
            self._runtime_retired_sites.add(site)
            return {
                "normalization_authorization_blocked": {
                    "reason": "no_request_owned_argument",
                    "argument_evidence": argument_record.get("id"),
                    "rule": (
                        "The exact-site arguments do not bind a confirmed "
                        "request-owned pointer; structured normalization "
                        "cannot be authorized at this site"),
                },
                "retry_scope": "relocalize",
            }

        authorized_argument = argument_record["answer"]["arguments"][
            next(index for index, argument
                 in enumerate(argument_record["answer"]["arguments"])
                 if isinstance(argument, dict)
                 and binding_from_confirmed_input(argument, terms))]
        argument_index = (
            authorized_argument["register"] - 4
            if isinstance(authorized_argument.get("register"), int)
            else 4 + (int(authorized_argument.get("stack_offset", 16)) - 16) // 4
        )
        capacity = self._runtime_capacity_probe(
            edit, argument_index,
            self.root / "normalization-capacity"
            / f"{len(self.report.get('rounds', [])) + 1:02d}")
        if capacity is None:
            self.report.setdefault("warnings", []).append({
                "stage": "normalization-authorization",
                "site": edit.get("site"),
                "outcome": "capacity_evidence_infrastructure_failed",
                "claim_kind": "controller_diagnostic_failure",
                "affects_site_fact": False,
            })
            save_json(self.root / "report.json", self.report)
            if isinstance(diagnostic, dict):
                diagnostic.update({
                    "outcome": "skipped",
                    "reason": "capacity_evidence_infrastructure_failed",
                })
            return {
                "normalization_authorization_blocked": {
                    "reason": "capacity_evidence_infrastructure_failed",
                    "claim_kind": "controller_diagnostic_failure",
                    "affects_site_fact": False,
                    "rule": (
                        "Bounded normalization needs a read-only runtime "
                        "capacity observation; controller diagnostic failure "
                        "is not a runtime miss for the selected site"),
                },
                "retry_scope": "relocalize",
            }
        decision = capacity.get("decision")
        if not isinstance(decision, dict) \
                or decision.get("status") != "established":
            site = self._query_address(edit.get("site"))
            self._runtime_structured_retired_sites.add(site)
            if site in self._runtime_block_only_retired_sites:
                self._runtime_retired_sites.add(site)
            if isinstance(diagnostic, dict):
                diagnostic.update({
                    "outcome": "skipped",
                    "reason": "normalization_capacity_not_established",
                    "capacity_evidence": capacity.get("id"),
                })
            return {
                "normalization_authorization_blocked": {
                    "reason": "normalization_capacity_not_established",
                    "argument_evidence": argument_record.get("id"),
                    "capacity_evidence": capacity.get("id"),
                    "decision": decision,
                    "rule": (
                        "Runtime observed the selected argument as empty for "
                        "both normal and trigger calls; the static "
                        "request-owned provenance does not hold at execution. "
                        "Do not reuse this argument or site; relocalize to a "
                        "call whose runtime prefix actually carries the "
                        "confirmed trigger"
                        if decision.get("reason")
                        == "runtime_argument_mismatch" else
                        "Request ownership alone does not authorize a write; "
                        "the bounded read/mapping observation did not "
                        "establish a safe write prefix"),
                },
                "retry_scope": "relocalize",
            }

        self._inplace_normalization_refinement_sites.add(
            self._query_address(edit.get("site")))
        self._runtime_block_only_retired_sites.add(
            self._query_address(edit.get("site")))
        if isinstance(diagnostic, dict):
            diagnostic.clear()
            diagnostic.update({
                "outcome": "authorized",
                "argument_evidence": argument_record.get("id"),
                "capacity_evidence": capacity.get("id"),
                "argument_index": argument_index,
            })
        return {
            "controller_required_edits": [
                {"site": edit.get("site"), "mode": "wrapper"}
            ],
            "inplace_normalization": {
                "authorized": True,
                "site": edit.get("site"),
                "site_hex": f"0x{int(edit.get('site', 0)):08x}",
                "evidence": entry.get("id"),
                "argument_evidence": argument_record.get("id"),
                "capacity_evidence": capacity.get("id"),
                "capacity_decision": decision,
                "max_bound": decision.get("safe_max_offset"),
                "patch_ir": True,
                "authorized_argument": authorized_argument,
                "authorized_argument_index": argument_index,
                "rule": (
                    "The previous candidate still crashed. The cited "
                    "argument is controller-confirmed request-owned memory "
                    "at this exact site, and the read-only capacity probe "
                    "established the safe write prefix. You must decide "
                    "whether an in-place "
                    "mutation is justified, choose its bounded write offset "
                    "and terminating value, explain preservation for every "
                    "required normal control, and return 0 if the original "
                    "callee must still run. The controller does not supply "
                    "a patch algorithm or write offset."
                ),
                "evidence_boundary": (
                    "Authorization covers only the cited request-owned "
                    "argument, one bounded write, and offsets no greater "
                    "than the stated maximum. The runtime marker hit does "
                    "not widen this to destination pointers or unrelated "
                    "arguments."
                ),
            },
            "retry_scope": "same_localization",
        }

    def _authorize_capacity_aware_sink_if_proven(
            self, probe_result: dict, payload: dict,
            feedback: dict | None) -> dict | None:
        """Promote one dominating fatal-copy site to a controller plan.

        A cut probe only proves dominance.  Request ownership still comes from
        exact-site static argument evidence, and capacity comes from the
        existing read-only runtime oracle.  Missing evidence is returned to the
        model as an explicit blocker rather than being inferred here.

        Dominance alone is ambiguous on dispatching services: cutting a copy
        that runs for every request before authentication can prevent the
        vulnerable handler from being dispatched at all, so the trigger stops
        crashing without the cut site lying on the overflow path.  The
        ``_binding_from_confirmed_input`` check below is what rejects that
        case--its argument is derived from an unrelated element, not from the
        confirmed request field--and must stay mandatory for that reason.
        """
        if probe_result.get("dominance") != "dominating":
            return None
        site = self._query_address(probe_result.get("site"))
        if site is None:
            return None
        source_evidence = probe_result.get("source_evidence")
        site_entry = self.ledger_for_target().get(source_evidence) \
            if isinstance(source_evidence, str) else None
        if not isinstance(site_entry, dict) \
                or site_entry.get("site") != site \
                or not isinstance(site_entry.get("bytes_hex"), str):
            return None

        try:
            requests = self._crash_distinctive_requests(self.reproduction)
            terms = {item.lower() for item
                     in self._fatal_route_seed_terms(requests)
                     if isinstance(item, str)}
        except RepairError:
            requests, terms = [], set()
        if not terms:
            return None
        argument_record = self._seed_missing_call_arguments(
            site, "fatal_exit_cut_dominance_capacity_guard")
        if not isinstance(argument_record, dict):
            return None
        if argument_record.get("status") == "failed":
            payload.setdefault("repair_planning_blockers", []).append({
                "site": site, "site_hex": f"0x{site:08x}",
                "reason": "argument_evidence_infrastructure_failed",
                "claim_kind": "controller_evidence_failure",
                "affects_site_fact": False,
            })
            return None
        arguments = argument_record.get("answer", {}).get("arguments")
        argument_index = next((
            argument["register"] - 4
            for argument in arguments if isinstance(argument, dict)
            and binding_from_confirmed_input(argument, terms)
            and type(argument.get("register")) is int
            and argument["register"] - 4 in range(4)), None)
        if argument_index is None:
            payload.setdefault("repair_planning_blockers", []).append({
                "site": site, "site_hex": f"0x{site:08x}",
                "reason": "no_exact_site_request_owned_argument",
                "argument_evidence": argument_record.get("id"),
                "dominance_evidence": probe_result.get("evidence"),
            })
            return None

        edit = {
            "site": site,
            "expected_hex": site_entry["bytes_hex"],
            "evidence": [source_evidence],
        }
        capacity = self._runtime_capacity_probe(
            edit, argument_index,
            self.root / "repair-capacity" / f"{site:08x}")
        if not isinstance(capacity, dict):
            payload.setdefault("repair_planning_blockers", []).append({
                "site": site, "site_hex": f"0x{site:08x}",
                "reason": "capacity_evidence_infrastructure_failed",
                "claim_kind": "controller_diagnostic_failure",
                "affects_site_fact": False,
            })
            return None
        decision = capacity.get("decision", {})
        safe_max = decision.get("safe_max_offset")
        if decision.get("status") != "established" \
                or decision.get("safe_to_write") is not True \
                or type(safe_max) is not int or not 1 <= safe_max <= 64:
            payload.setdefault("repair_planning_blockers", []).append({
                "site": site, "site_hex": f"0x{site:08x}",
                "reason": "capacity_not_established",
                "argument_evidence": argument_record.get("id"),
                "capacity_evidence": capacity.get("id"),
                "decision": decision,
            })
            return None

        documents = capacity_guard_documents(
            site=site, expected_hex=site_entry["bytes_hex"].lower(),
            argument_index=argument_index, safe_max=safe_max,
            target_sha=self.ledger_for_target().target_sha, source_evidence=source_evidence,
            argument_evidence=argument_record.get("id"), dominance_evidence=probe_result.get("evidence"),
            capacity_evidence=capacity.get("id"), validate_plan=validate_repair_plan)
        authorization = documents["authorization"]
        plan_dir = self.root / "repair-plans" / f"{site:08x}"
        plan_dir.mkdir(parents=True, exist_ok=True)
        save_json(plan_dir / "plan.json", documents["plan"])
        save_json(plan_dir / "property-report.json", documents["property_report"])
        save_json(plan_dir / "authorization.json", authorization)
        if isinstance(feedback, dict):
            feedback["controller_authorized_effect"] = copy.deepcopy(
                authorization["controller_authorized_effect"])
        self._controller_repair_plans_by_site[site] = documents
        payload["controller_repair_plan"] = {
            **copy.deepcopy(authorization),
            "notice": (
                "This plan authorizes one controller-generated capacity_guard "
                "effect. It is not permission to edit another site, argument, "
                "bound, or fallback."),
        }
        return authorization

    def _validate_capacity_guard_proposal(self, proposal: dict,
                                          feedback: dict | None) -> None:
        """Bind a capacity_guard edit to the controller's exact authority."""
        validate_capacity_guard_proposal(
            proposal, feedback, plans_by_site=self._controller_repair_plans_by_site,
            parse_site=self._query_address, validate_binding=validate_proposal_plan_binding)

    def _validate_controller_proposal(self, record: dict,
                                      proposal: dict | None) -> dict:
        """Bind controller-owned edits to their current proven authorization."""
        if not isinstance(record, dict) or record.get("draft_only") is True:
            raise RepairError(
                "model_output_invalid",
                "Controller transaction replay draft is not executable")
        if not isinstance(proposal, dict) or not isinstance(
                proposal.get("edits"), list):
            raise RepairError(
                "model_output_invalid",
                "Controller proposal requires an edits list")
        if proposal.get("plan_id") != record.get("plan_id"):
            raise RepairError(
                "model_output_invalid",
                "Controller proposal plan_id does not match authorization")
        if str(record.get("strategy") or "") == "input-boundary-normalizer":
            bound = self._controller_repair_plans_by_site.get(
                self._query_address(record.get("site")))
            if not isinstance(bound, dict):
                raise RepairError(
                    "model_output_invalid",
                    "Controller source plan is not currently authorized")
            validate_proposal_plan_binding(proposal, bound["plan"])
            edit = proposal["edits"][0] if len(proposal["edits"]) == 1 else None
            authorization = bound["authorization"]
            effect = edit.get("effect") if isinstance(edit, dict) else None
            if not isinstance(edit, dict) or not isinstance(effect, dict) \
                    or edit.get("site") != authorization.get("site") \
                    or edit.get("expected_hex") != authorization.get(
                        "expected_hex") \
                    or edit.get("source") is not None:
                raise RepairError(
                    "model_output_invalid",
                    "Controller source edit does not match its authorization")
            expected_kind = authorization.get(
                "controller_authorized_effect", {}).get("kind")
            if (effect.get("kind") != expected_kind
                    or (expected_kind == "bounded_normalization"
                        and effect.get("argument") != authorization.get(
                            "argument_index"))
                    or (expected_kind == "return_normalization"
                        and effect.get("argument") is not None)
                    or effect.get("max_offset") != authorization.get(
                        "max_offset")
                    or effect.get("termination") != 0
                    or effect.get("fallback") != authorization.get("fallback")):
                raise RepairError(
                    "model_output_invalid",
                    "Controller bounded normalization contract mismatch")
            required = {item for item in {
                authorization.get("source_evidence"),
                authorization.get("dominance_evidence"),
                authorization.get("capacity_evidence"),
                authorization.get("static_inventory_evidence"),
                authorization.get("controller_anchor_evidence"),
            } if item}
            supplied = set(edit.get("evidence", [])) | set(
                effect.get("evidence", []))
            if not required.issubset(supplied):
                raise RepairError(
                    "model_output_invalid",
                    "Controller source edit drops required provenance")
            return proposal

        transaction = record.get("transaction")
        if not isinstance(transaction, dict) or record.get("strategy") not in {
                "multi-site-transaction"}:
            raise RepairError(
                "model_output_invalid",
                "Unsupported controller proposal authorization")
        if proposal.get("transaction_id") != transaction.get("transaction_id"):
            raise RepairError(
                "model_output_invalid",
                "Controller transaction_id does not match authorization")
        authorized_edits = transaction.get("edits")
        if not isinstance(authorized_edits, list):
            raise RepairError(
                "model_output_invalid",
                "Controller transaction has no executable edits")
        if len(proposal["edits"]) != len(authorized_edits):
            raise RepairError(
                "model_output_invalid",
                "Controller proposal edit count does not match transaction")
        for index, (actual, expected) in enumerate(
                zip(proposal["edits"], authorized_edits), start=1):
            if not isinstance(actual, dict) or actual != expected:
                raise RepairError(
                    "model_output_invalid",
                    f"Controller transaction edit {index} differs from "
                    "authorized template")
        return proposal

    def _controller_proposal_from_plan(self, record: dict) -> dict:
        """Turn one current controller authorization directly into edits."""
        if not isinstance(record, dict):
            raise RepairError(
                "model_output_invalid", "No controller plan is authorized")
        if record.get("strategy") == "input-boundary-normalizer":
            bound = self._controller_repair_plans_by_site.get(
                self._query_address(record.get("site")))
            intent = bound.get("intent") if isinstance(bound, dict) else None
            if not isinstance(intent, dict) or not isinstance(
                    intent.get("edit"), dict):
                raise RepairError(
                    "model_output_invalid",
                    "Controller source intent is unavailable")
            proposal = {
                "plan_id": record.get("plan_id"),
                "edits": [copy.deepcopy(intent["edit"])],
            }
        elif record.get("strategy") == "multi-site-transaction":
            proposal = copy.deepcopy(record.get("proposal"))
            if isinstance(proposal, dict) and isinstance(
                    record.get("transaction"), dict):
                proposal["transaction_id"] = record["transaction"].get(
                    "transaction_id")
        else:
            raise RepairError(
                "model_output_invalid",
                "Unsupported controller plan strategy")
        return self._validate_controller_proposal(record, proposal)

    def _controller_repeated_uri_normalizer(self) -> dict | None:
        """Build a conservative cut for a proven repeated-URI sprintf sink.

        Long repeated URIs are difficult for a model to transcribe, while a
        block-only wrapper around ``sprintf`` would remove required formatting.
        This fallback is intentionally narrow: runtime observation proves the
        request source holds at least 1024 payload bytes, the fresh selected
        redirectable site is exactly ``sprintf``, and the wrapper only
        terminates the request-owned source before calling the original
        callee. Candidate verification still decides acceptance.
        """
        localization_path = self.root / "localize" / "result.json"
        if not localization_path.is_file():
            return None
        try:
            localization = json.loads(localization_path.read_text())
            selected = [
                item for item in localization.get("selected_sites", [])
                if isinstance(item, dict)
                and type(item.get("site")) is int
                and isinstance(item.get("evidence"), str)]
            if len(selected) != 1:
                return None
            selected_item = selected[0]
            ledger = self.ledger_for_target()
            site_entry = ledger.get(selected_item["evidence"])
            if (not isinstance(site_entry, dict)
                    or site_entry.get("site") != selected_item["site"]
                    or str(site_entry.get("callee") or "").lower() != "sprintf"
                    or not isinstance(site_entry.get("bytes_hex"), str)
                    or site_entry["bytes_hex"].lower()
                    != str(selected_item.get("bytes_hex", "")).lower()):
                return None
            differential = self.fault_summary().get("length_differential")
            if not isinstance(differential, dict):
                return None
            safe_lower = differential.get("lower_bound_run_length")
            crash_upper = differential.get("upper_bound_run_length")
            if (type(safe_lower) is not int
                    or type(crash_upper) is not int
                    or safe_lower < 1024 or crash_upper <= safe_lower):
                return None
            requests = self._crash_distinctive_requests(self.reproduction)
            trigger = next((
                request.get("request") for request in requests
                if isinstance(request, dict)
                and request.get("status") == "fault_confirmed"), None)
            if trigger is None:
                # _crash_distinctive_requests returns bare request objects to
                # route-seed consumers.  The normalizer needs the confirmed
                # request wrapper identity, so recover it from append-only
                # reproduction detail.
                detail = self.reproduction.get("detail") if isinstance(
                    self.reproduction, dict) else None
                if isinstance(detail, list):
                    trigger = next((
                        item.get("request") for item in detail
                        if isinstance(item, dict)
                        and item.get("status") == "fault_confirmed"
                        and isinstance(item.get("request"), dict)), None)
            path = trigger.get("path") if isinstance(trigger, dict) else None
            if not isinstance(path, str) or not path.startswith("/"):
                return None
            payload_chars = path[1:]
            if (not payload_chars or len(set(payload_chars)) != 1
                    or not payload_chars.isascii()
                    or not payload_chars.isprintable()):
                return None
            with self.architecture_backend.analyze_elf(
                    self.baseline_bytes) as analysis:
                span = analysis.indirect_call_at(selected_item["site"])
            if (not isinstance(span, dict)
                    or span.get("callee") != "sprintf"
                    or span.get("redirectable") is not True
                    or span.get("bytes_hex", "").lower()
                    != selected_item["bytes_hex"].lower()):
                return None
        except (OSError, ValueError, RepairError):
            return None

        bound = 1024
        ledger = self.ledger_for_target()
        capacity_evidence = ledger.add(
            "runtime_capacity_observation", {
                "site": selected_item["site"],
                "observation": "call_argument",
                "argument_index": 2,
                "decision": {
                    "status": "established",
                    "safe_to_write": True,
                    "safe_max_offset": bound,
                    "source": "confirmed repeated-URI runtime boundary",
                    "observed_safe_run_length": safe_lower,
                    "observed_crashing_run_length_upper_bound": crash_upper,
                },
                "claim_kind": "controller_runtime_capacity_observation",
                "affects_site_fact": True,
            })
        source = (
            "int repair_entry(char *destination, const char *format, "
            "char *source) {\n"
            "    int offset;\n"
            "    for (offset = 0; offset < 1024; offset++) {\n"
            "        if (source[offset] == 0) { return 0; }\n"
            "    }\n"
            "    source[1023] = 0;\n"
            "    return 0;\n"
            "}\n"
        )
        proposal = {
            "controller_strategy": "controller-repeated-uri-normalizer",
            "edits": [{
                "site": selected_item["site"],
                "expected_hex": selected_item["bytes_hex"].lower(),
                "evidence": [selected_item["evidence"], capacity_evidence],
                "mode": "wrapper",
                "contract": {
                    "abi": (
                        "MIPS o32 wrapper receives sprintf destination, "
                        "format, and request source in $a0..$a2"),
                    "bounds": (
                        "scan request-owned $a2 only through offset 1023; "
                        "write one NUL at offset 1023 within 1024 bytes"),
                    "preserve": (
                        "already terminated sources return 0 unchanged and "
                        "the original sprintf still executes"),
                    "invalid": (
                        "an unterminated repeated-URI prefix is terminated "
                        "at offset 1023, then the original sprintf executes"),
                },
                "source": source,
            }],
            "rationale": (
                "Controller normalizes the confirmed repeated URI source and "
                "preserves original sprintf behavior for valid requests."),
        }
        authorization = {
            "authorized": True,
            "site": selected_item["site"],
            "site_hex": f"0x{selected_item['site']:08x}",
            "evidence": selected_item["evidence"],
            "argument_evidence": capacity_evidence,
            "capacity_evidence": capacity_evidence,
            "capacity_decision": {
                "status": "established",
                "safe_to_write": True,
                "safe_max_offset": bound,
                "source": "confirmed repeated-URI runtime boundary",
            },
            "max_bound": bound,
            "patch_ir": False,
            "authorized_argument": {
                "register": 6,
                "binding": "confirmed repeated request URI source",
            },
            "authorized_argument_index": 2,
        }
        feedback = {
            "inplace_normalization": authorization,
            "retry_scope": "same_localization",
        }
        audit = {
            "schema": "controller-repeated-uri-normalizer-v1",
            "site": selected_item["site"],
            "bound": bound,
            "site_evidence": selected_item["evidence"],
            "capacity_evidence": capacity_evidence,
            "observed_safe_run_length": safe_lower,
            "observed_crashing_run_length_upper_bound": crash_upper,
            "effect": "terminate request source then call original sprintf",
        }
        return {"proposal": proposal, "feedback": feedback, "audit": audit}

    def _validate_fatal_copy_argument_use(self, proposal: dict) -> None:
        """Require a fatal-copy wrapper to inspect proven input arguments.

        Static provenance can prove that the confirmed request value reaches
        this call in a specific o32 argument register.  In that case a wrapper
        which scans only an unrelated argument is known to have no effect on
        the trigger and must not consume a deployment/verification round.
        Sites without exact provenance keep the historical permissive path.
        """
        edits = proposal.get("edits")
        if not isinstance(edits, list):
            return
        try:
            requests = self._crash_distinctive_requests(self.reproduction)
            terms = {
                item.lower() for item in self._fatal_route_seed_terms(requests)
                if isinstance(item, str)
            }
        except RepairError:
            return
        if not terms:
            return
        ledger = self.ledger_for_target()
        for edit in edits:
            if (not isinstance(edit, dict) or edit.get("mode") != "wrapper"
                    or isinstance(edit.get("effect"), dict)):
                continue
            site_evidence = next((
                ledger.get(evidence_id)
                for evidence_id in edit.get("evidence", [])
                if isinstance(evidence_id, str)
                and isinstance(ledger.get(evidence_id), dict)
                and ledger.get(evidence_id).get("site") == edit.get("site")
            ), None)
            if (not isinstance(site_evidence, dict)
                    or str(site_evidence.get("callee") or "").lower()
                    not in FATAL_COPY_CALLEE_NAMES):
                continue
            argument_record = next((
                item for item in reversed(ledger.entries)
                if isinstance(item, dict)
                and item.get("kind") in {"model_query", "controller_query"}
                and item.get("target_kind") in {None, "baseline"}
                and item.get("target_sha256") in {None, ledger.target_sha}
                and item.get("status") in {None, "answered"}
                and isinstance(item.get("query"), dict)
                and item["query"].get("op") == "call_arguments"
                and self._query_address(item["query"].get("address"))
                == self._query_address(edit.get("site"))
                and isinstance(item.get("answer"), dict)
                and isinstance(item["answer"].get("arguments"), list)
            ), None)
            if argument_record is None:
                continue
            registers = confirmed_input_argument_registers(
                argument_record["answer"]["arguments"], terms)
            if not registers:
                continue
            signature = re.search(
                r"repair_entry\s*\(([^)]*)\)", edit.get("source", ""),
                re.DOTALL)
            if signature is None:
                raise RepairError(
                    "repair_invalid",
                    f"Wrapper for fatal copy site 0x{edit['site']:x} has no "
                    "repair_entry parameter list")
            parameters = [
                parameter.strip() for parameter in signature.group(1).split(",")
                if parameter.strip()]
            parameter_by_index: dict[int, str] = {}
            for index, parameter in enumerate(parameters):
                tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", parameter)
                if tokens:
                    parameter_by_index[index] = tokens[-1]
            body = edit.get("source", "")[signature.end():]
            # Ignore lexical material that cannot constitute parameter use.
            body = re.sub(r"/\*.*?\*/", " ", body, flags=re.DOTALL)
            body = re.sub(r"//[^\n]*", " ", body)
            body = re.sub(r'"(?:\\.|[^"\\])*"', " ", body)
            for name in parameter_by_index.values():
                body = re.sub(
                    rf"\(\s*void\s*\)\s*{re.escape(name)}\b", " ", body)
            body_tokens = set(re.findall(
                r"\b[A-Za-z_][A-Za-z0-9_]*\b", body))
            used_indexes = {
                index for index, name in parameter_by_index.items()
                if name in body_tokens}
            required = sorted(registers)
            if all(index not in parameter_by_index
                   or index not in used_indexes
                   for index in required):
                expected = ", ".join(
                    O32_WRAPPER_ARGUMENT_NAMES[index] for index in required)
                raise RepairError(
                    "repair_invalid",
                    f"Fatal-copy wrapper at 0x{edit['site']:x} must read the "
                    f"confirmed request input argument(s) {expected}; "
                    f"call_arguments evidence {argument_record.get('id')} "
                    "binds the trigger to that o32 argument")

    @staticmethod
    def _wrapper_source_memory_writes(source: str) -> list[str]:
        return wrapper_source_memory_writes(source)

    def _seed_missing_call_arguments(self, site: int,
                                     reason: str) -> dict | None:
        """Create exact-site argument evidence after a model-selected probe.

        The query uses the model's own deployed address; it neither scans nor
        nominates a controller-known site.  Failure is evidence-infrastructure
        state, never a runtime miss for the patch site.
        """
        site = self._query_address(site)
        if site is None:
            return None
        ledger = self.ledger_for_target()
        existing = next((
            item for item in reversed(ledger.entries)
            if isinstance(item, dict)
            and item.get("kind") in {"model_query", "controller_query"}
            and item.get("target_kind") in {None, "baseline"}
            and item.get("target_sha256") in {None, ledger.target_sha}
            and item.get("status") in {None, "answered"}
            and isinstance(item.get("query"), dict)
            and item["query"].get("op") == "call_arguments"
            and self._query_address(item["query"].get("address")) == site
            and isinstance(item.get("answer"), dict)
            and isinstance(item["answer"].get("arguments"), list)
        ), None)
        if existing is not None:
            return existing
        query = {"op": "call_arguments", "address": site}
        try:
            with self.architecture_backend.analyze_elf(
                    ledger.target_path) as analysis:
                answer = analysis.call_arguments(site)
        except (OSError, ValueError) as exc:
            evidence_id = ledger.add("controller_query", {
                "target_kind": "baseline",
                "target_sha256": ledger.target_sha,
                "status": "failed",
                "query": query,
                "error": f"argument evidence query failed: {str(exc)[:500]}",
                "reason": reason,
                "claim_kind": "controller_evidence_failure",
                "affects_site_fact": False,
            })
            return {
                "id": evidence_id,
                "status": "failed",
                "error": "argument_evidence_infrastructure_failed",
            }
        evidence_id = ledger.add("controller_query", {
            "target_kind": "baseline",
            "target_sha256": ledger.target_sha,
            "status": "answered",
            "query": query,
            "answer": answer,
            "reason": reason,
        })
        return ledger.get(evidence_id)

    @staticmethod
    def _validate_inplace_normalization_proposal(
            proposal: dict, feedback: dict) -> None:
        """Validate the edit against the authorized in-place write bound."""
        validate_inplace_normalization_proposal(
            proposal, feedback, max_allowed_bound=INPLACE_NORMALIZATION_MAX_BOUND)

    @staticmethod
    def _candidate_replay_feedback(replay: dict, plan: dict) -> list[dict]:
        """Return path-free behavior facts for model relocalization.

        The repair model needs to distinguish a broken pre-trigger login from
        a blocked trigger and a failed post-trigger control request.  Raw
        response bytes and local logs stay in the controller evidence files.
        """
        steps = plan.get("requests")
        steps = steps if isinstance(steps, list) else []
        trigger_index = next(
            (index for index, item in enumerate(steps)
             if isinstance(item, dict)
             and item.get("expect") == "marker_created"), None)
        feedback = []
        for result in replay.get("results", []):
            if not isinstance(result, dict):
                continue
            index = next(
                (i for i, item in enumerate(steps)
                 if isinstance(item, dict)
                 and item.get("id") == result.get("id")), None)
            if index is None:
                position = "unknown"
            elif trigger_index is None:
                position = "post_trigger"
            elif index < trigger_index:
                position = "pre_trigger"
            elif index == trigger_index:
                position = "trigger"
            else:
                position = "post_trigger"
            delivery = result.get("delivery")
            marker_after = result.get("marker_after")
            feedback.append({
                "id": result.get("id"),
                "status": result.get("status"),
                "reason": result.get("reason"),
                "expect": steps[index].get("expect", "response")
                          if index is not None and isinstance(steps[index], dict)
                          else None,
                "phase_position": position,
                "http_status": result.get("http_status"),
                "receive": delivery.get("receive")
                           if isinstance(delivery, dict) else None,
                "marker_present": bool(marker_after.get("exists"))
                                   if isinstance(marker_after, dict) else None,
            })
        return feedback
