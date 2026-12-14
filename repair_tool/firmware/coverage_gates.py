"""Localization nomination, relocalization, and marker-evidence gating logic."""
from __future__ import annotations

from .coverage import (
    CONFIRMED_HANDLER_REFERENCE_KINDS,
    INPUT_LENGTH_CALLEE_NAMES,
    INPUT_LOOKUP_CALLEE_NAMES,
    MARKER_HANDLER_COVERAGE_LIMIT,
)
from .evidence import FATAL_COPY_CALLEE_NAMES
from .localization_helpers import (
    COMMAND_EXECUTION_CALLEE_TOKENS,
    binding_request_strings,
)
from .query import EvidenceSession
from .site_probes import STATE_STORE_CALLEE_NAMES
from .trigger import query_address


class CoverageGatesMixin:
    """Mixin providing marker handler gating and registration eligibility checks."""

    @classmethod
    def _priority_registration_reason(cls, coverage: dict) -> str | None:
        """Narrow a compact registration prompt using current neutral evidence."""
        gate = cls._marker_handler_gate(
            {"op": "localization_conclusion", "evidence": None}, coverage)
        priority = (
            gate.get("candidate_priority") if isinstance(gate, dict) else None)
        eligible = (
            priority.get("eligible_calls_hex")
            if isinstance(priority, dict) else None)
        if isinstance(priority, dict) and priority.get("basis") == (
                "model_returned_redirectable_direct_jal"):
            crash_route = coverage.get("crash_route")
            direct_calls = (
                crash_route.get("direct_jal_calls", [])
                if isinstance(crash_route, dict) else [])
            eligible = [
                item.get("site_hex") for item in direct_calls
                if isinstance(item, dict)
                and cls._query_address(item.get("site")) is not None
                and item.get("site_hex") is not None
            ]
        if not isinstance(eligible, list) or not eligible:
            return None
        excluded = {
            address for address in (
                cls._query_address(item)
                for item in [*coverage.get("rejected_sites", []),
                             *coverage.get("runtime_retired_sites", []),
                             *coverage.get("runtime_not_observed_sites", []),
                             *coverage.get("runtime_probe_only_sites", [])])
            if address is not None
        }
        eligible = [
            item for item in eligible
            if cls._query_address(item) not in excluded
        ]
        if not eligible:
            return None
        return ("The current evidence narrows registration to one exact "
                "listed address: "
                + ", ".join(str(item) for item in eligible))

    @classmethod
    def _ambiguous_argument_seed_sites(cls, coverage: dict) -> list[int]:
        """Return fatal sinks needing a read-only argument tie-break.

        Distance from a request-field materialization is only a search hint.
        Deterministic call_arguments answers can distinguish a sink bound to
        the confirmed field from unrelated render calls; registration itself
        remains model-owned and is never seeded.
        """
        if coverage.get("fault_outcome") != "fatal_exit":
            return []
        sites: set[int] = set()
        for handler in coverage.get("handlers", []):
            if not isinstance(handler, dict) or not handler.get("covered"):
                continue
            calls = handler.get("calls")
            if not isinstance(calls, list):
                continue
            confirmed_route = any(
                isinstance(source, dict)
                and source.get("reference_kind") in
                CONFIRMED_HANDLER_REFERENCE_KINDS
                for source in handler.get("sources", []))
            has_input_lookup = any(
                isinstance(call, dict)
                and str(call.get("callee") or "").lower()
                in INPUT_LOOKUP_CALLEE_NAMES
                for call in calls)
            if not (confirmed_route and has_input_lookup):
                continue
            for call in calls:
                if (not isinstance(call, dict)
                        or call.get("redirectable") is not True
                        or str(call.get("callee") or "").lower()
                        not in (FATAL_COPY_CALLEE_NAMES
                                | INPUT_LENGTH_CALLEE_NAMES)):
                    continue
                site = cls._query_address(call.get("vaddr"))
                if site is not None:
                    sites.add(site)
        crash_route = coverage.get("crash_route")
        crash_route = crash_route if isinstance(crash_route, dict) else {}
        route_calls = {address for address in (
            cls._query_address(item)
            for item in crash_route.get("eligible_calls", [])
        ) if address is not None}
        direct_jal_functions = {
            address for address in (
                cls._query_address(item)
                for item in crash_route.get("direct_jal_functions", []))
            if address is not None
        }
        # Direct helper calls come from a small complete function_calls page.
        # Do not mix them with unrelated upstream calls for sibling argument
        # comparisons; that can repeatedly revive runtime-retired sites.
        if not direct_jal_functions:
            sites.update(route_calls)
        else:
            sites.intersection_update(direct_jal_functions)
        sites.difference_update({
            address for address in (
                query_address(item)
                for item in [*coverage.get("rejected_sites", []),
                             *coverage.get("runtime_retired_sites", []),
                             *coverage.get("runtime_not_observed_sites", [])])
            if address is not None
        })
        known_arguments = coverage.get("call_arguments")
        known_arguments = (known_arguments
                           if isinstance(known_arguments, dict) else {})
        inspected_by_model = {
            address for address in (
                query_address(item.get("address"))
                for item in coverage.get("argument_flow_answers", []))
            if address is not None
        }
        if inspected_by_model:
            # The model deliberately inspected these sinks with a stronger
            # read-only query.  They no longer need sibling tie-breaking;
            # only sinks that received no argument evidence at all remain.
            sites.difference_update(inspected_by_model)
        if len(sites) > 1:
            missing = {site for site in sites
                       if site not in known_arguments}
            if missing:
                return sorted(missing)
            # Once every sibling has argument evidence, the normal exact-match
            # ranking can choose among them without another forced query.
            return []
        return sorted(sites) if len(sites) > 1 else []

    @classmethod
    def _known_arguments_do_not_bind_request(
            cls, site: int, coverage: dict,
            request_strings: set[str]) -> bool:
        """Treat completed non-matching argument evidence as non-priority."""
        arguments_by_site = coverage.get("call_arguments")
        arguments_by_site = (arguments_by_site
                             if isinstance(arguments_by_site, dict) else {})
        answer = arguments_by_site.get(site, [])
        if not isinstance(answer, list) or not answer:
            return False
        names: set[str] = set()
        for argument in answer:
            names.update(binding_request_strings(argument))
        return not (names & request_strings)

    @classmethod
    def _credible_registration_candidates(cls, coverage: dict) -> set[int]:
        """Sites strong enough to challenge an explicit model defeat.

        A runtime hit or an already completed request-field-to-argument chain
        is real localization evidence.  A merely redirectable static call is
        not; otherwise a speculative address can force the model back into the
        same rejected nomination after it correctly reports insufficient
        evidence.
        """
        rejected = {
            address for address in (
                cls._query_address(item)
                for item in [*coverage.get("rejected_sites", []),
                             *coverage.get("runtime_retired_sites", []),
                             *coverage.get("runtime_not_observed_sites", [])])
            if address is not None
        }
        runtime_hits = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("runtime_hit_sites", []))
            if address is not None
        } - rejected
        if runtime_hits:
            return runtime_hits
        confirmed_field_sites, _ = cls._gp_input_field_sink_candidates(
            coverage, rejected)
        return confirmed_field_sites

    @staticmethod
    def _runtime_probe_capacity_exhausted(coverage: dict) -> bool:
        """Whether untested probe-only sites remain but no testable call."""
        crash_route = coverage.get("crash_route")
        if not isinstance(crash_route, dict):
            return False
        rejected = {
            address for address in (
                query_address(item)
                for item in [*coverage.get("rejected_sites", []),
                             *coverage.get("runtime_retired_sites", []),
                             *coverage.get("runtime_not_observed_sites", [])])
            if address is not None
        }
        probe_only = {
            address for address in (
                query_address(item)
                for item in coverage.get("runtime_probe_only_sites", []))
            if address is not None
        }
        route_calls = {
            address for address in (
                query_address(item)
                for item in crash_route.get("eligible_calls", []))
            if address is not None
        }
        return bool(probe_only) and not bool(route_calls - rejected - probe_only)

    @classmethod
    def _probe_terminal_state(cls, coverage: dict) -> dict | None:
        """Classify a run where probe-only sites remain but none is usable."""
        if not cls._runtime_probe_capacity_exhausted(coverage):
            return None
        rejected = {
            address for address in (
                query_address(item)
                for item in [*coverage.get("rejected_sites", []),
                             *coverage.get("runtime_retired_sites", []),
                             *coverage.get("runtime_not_observed_sites", [])])
            if address is not None
        }
        tested_hits = {
            address for address in (
                query_address(item)
                for item in coverage.get("runtime_hit_sites", []))
            if address is not None
        } - rejected
        if tested_hits:
            return None
        controller_failures = coverage.get("source_boundary_controller_failures")
        if isinstance(controller_failures, list) and controller_failures:
            return {
                "reason": "controller_capacity_probe_failed",
                "controller_failure_sites": sorted({
                    address for address in (
                        query_address(item)
                        for item in controller_failures)
                    if address is not None
                }),
                "probe_only_sites": sorted({
                    address for address in (
                        query_address(item)
                        for item in coverage.get("runtime_probe_only_sites", []))
                    if address is not None
                }),
            }
        return {
            "reason": "runtime_probe_capacity_exhausted",
            "probe_only_sites": sorted({
                address for address in (
                    query_address(item)
                    for item in coverage.get("runtime_probe_only_sites", []))
                if address is not None
            }),
        }

    @classmethod
    def _crash_inline_copy_gate(cls, query: dict,
                                coverage: dict) -> dict | None:
        """Require neutral inline-copy facts before a weak crash sink choice."""
        if (query.get("op") != "register_patch_site"
                or coverage.get("fault_outcome") != "fatal_exit"):
            return None
        crash_route = coverage.get("crash_route")
        if not isinstance(crash_route, dict) or not crash_route.get("available"):
            return None
        site = cls._query_address(query.get("address") or query.get("site"))
        call_functions = crash_route.get("call_functions")
        call_function = (
            call_functions.get(site, call_functions.get(str(site)))
            if isinstance(call_functions, dict) else None)
        function_start = (
            cls._query_address(call_function)
            if site is not None else None)
        if function_start is None:
            return None
        inspected = {
            cls._query_address(item)
            for item in crash_route.get("inline_copy_functions", [])
        }
        if function_start in inspected:
            return None
        arguments = coverage.get("call_arguments")
        arguments = arguments if isinstance(arguments, dict) else {}
        site_arguments = arguments.get(site, [])
        if not isinstance(site_arguments, list):
            site_arguments = []
        request_strings = {
            text for source in coverage.get("handlers", [])
            if isinstance(source, dict)
            for text in (
                item.get("request_string")
                for item in source.get("sources", [])
                if isinstance(item, dict))
            if isinstance(text, str)
        }
        binds_request = False
        weak_origin = False
        for argument in site_arguments:
            if not isinstance(argument, dict):
                continue
            if binding_request_strings(argument) & request_strings:
                binds_request = True
            if argument.get("kind") in {"unknown", "memory_load",
                                        "register_offset"}:
                weak_origin = True
        if binds_request or not weak_origin:
            return None
        fatal_sinks = FATAL_COPY_CALLEE_NAMES | STATE_STORE_CALLEE_NAMES
        call_is_fatal = False
        for handler in coverage.get("handlers", []):
            if not isinstance(handler, dict) or not isinstance(
                    handler.get("calls"), list):
                continue
            for call in handler["calls"]:
                if (isinstance(call, dict)
                        and cls._query_address(call.get("vaddr")) == site
                        and call.get("redirectable") is True
                        and str(call.get("callee") or "").lower()
                        in fatal_sinks):
                    call_is_fatal = True
                    break
            if call_is_fatal:
                break
        if not call_is_fatal:
            return None
        return {
            "stage_category": "crash_inline_copy_recovery_required",
            "error": (
                "The recovered crash function contains a fatal call whose "
                "argument origins do not establish the confirmed request "
                "field; inspect its bounded inline copy sequence first"),
            "submitted_query": EvidenceSession.compact_query(query),
            "required_queries": [{
                "op": "inline_copy_sequence",
                "address": function_start,
                "address_hex": f"0x{function_start:08x}",
                "max_instructions": 128,
            }],
            "rule": (
                "Run the listed read-only query on the function already "
                "returned by your own evidence, compare inline stores, loop "
                "backedges and direct helpers with the crash context, then "
                "either register an exact redirectable call justified by "
                "that evidence or report localization failure. Inline "
                "stores are not patch sites; direct JALs are eligible only "
                "when redirectable is true."),
            "budget_charged": False,
        }

    @staticmethod
    def _record_rejected_nomination(attempts: dict[int, int], query: dict,
                                    gate: dict) -> dict | None:
        """Count an exact rejected nomination and stop the second repeat."""
        if gate.get("stage_category") not in {
                "previously_semantically_rejected_site",
                "patch_site_runtime_not_observed",
                "runtime_probe_capacity_exhausted"}:
            return None
        site = query_address(
            query.get("address") or query.get("site"))
        if site is None:
            return None
        attempts[site] = attempts.get(site, 0) + 1
        if attempts[site] < 2:
            return None
        return {
            **gate,
            "stage_category": "repeated_rejected_patch_site",
            "error": (
                "The model nominated the same rejected exact site twice; "
                "stop renominating it"),
            "rejected_sites": [
                f"0x{item:08x}" for item in sorted(attempts)
            ],
        }

    @staticmethod
    def _source_normalizer_required_queries(sites: set[int]) -> dict:
        """Force registration of an unregistered confirmed lookup boundary.

        A site-contract rejection used to leave the model with a list of
        eligible sinks but no controller-directed next action, so a model that
        had already semantically rejected the sink layer re-nominated it and
        exhausted the localization budget (DCS-960L CVE-2024-48168).  When a
        confirmed request-source lookup is still unregistered, that exact
        registration becomes the required query.
        """
        if not sites:
            return {}
        return {
            "required_queries": [{
                "op": "register_patch_site",
                "address": f"0x{site:08x}",
            } for site in sorted(sites)],
            "controller_directed_rule": (
                "A confirmed request-source lookup boundary is still "
                "unregistered. Register the exact listed address first; do "
                "not re-nominate a rejected sink or an unlisted call."),
        }

    @classmethod
    def _marker_handler_gate(cls, query: dict, coverage: dict) -> dict | None:
        """Return controller feedback for a query that bypasses coverage."""
        if not coverage.get("active"):
            return None
        inline_gate = cls._crash_inline_copy_gate(query, coverage)
        if inline_gate is not None:
            return inline_gate
        escalation = coverage.get("source_first_escalation")
        if isinstance(escalation, dict):
            exact = escalation.get("required_exact_site")
            exact_site = cls._query_address(
                exact.get("site") if isinstance(exact, dict) else None)
            unprobed_sink_sites = {
                cls._query_address(item.get("site"))
                for item in escalation.get("unprobed_crash_function_sinks", [])
                if isinstance(item, dict)}
            unprobed_sink_sites.discard(None)
            query_site = cls._query_address(
                query.get("address") or query.get("site"))
            if (query.get("op") in {"register_patch_site", "call_arguments",
                                    "disassemble"}
                    and query_site in unprobed_sink_sites):
                return None
            for action in escalation.get("allowed_actions", []):
                if (isinstance(action, dict)
                        and query.get("op") == action.get("op")
                        and query_site is not None
                        and query_site == cls._query_address(
                            exact_site if action.get("op") ==
                            "register_patch_site"
                            else action.get("site"))):
                    return None
            if query.get("op") == "register_patch_site":
                constraints = escalation.get("shared_constraints")
                constraints = (constraints if isinstance(constraints, dict)
                               else {})
                retired = {
                    address for address in (
                        cls._query_address(item)
                        for item in coverage.get("runtime_retired_sites", []))
                    if address is not None
                }
                return {
                    "stage_category": "source_boundary_registration_required",
                    "error": (
                        "Downstream copies were contradicted by runtime "
                        "evidence; source-boundary escalation is active"),
                    "submitted_query": EvidenceSession.compact_query(query),
                    "required_exact_site": exact,
                    "retired_sites": [
                        f"0x{item:08x}" for item in sorted(retired)],
                    "shared_constraints": constraints,
                    "infrastructure_pending": escalation.get(
                        "infrastructure_pending"),
                    "rule": (
                        "Register the exact listed lookup boundary address, "
                        "or report a concrete contradiction in the shared "
                        "constraint ledger; do not nominate another "
                        "downstream copy"),
                    "budget_charged": False,
                }
            if query.get("op") == "localization_conclusion":
                return {
                    "stage_category": "source_boundary_registration_required",
                    "error": (
                        "Source-boundary escalation is active and has an "
                        "exact unexpired lookup site"),
                    "submitted_query": EvidenceSession.compact_query(query),
                    "required_exact_site": exact,
                    "shared_constraints": escalation.get("shared_constraints"),
                    "rule": (
                        "Register the exact listed lookup boundary address; "
                        "a broad conclusion cannot retire it"),
                    "budget_charged": False,
                }
        handlers = coverage.get("handlers", [])
        crash_route_for_empty = (
            coverage.get("crash_route")
            if isinstance(coverage.get("crash_route"), dict) else {})
        capability_calls_for_empty = {
            address for address in (
                cls._query_address(item.get("site"))
                for item in crash_route_for_empty.get(
                    "patch_site_capability_index", [])
                if isinstance(item, dict))
            if address is not None
        }
        has_arbitration_state = any(coverage.get(key) for key in (
            "rejected_sites", "runtime_retired_sites",
            "runtime_not_observed_sites", "runtime_probe_only_sites",
            "runtime_block_only_retired_sites",
            "runtime_structured_normalization_eligible_sites"))
        if (query.get("op") in {"register_patch_site",
                                "localization_conclusion"}
                and not handlers
                and not crash_route_for_empty.get("eligible_calls")
                and not capability_calls_for_empty
                and not has_arbitration_state):
            return None
        if query.get("op") in {"inline_copy_sequence", "argument_flow"}:
            crash_route = coverage.get("crash_route")
            crash_route = crash_route if isinstance(crash_route, dict) else {}
            direct_jal_functions = {
                address for address in (
                    cls._query_address(item)
                    for item in crash_route.get("direct_jal_functions", []))
                if address is not None
            }
            query_address = cls._query_address(
                query.get("address") or query.get("function")
                or query.get("site"))
            recovered_functions = {
                address for address in (
                    cls._query_address(item.get("start"))
                    if isinstance(item, dict) else None
                    for item in crash_route.get("recovered_functions", []))
                if address is not None
            }
            capability_calls = {
                address for address in (
                    cls._query_address(item.get("site"))
                    for item in crash_route.get(
                        "patch_site_capability_index", [])
                    if isinstance(item, dict))
                if address is not None
            }
            call_functions = {
                address for address in (
                    cls._query_address(item)
                    for item in crash_route.get("call_functions", {}).values()
                ) if address is not None
            }
            if query_address in (
                    direct_jal_functions | recovered_functions
                    | capability_calls | call_functions):
                return None
        hard_rejected_sites = {
            address for address in (
                cls._query_address(item)
                for item in [*coverage.get("rejected_sites", []),
                             *coverage.get("runtime_retired_sites", []),
                             *coverage.get("runtime_not_observed_sites", [])])
            if address is not None
        }
        rejected_sites = hard_rejected_sites | {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("runtime_probe_only_sites", []))
            if address is not None
        }
        if query.get("op") in {
                "register_patch_site", "localization_conclusion"}:
            query_site = cls._query_address(
                query.get("address") or query.get("site"))
            confirmed_source_normalizer_sites = {
                address for address in (
                    cls._query_address(item.get("site"))
                    for dataflow in coverage.get(
                        "request_source_dataflows", [])
                    if isinstance(dataflow, dict)
                    and dataflow.get("decision") == "direct_source_available"
                    for item in dataflow.get(
                        "candidate_source_normalizers", [])
                    if isinstance(item, dict))
                if address is not None
            }
            registered_sites = {
                address for address in (
                    cls._query_address(item)
                    for item in coverage.get("registered_sites", []))
                if address is not None
            }
            allowed_source_registrations = (
                ({query_site} & confirmed_source_normalizer_sites
                 if query_site is not None else set())
                if query.get("op") == "register_patch_site"
                else registered_sites & confirmed_source_normalizer_sites)
            if (allowed_source_registrations
                    and not (allowed_source_registrations & rejected_sites)):
                return None
        block_only_retired = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get(
                    "runtime_block_only_retired_sites", []))
            if address is not None
        }
        structured_eligible = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get(
                    "runtime_structured_normalization_eligible_sites", []))
            if address is not None
        }
        query_site = cls._query_address(
            query.get("address") or query.get("site"))
        if (query.get("op") == "register_patch_site"
                and query_site in block_only_retired
                and query_site not in rejected_sites
                and query_site in structured_eligible):
            return None
        if (query.get("op") == "register_patch_site"
                and query_site in hard_rejected_sites):
            capacity_established = {
                address for address in (
                    cls._query_address(item) for item in coverage.get(
                        "controller_capacity_established_sites", []))
                if address is not None
            }
            if query_site in capacity_established:
                # The semantic rejection said the layer lacked capacity
                # evidence; the controller probe has since established it,
                # so the site is re-registrable with a real bound.
                return None
            return {
                "stage_category": "previously_semantically_rejected_site",
                "error": ("This exact site was already rejected because its "
                          "call layer could not preserve required behavior"),
                "submitted_query": EvidenceSession.compact_query(query),
                "rejected_sites": [
                    f"0x{item:08x}" for item in sorted(rejected_sites)
                ],
                **({"eligible_fatal_sink_calls": [
                    f"0x{item:08x}" for item in sorted({
                        address for address in (
                            cls._query_address(item)
                            for item in coverage.get("crash_route", {}).get(
                                "eligible_calls", []))
                        if address is not None
                    } - rejected_sites)
                ]} if isinstance(coverage.get("crash_route"), dict) else {}),
                "rule": ("Do not register this address again. Find a fresh "
                         "redirectable guard/sink with evidence, or conclude "
                         "that no deployable alternative exists"),
                "budget_charged": False,
            }
        if coverage.get("route_seed_required"):
            seed_terms = [
                str(item) for item in coverage.get("route_seed_terms", [])
                if isinstance(item, str) and item]
            text = str(query.get("text") or "").lower()
            if query.get("op") == "ascii_search" and any(
                    term.lower() in text or text in term.lower()
                    for term in seed_terms):
                return None
            if query.get("op") in {"diagnostic_list", "diagnostic_detail"}:
                return None
            crash_route = coverage.get("crash_route")
            crash_route = crash_route if isinstance(crash_route, dict) else {}
            route_addresses = {
                address for address in (
                    cls._query_address(item)
                    for item in crash_route.get("addresses", []))
                if address is not None
            }
            route_functions = {
                address for address in (
                    cls._query_address(item.get("start"))
                    if isinstance(item, dict) else None
                    for item in crash_route.get("recovered_functions", []))
                if address is not None
            }
            route_calls = {
                address for address in (
                    cls._query_address(item)
                    for item in crash_route.get("eligible_calls", []))
                if address is not None
            }
            capability_calls = {
                address for address in (
                    cls._query_address(item.get("site"))
                    for item in crash_route.get(
                        "patch_site_capability_index", [])
                    if isinstance(item, dict))
                if address is not None
            }
            query_address = cls._query_address(
                query.get("address") or query.get("function")
                or query.get("site"))
            if query.get("op") in {
                    "containing_function", "function_calls", "disassemble"} \
                    and query_address in (route_addresses | route_functions):
                return None
            if query.get("op") in {
                    "call_arguments", "elf_bytes", "register_patch_site"} \
                    and query_address in (route_calls | capability_calls):
                return None
            return {
                "stage_category": "fatal_route_seed_required",
                "error": ("A confirmed multi-step fault exposes a route field "
                          "that grew abnormally before the crash. Query a "
                          "supplied crash address or search a matching "
                          "request string before broader ELF investigation"),
                "submitted_query": EvidenceSession.compact_query(query),
                "required_queries": [{
                    "op": "ascii_search",
                    "text": term,
                } for term in seed_terms],
                "rule": ("First use an exact supplied PC/RA query point, or "
                         "search one listed neutral request string and follow "
                         "its data references. These are query seeds, not "
                         "patch addresses or conclusions."),
                "budget_charged": False,
            }
        pending_reference_addresses = set(
            cls._query_address(item)
            for item in coverage.get("pending_reference_addresses", []))
        reference_prologue_addresses = set(
            cls._query_address(item)
            for item in coverage.get("reference_prologue_addresses", []))
        gp_handler_covered = any(
            item.get("covered") and any(
                source.get("reference_kind") in {
                    "gp_base_offset", "gp_base_addend"}
                for source in item.get("sources", [])
                if isinstance(source, dict))
            for item in coverage.get("handlers", [])
            if isinstance(item, dict))
        uncovered = [item for item in coverage.get("handlers", [])
                     if isinstance(item, dict) and not item.get("covered")]
        uncovered_gp_handlers = [
            item for item in uncovered
            if any(source.get("reference_kind") in
                   CONFIRMED_HANDLER_REFERENCE_KINDS
                   for source in item.get("sources", [])
                   if isinstance(source, dict))]
        fatal_registration = (
            query.get("op") in {"register_patch_site",
                                "localization_conclusion"}
            and coverage.get("fault_outcome") == "fatal_exit")
        if not uncovered and (gp_handler_covered
                              or not pending_reference_addresses - {None}) \
                and not fatal_registration:
            return None
        # Every nearby handler is already covered and the model has an
        # accepted registration to conclude on: there is nothing left for
        # the coverage gate to demand.  Falling through with an empty
        # ``uncovered`` list produced a "cover the handlers" rejection whose
        # ``required_queries`` was empty, and glm-5.3 then wandered to
        # unrelated addresses until the budget ran out (DCS-960L 44589).
        if not uncovered and query.get("op") == "localization_conclusion":
            registered = {
                address for address in (
                    cls._query_address(item)
                    for item in coverage.get("registered_sites", []))
                if address is not None}
            if registered and not (registered & rejected_sites):
                return None
        crash_route = coverage.get("crash_route")
        crash_route = crash_route if isinstance(crash_route, dict) else {}
        route_addresses = ({
            address for address in (
                cls._query_address(item)
                for item in crash_route.get("addresses", []))
            if address is not None
        } if crash_route.get("available") else set())
        route_functions = {
            address for address in (
                cls._query_address(item.get("start"))
                if isinstance(item, dict) else None
                for item in crash_route.get("recovered_functions", []))
            if address is not None
        }
        route_calls = {
            address for address in (
                cls._query_address(item)
                for item in crash_route.get("eligible_calls", []))
            if address is not None
        }
        capability_calls = {
            address for address in (
                cls._query_address(item.get("site"))
                for item in crash_route.get(
                    "patch_site_capability_index", [])
                if isinstance(item, dict))
            if address is not None
        }
        probe_only = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("runtime_probe_only_sites", []))
            if address is not None
        }
        if query.get("op") == "register_patch_site":
            query_site = cls._query_address(
                query.get("address") or query.get("site"))
            if query_site in probe_only and query_site not in route_calls:
                return {
                    "stage_category": "runtime_probe_capacity_exhausted",
                    "error": (
                        "Runtime probe capacity is exhausted; this site was "
                        "not tested and cannot be nominated in this run"),
                    "submitted_query": EvidenceSession.compact_query(query),
                    **({"eligible_fatal_sink_calls": [
                        f"0x{item:08x}" for item in sorted(
                            route_calls - rejected_sites - probe_only)
                    ]} if route_calls - rejected_sites - probe_only else {}),
                    "rule": (
                        "Do not nominate another untested site. Prefer a "
                        "listed call already confirmed by a runtime hit; if "
                        "none remains, report insufficient evidence"),
                    "budget_charged": False,
                }
        query_address = cls._query_address(
            query.get("address") or query.get("function")
            or query.get("site"))
        if route_addresses or route_functions or route_calls:
            if query.get("op") in {
                    "containing_function", "disassemble", "function_calls"} and (
                    query_address in route_addresses
                    or query_address in route_functions):
                return None
            if query.get("op") in {
                    "call_arguments", "disassemble", "elf_bytes"} and \
                    query_address in (route_calls | capability_calls):
                return None
        elif query.get("op") in {"inline_copy_sequence", "argument_flow"}:
            capability_calls = {
                address for address in (
                    cls._query_address(item.get("site"))
                    for item in crash_route.get(
                        "patch_site_capability_index", [])
                    if isinstance(item, dict))
                if address is not None
            }
            if query_address in capability_calls:
                return None
        allowed_addresses = {item.get("address") for item in uncovered}
        incomplete_handlers = [
            item for item in uncovered_gp_handlers
            if isinstance(item.get("pending_pagination"), dict)
            and type(item["pending_pagination"].get("offset")) is int
        ]
        if query.get("op") == "register_patch_site" and incomplete_handlers:
            first = incomplete_handlers[0]
            return {
                "stage_category": "function_calls_page_continuation_required",
                "error": ("A recovered handler still has an incomplete broad "
                          "function_calls page; finish it before nomination"),
                "submitted_query": EvidenceSession.compact_query(query),
                "required_queries": [{
                    "op": "function_calls",
                    "address": first["address"],
                    "address_hex": f"0x{first['address']:08x}",
                    "offset": first["pending_pagination"]["offset"],
                }],
                "rule": ("Continue every listed page before registering a "
                         "site or submitting a conclusion"),
                "budget_charged": False,
            }
        if query.get("op") == "containing_function" and \
                query_address in pending_reference_addresses:
            return None
        if query.get("op") == "function_calls" and \
                query_address in reference_prologue_addresses:
            return None
        if query.get("op") == "function_calls":
            address = cls._query_address(
                query.get("address") or query.get("function")
                or query.get("site"))
            if address in allowed_addresses:
                handler = next((item for item in uncovered
                                if item.get("address") == address), {})
                pending = (handler.get("pending_pagination")
                           if isinstance(handler, dict) else None)
                filtered = isinstance(query.get("contains"), str) and bool(
                    query.get("contains", "").strip())
                query_offset = query.get("offset", 0)
                if (pending is None or filtered
                        or query_offset == pending.get("offset")):
                    return None
                return {
                    "stage_category":
                        "function_calls_page_continuation_required",
                    "error": ("The handler function_calls page was "
                              "truncated; continue at the listed next "
                              "offset before registering a site"),
                    "submitted_query": EvidenceSession.compact_query(query),
                    "required_queries": [{
                        "op": "function_calls", "address": address,
                        "address_hex": f"0x{address:08x}",
                        "offset": pending.get("offset"),
                    }],
                    "rule": ("Continue the exact page, or use a decisive "
                             "contains filter that returns a call"),
                    "budget_charged": False,
                }
        if coverage.get("fault_outcome") == "fatal_exit":
            sink_suggestion = (
                "contains=strcpy, sprintf, snprintf, memcpy, buffer_copy, "
                "or nvram_set; use one decisive filter per query")
        else:
            sink_suggestion = "contains=system or another decisive sink filter"
        ambiguous_argument_sites = (
            cls._ambiguous_argument_seed_sites(coverage)
            if query.get("op") in {"register_patch_site",
                                   "localization_conclusion"}
            and coverage.get("fault_outcome") == "fatal_exit" else [])
        # Sibling tie-breaking is decided entirely by
        # _ambiguous_argument_seed_sites: a sink the model inspected with
        # argument_flow is removed there.  The call_arguments map must not
        # be consulted here, because the controller also seeds it with
        # exact-site answers the model never asked for; treating those as
        # "compared" would let a registration skip the comparison.
        if ambiguous_argument_sites:
            return {
                "stage_category": "fatal_sink_arguments_required",
                "error": ("A recovered crash route contains multiple "
                          "redirectable writes whose argument origins are "
                          "not yet compared"),
                "submitted_query": EvidenceSession.compact_query(query),
                "required_queries": [{
                    "op": "call_arguments", "address": site,
                    "address_hex": f"0x{site:08x}",
                } for site in ambiguous_argument_sites[:8]],
                "rule": ("Inspect every listed sibling write before "
                         "registering one; an earlier field-bound write is "
                         "preferable to a later copy of the same value"),
                "budget_charged": False,
            }
        priority_calls, _ = (
            cls._gp_input_field_sink_candidates(coverage, rejected_sites)
            if coverage.get("fault_outcome") == "fatal_exit" else (set(), None))
        runtime_not_observed = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("runtime_not_observed_sites", []))
            if address is not None
        }
        runtime_retired = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("runtime_retired_sites", []))
            if address is not None
        }
        runtime_dominating_calls = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get("runtime_dominating_sites", []))
            if address is not None
            and address not in rejected_sites
            and address not in runtime_retired
            and address not in runtime_not_observed
        }
        evidence_bound_calls = {
            address for address in (
                cls._query_address(item)
                for item in coverage.get(
                    "evidence_bound_registration_sites", []))
            if address is not None
            and address not in rejected_sites
            and address not in runtime_retired
            and address not in runtime_not_observed
        } | runtime_dominating_calls
        priority_calls = {
            item for item in priority_calls if item not in rejected_sites}
        priority_calls -= runtime_not_observed
        query_address_for_followup = cls._query_address(
            query.get("address") or query.get("site"))
        if (query.get("op") == "call_arguments"
                and query_address_for_followup in priority_calls):
            # An ambiguous GP-proximity ranking is not enough for a forced
            # nomination; let the model inspect the exact listed call first.
            return None
        eligible_fatal_calls: set[int] = set()
        eligible_fatal_calls.update(evidence_bound_calls)
        priority_evidence: dict | None = None
        capability_calls = set()
        capability_eligible_calls = set()
        side_complete_eligible_calls = set()
        for candidate in crash_route.get(
                "patch_site_capability_index", []):
            if not isinstance(candidate, dict):
                continue
            address = cls._query_address(candidate.get("site"))
            if address is not None:
                capability_calls.add(address)
                if "registration_eligible" not in candidate:
                    # Coverage fixtures and persisted prompts may predate the
                    # explicit per-candidate state.  Apply the same annotation
                    # before deciding, rather than treating an old candidate
                    # as architecturally ineligible.
                    cls._annotate_patch_site_capabilities(coverage)
                if candidate.get("registration_eligible") is True:
                    capability_eligible_calls.add(address)
        capability_evidence = {
            "basis": "model_visible_patch_site_capability_index",
            "selection_basis": (
                "controller_priority_orders_but_does_not_exclude"),
            "eligible_calls_hex": [],
        }
        if query.get("op") in {"register_patch_site",
                               "localization_conclusion"} and \
                coverage.get("fault_outcome") == "fatal_exit":
            fatal_sinks = FATAL_COPY_CALLEE_NAMES
            state_sinks = STATE_STORE_CALLEE_NAMES
            priority_calls, priority_evidence = (
                cls._gp_input_field_sink_candidates(
                    coverage, rejected_sites))
            priority_calls = {
                item for item in priority_calls
                if item not in rejected_sites
                and item not in runtime_not_observed
            }
            if priority_calls:
                priority_evidence = {
                    **priority_evidence,
                    "eligible_calls_hex": [
                        f"0x{item:08x}" for item in sorted(priority_calls)
                    ],
                }
            for item in coverage.get("handlers", []):
                request_strings = {
                    str(source.get("request_string"))
                    for source in item.get("sources", [])
                    if isinstance(source, dict)
                    and isinstance(source.get("request_string"), str)
                }
                gp_routed = any(
                    source.get("reference_kind") in
                    CONFIRMED_HANDLER_REFERENCE_KINDS
                    for source in item.get("sources", [])
                    if isinstance(source, dict))
                if gp_routed and item.get("covered") and isinstance(
                        item.get("calls"), list):
                    calls = item["calls"]
                    has_input_lookup = any(
                        isinstance(call, dict)
                        and str(call.get("callee") or "").lower()
                        in INPUT_LOOKUP_CALLEE_NAMES
                        for call in calls)
                    for call in calls:
                        callee = str(call.get("callee") or "").lower()
                        fatal_eligible = (
                            callee in fatal_sinks
                            or (has_input_lookup
                                and callee in state_sinks))
                        if not isinstance(call, dict) or \
                                not fatal_eligible or \
                                call.get("redirectable") is not True:
                            continue
                        address = cls._query_address(call.get("vaddr"))
                        if address is not None:
                            if cls._known_arguments_do_not_bind_request(
                                    address, coverage, request_strings):
                                continue
                            # A semantically rejected call layer is not an
                            # eligible relocalization target even when its
                            # instruction shape remains redirectable.
                            address = (address if address not in rejected_sites
                                       else None)
                            if address is None:
                                continue
                            eligible_fatal_calls.add(address)
                if not item.get("covered") or not isinstance(
                        item.get("function"), dict):
                    continue
                function = item["function"]
                calls = item.get("calls")
                if not isinstance(calls, list):
                    continue
                has_input_lookup = any(
                    isinstance(call, dict)
                    and str(call.get("callee") or "").lower() in INPUT_LOOKUP_CALLEE_NAMES
                    for call in calls)
                for source in item.get("sources", []):
                    if not isinstance(source, dict):
                        continue
                    anchor = cls._query_address(
                        source.get("string_word_vaddr"))
                    table = cls._query_address(source.get("table_address"))
                    source_direction = cls._query_address(
                        source.get("handler_word_vaddr"))
                    if anchor is None or table is None or \
                            source_direction is None:
                        continue
                    side = 1 if source_direction > anchor else -1
                    same_side_complete = True
                    for other in coverage.get("handlers", []):
                        if not isinstance(other, dict):
                            continue
                        for other_source in other.get("sources", []):
                            if not isinstance(other_source, dict):
                                continue
                            other_anchor = cls._query_address(
                                other_source.get("string_word_vaddr"))
                            other_table = cls._query_address(
                                other_source.get("table_address"))
                            other_direction = cls._query_address(
                                other_source.get("handler_word_vaddr"))
                            if (other_anchor != anchor
                                    or other_table != table
                                    or other_direction is None
                                    or (1 if other_direction > other_anchor
                                        else -1) != side
                                    or other.get("covered")):
                                continue
                            same_side_complete = False
                            break
                        if not same_side_complete:
                            break
                    if same_side_complete:
                        for call in calls:
                            callee = str(call.get("callee") or "").lower()
                            fatal_eligible = (
                                callee in fatal_sinks
                                or (has_input_lookup and callee in state_sinks))
                            if not isinstance(call, dict) or \
                                    not fatal_eligible or \
                                    call.get("redirectable") is not True:
                                continue
                            address = cls._query_address(call.get("vaddr"))
                            if address is not None:
                                if cls._known_arguments_do_not_bind_request(
                                        address, coverage, request_strings):
                                    continue
                                address = (
                                    address if address not in rejected_sites
                                    else None)
                                if address is None:
                                    continue
                                eligible_fatal_calls.add(address)
                                side_complete_eligible_calls.add(address)
            if route_calls:
                # A redirectable copy sink recovered inside the function that
                # contains the fatal PC is more decisive than an earlier
                # ambiguous input lookup.  This prevents rejected lookup
                # normalizers from hiding the actual crash-route write.
                eligible_fatal_calls.update(route_calls)
            elif priority_calls:
                # Confirmed request-field -> input lookup -> write chains are
                # stronger than render-only format calls discovered elsewhere.
                eligible_fatal_calls = priority_calls
            if not eligible_fatal_calls and not uncovered:
                # Plugins / dlopen modules (empty handlers, no crash_route):
                # allow redirectable fatal/copy/lookup calls inspected by model.
                eligible_fatal_calls.update(
                    addr for addr in (
                        cls._query_address(item)
                        for item in coverage.get("model_inspected_fatal_calls", []))
                    if addr is not None)
            # With neither a crash-route sink nor a stronger field-bound
            # chain, retain the covered-handler fatal-call fallback for legacy
            # render-only format sites.
            eligible_fatal_calls = {
                item for item in eligible_fatal_calls | capability_eligible_calls
                if item not in rejected_sites
                and item not in runtime_not_observed
            }
            capability_evidence["eligible_calls_hex"] = [
                f"0x{item:08x}" for item in sorted(eligible_fatal_calls)]
            priority_evidence = (
                {**priority_evidence,
                 "all_capability_calls_hex": (
                     capability_evidence["eligible_calls_hex"])}
                if priority_evidence is not None else capability_evidence)
            if (query.get("op") == "register_patch_site"
                    and query_site is not None
                    and query_site not in confirmed_source_normalizer_sites
                    and not uncovered
                    and not eligible_fatal_calls):
                covered_candidates = sorted(
                    route_calls - rejected_sites - runtime_not_observed)
                nearest = min(
                    (covered_candidates or route_calls),
                    key=lambda item: abs(item - query_site),
                    default=None)
                return {
                    "stage_category": "site_contract_mismatch",
                    "error": (
                        "All recovered request handlers are covered, but "
                        "the submitted address 0x{:08x} is not a registerable "
                        "call: it has neither a confirmed request-source "
                        "lookup nor an eligible fatal/capacity call covered "
                        "by your queries").format(query_site),
                    "submitted_query": EvidenceSession.compact_query(query),
                    "confirmed_source_normalizers": [
                        f"0x{item:08x}" for item in sorted(
                            confirmed_source_normalizer_sites - rejected_sites)
                    ],
                    **cls._source_normalizer_required_queries(
                        confirmed_source_normalizer_sites - rejected_sites),
                    **({"covered_registerable_calls": [
                        f"0x{item:08x}"
                        for item in covered_candidates[:16]]}
                       if covered_candidates else {}),
                    **({"nearest_covered_call": {
                        "address_hex": f"0x{nearest:08x}",
                        "offset_from_submitted": query_site - nearest,
                    }} if nearest is not None else {}),
                    "rule": (
                        "Submit register_patch_site with the exact initial "
                        "lw $t9 address of a listed covered call (not the "
                        "jalr or delay slot). If no call is listed, run "
                        "function_calls on the function containing the fault "
                        "with a decisive contains filter, or argument_flow on "
                        "the exact call address; then register it"),
                    "budget_charged": False,
                }
            site = cls._query_address(query.get("address") or query.get("site"))
            cited_evidence = query.get("evidence")
            cited_sites = [
                addr for addr in (
                    cls._query_address(item)
                    for item in (query.get("sites") or []))
                if addr is not None
            ]
            evidence_bound_registration_allowed = (
                (query.get("op") == "register_patch_site"
                 and site in evidence_bound_calls)
                or (query.get("op") == "localization_conclusion"
                    and bool(cited_sites)
                    and all(
                        addr in (evidence_bound_calls
                                 | side_complete_eligible_calls)
                        for addr in cited_sites)))
            generic_registration_allowed = (
                evidence_bound_registration_allowed
                or site in side_complete_eligible_calls
                or (not uncovered_gp_handlers
                and (bool(priority_calls or route_calls
                          or eligible_fatal_calls)
                     or not uncovered)))
            # An evidence-bound exact site has already satisfied the stronger
            # contract: redirectable indirect-call shape plus established
            # destination capacity.  Do not let the broader handler-sweep
            # fallback veto it; candidate semantics and runtime verification
            # remain mandatory.
            if evidence_bound_registration_allowed:
                return None
            if ((query.get("op") == "register_patch_site"
                 and site in eligible_fatal_calls)
                    or (query.get("op") == "localization_conclusion"
                        and isinstance(cited_evidence, list)
                        and cited_evidence and eligible_fatal_calls)) \
                    and generic_registration_allowed:
                return None
            if query.get("op") == "localization_conclusion" and \
                    eligible_fatal_calls and generic_registration_allowed:
                return {
                    "stage_category": "fatal_sink_registration_required",
                    "error": ("A redirectable fatal-sink call is available, "
                              "but no patch site was registered"),
                    "submitted_query": EvidenceSession.compact_query(query),
                    "eligible_fatal_sink_calls": [
                        f"0x{item:08x}"
                        for item in sorted(eligible_fatal_calls)
                    ],
                    **({"candidate_priority": priority_evidence}
                       if priority_evidence else {}),
                    "rule": ("register_patch_site one exact listed call "
                             "address, then cite its returned evidence id in "
                             "the final conclusion"),
                    "budget_charged": False,
                }
            if (query.get("op") == "register_patch_site"
                    and coverage.get("fault_outcome") == "fatal_exit"
                    and eligible_fatal_calls and not uncovered):
                return {
                    "stage_category": "site_contract_mismatch",
                    "error": (
                        "The submitted address {:s} is not one of the exact "
                        "redirectable calls returned by the evidence queries"
                    ).format(
                        f"0x{query_site:08x}" if query_site is not None
                        else repr(query.get("address") or query.get("site"))),
                    "submitted_query": EvidenceSession.compact_query(query),
                    "eligible_fatal_sink_calls": [
                        f"0x{item:08x}"
                        for item in sorted(eligible_fatal_calls)
                    ],
                    **cls._source_normalizer_required_queries(
                        confirmed_source_normalizer_sites - rejected_sites),
                    **({"candidate_priority": priority_evidence}
                       if priority_evidence else {}),
                    **({"nearest_eligible_call": {
                        "address_hex": f"0x{min(eligible_fatal_calls, key=lambda item: abs(item - query_site)):08x}",
                        "offset_from_submitted": (
                            query_site - min(
                                eligible_fatal_calls,
                                key=lambda item: abs(item - query_site))),
                    }} if query_site is not None else {}),
                    "rule": ("Register the exact initial lw $t9 address of "
                             "one listed call (not its jalr or delay slot). "
                             "If a filtered function_calls page was "
                             "truncated, query next_offset or a different "
                             "decisive sink filter; then inspect "
                             "call_arguments."),
                    "budget_charged": False,
                }
        required = [{
            "op": "function_calls",
            "address": item["address"],
            "address_hex": item.get(
                "address_hex", f"0x{item['address']:08x}"),
            "suggested": sink_suggestion,
            **({"offset": item["pending_pagination"]["offset"]}
               if isinstance(item.get("pending_pagination"), dict)
               and type(item["pending_pagination"].get("offset")) is int
               else {}),
        } for item in uncovered]
        if not required:
            pending_addrs = sorted(
                addr for addr in pending_reference_addresses if addr is not None)
            if pending_addrs:
                required = [{
                    "op": "containing_function",
                    "address": addr,
                    "address_hex": f"0x{addr:08x}",
                } for addr in pending_addrs[:MARKER_HANDLER_COVERAGE_LIMIT]]
            else:
                prologue_addrs = sorted(
                    addr for addr in reference_prologue_addresses if addr is not None)
                required = [{
                    "op": "function_calls",
                    "address": addr,
                    "address_hex": f"0x{addr:08x}",
                    "suggested": sink_suggestion,
                } for addr in prologue_addrs[:MARKER_HANDLER_COVERAGE_LIMIT]]
        if not required and query.get("op") not in {
                "register_patch_site", "localization_conclusion"}:
            return None
        needs_containing = bool(
            required and required[0].get("op") == "containing_function")
        return {
            "stage_category": "marker_handler_coverage_required",
            "error": (
                "Recovered request-string references have not been resolved "
                "to their containing executable handlers"
                if needs_containing else
                "Nearby executable handlers recovered from a confirmed "
                "request string have not been covered by function_calls"),
            "submitted_query": EvidenceSession.compact_query(query),
            "required_queries": required,
            **({"crash_route_guidance": (
                "A bound external crash context is available. Query "
                "containing_function or function_calls at the supplied PC/RA "
                "first; only exact redirectable calls returned by that "
                "function_calls answer may later be registered. The nearby "
                "handler list remains a fallback, not a mandatory exhaustive "
                "sweep.")}
                if route_addresses else {}),
            **({"eligible_fatal_sink_calls": [
                f"0x{item:08x}" for item in sorted(eligible_fatal_calls)
            ]} if eligible_fatal_calls else {}),
            **({"candidate_priority": priority_evidence}
               if priority_evidence else {}),
            **({"eligible_fatal_sink_rule": (
                "The submitted address is not one of these priority or "
                "already returned redirectable calls. Register an exact "
                "listed call address after comparing its argument evidence.")}
                if query.get("op") == "register_patch_site" and
                eligible_fatal_calls else {}),
            "rule": (
                "First run containing_function on the listed reference "
                "address(es) to recover their executable handler, then run "
                "function_calls on it."
                if needs_containing else
                "First run function_calls on every uncovered handler. "
                "A filtered empty result does not satisfy coverage; use "
                "a different decisive filter or an unfiltered page. "
                "Disassembly and register_patch_site are temporarily "
                "not allowed."),
            "provenance": ("Handler addresses come from the model's already "
                           "returned data_table_context evidence; no device "
                           "profile or patch candidate is supplied"),
        }

    @classmethod
    def _relocalization_scope_gate(cls, query: dict, feedback: dict | None,
                                   answers: list[dict] | None = None,
                                   seed_answers: list[dict] | None = None
                                   ) -> dict | None:
        """Return relocalization focus, including a recovered crash function."""
        if not isinstance(feedback, dict):
            return None
        failure_triage = feedback.get("failure_triage")
        category = feedback.get("category")
        if category is None and isinstance(failure_triage, dict):
            category = failure_triage.get("category")
        if category not in {"trigger_still_crashes",
                            "site_semantics_rejected"}:
            return None
        failure_triage = (
            failure_triage if isinstance(failure_triage, dict) else {})
        baseline_signature = (
            failure_triage.get("baseline_signature"))
        baseline_context = (
            baseline_signature.get("debug_context")
            if isinstance(baseline_signature, dict) else None)
        context = feedback.get("internal_previous_patch_context")
        if not isinstance(context, dict):
            context = feedback.get("previous_patch_context")
        if not isinstance(context, dict):
            return None
        function = context.get("function")
        if not isinstance(function, dict) or "start" not in function:
            # Old evidence and stripped binaries may have no legacy symbol
            # record.  The bounded recovery is evidence, but is kept separate
            # so old reports and consumers remain readable.
            function = context.get("function_recovery")
        previous_site = query_address(context.get("site"))
        start = query_address(
            function.get("start") if isinstance(function, dict) else None)
        end = query_address(
            function.get("end") if isinstance(function, dict) else None)
        if start is None or end is None:
            return None
        fault_context = (
            baseline_context if isinstance(baseline_context, dict)
            else feedback.get("fault_context"))
        fault_pc = None
        if isinstance(fault_context, dict):
            # Diagnostic evidence calls the relocated instruction pointer
            # pc_static, while the local rehost exit record uses pc.  Both are
            # neutral runtime facts and describe the same address.
            for key in ("pc_static", "pc"):
                fault_pc = query_address(
                    fault_context.get(key))
                if fault_pc is not None:
                    break
        crash_function = None
        if fault_pc is not None and not start <= fault_pc < end:
            route_answers = [*(seed_answers or []), *(answers or [])]
            for item in reversed(route_answers):
                answer = item.get("answer") if isinstance(item, dict) else None
                query_record = item.get("query") if isinstance(item, dict) else None
                if not isinstance(answer, dict) or not isinstance(
                        query_record, dict):
                    continue
                if query_record.get("op") != "containing_function":
                    continue
                if query_address(
                        query_record.get("address")) != fault_pc:
                    continue
                candidate = answer.get("function")
                candidate_start = query_address(
                    candidate.get("start") if isinstance(candidate, dict) else None)
                candidate_end = query_address(
                    candidate.get("end") if isinstance(candidate, dict) else None)
                if candidate_start is not None and candidate_end is not None:
                    crash_function = (candidate_start, candidate_end)
                    break
        if (crash_function is None and fault_pc is not None
                and not start <= fault_pc < end
                and query.get("op") == "register_patch_site"):
            return {
                "stage_category": "crash_function_recovery_required",
                "error": (
                    "The candidate fault lies outside the previous patch "
                    "function, but its containing function has not been "
                    "returned yet"),
                "submitted_query": EvidenceSession.compact_query(query),
                "previous_function": {
                    "start": start, "start_hex": f"0x{start:08x}",
                    "end": end, "end_hex": f"0x{end:08x}",
                    "name": function.get("name") if isinstance(
                        function, dict) else None,
                },
                "failed_site": previous_site,
                "fault_pc": fault_pc,
                "required_queries": [{
                    "op": "containing_function", "address": fault_pc,
                    "address_hex": f"0x{fault_pc:08x}",
                }],
                "rule": (
                    "First recover the function containing the candidate "
                    "fault, then compare exact redirectable calls returned "
                    "for that function; do not register or return to the "
                    "failed upstream function"),
                "budget_charged": False,
            }
        if crash_function is not None:
            if query.get("op") == "function_calls":
                address = query_address(
                    query.get("address") or query.get("function")
                    or query.get("site"))
                if address == crash_function[0]:
                    return None
            if query.get("op") == "register_patch_site":
                site = query_address(
                    query.get("address") or query.get("site"))
                if site is not None and crash_function[0] <= site < crash_function[1]:
                    return None
                return {
                    "stage_category": "crash_function_relocalization_required",
                    "error": (
                        "The candidate fault lies outside the previous patch "
                        "function; compare redirectable calls in the already "
                        "returned containing function for that fault"),
                    "submitted_query": EvidenceSession.compact_query(query),
                    "previous_function": {
                        "start": start, "start_hex": f"0x{start:08x}",
                        "end": end, "end_hex": f"0x{end:08x}",
                        "name": function.get("name") if isinstance(
                            function, dict) else None,
                    },
                    "failed_site": previous_site,
                    "fault_pc": fault_pc,
                    "required_queries": [{
                        "op": "function_calls", "address": crash_function[0],
                        "address_hex": f"0x{crash_function[0]:08x}",
                    }],
                    "rule": (
                        "Use calls already returned for the function containing "
                        "the candidate fault; do not return to the failed "
                        "upstream function or jump elsewhere"),
                    "budget_charged": False,
                }
        return cls._same_function_relocalization_gate(
            query, start, end, previous_site, function)

    @staticmethod
    def _same_function_relocalization_gate(query: dict, start: int, end: int,
                                           previous_site: int | None,
                                           function: dict | None) -> dict | None:
        """Prevent an unfixed-fault retry from abandoning its function early."""
        if query.get("op") == "function_calls":
            address = query_address(
                query.get("address") or query.get("function")
                or query.get("site"))
            if address == start:
                return None
        if query.get("op") == "register_patch_site":
            site = query_address(query.get("address"))
            if site is not None and start <= site < end and site != previous_site:
                return None
            return {
                "stage_category": "same_function_relocalization_required",
                "error": ("The previous call layer was rejected by runtime or "
                          "semantic evidence; first compare another "
                          "redirectable call in the same containing function"),
                "submitted_query": EvidenceSession.compact_query(query),
                "previous_function": {
                    "start": start, "start_hex": f"0x{start:08x}",
                    "end": end, "end_hex": f"0x{end:08x}",
                    "name": function.get("name") if isinstance(
                        function, dict) else None,
                },
                "failed_site": previous_site,
                "required_queries": [{
                    "op": "function_calls", "address": start,
                    "address_hex": f"0x{start:08x}",
                }],
                "rule": ("Register a different redirectable call returned "
                         "for this function. Do not resubmit the failed "
                         "site or jump to an unrelated function yet."),
                "budget_charged": False,
            }
        return None

    @classmethod
    def _registration_recovery_gate(cls, query: dict,
                                    deferred_nominations: dict,
                                    answers: list[dict] | None = None,
                                    coverage: dict | None = None) -> dict | None:
        """Keep a deferred nomination repair turn focused on its evidence gap."""
        if not deferred_nominations:
            return None
        allowed_sites: set[int] = set()
        allowed_handlers: set[int] = set()
        missing: list[str] = []
        # Handler coverage is a separate mandatory gate.  When it still
        # demands function_calls for a neighbouring handler, that page must
        # stay reachable here; otherwise "run disassemble(site)" from this
        # gate and "first cover the handler" from the marker gate would
        # reject every query the model can submit.
        for handler in (coverage or {}).get("handlers", []):
            if not isinstance(handler, dict) or handler.get("covered"):
                continue
            for key in ("address", "function"):
                value = handler.get(key)
                start = cls._query_address(
                    value.get("start") if isinstance(value, dict) else value)
                if start is not None:
                    allowed_handlers.add(start)
        for site, record in deferred_nominations.items():
            if type(site) is not int or not isinstance(record, dict):
                continue
            allowed_sites.add(site)
            missing.extend(item for item in record.get("missing", [])
                           if isinstance(item, str) and item not in missing)
            entry = record.get("entry")
            if isinstance(entry, dict):
                function = entry.get("function")
                if isinstance(function, dict):
                    start = cls._query_address(function.get("start")
                                               or function.get("value"))
                    if start is not None:
                        allowed_handlers.add(start)
            # Stripped firmware nominations may not carry a containing
            # function.  Recover it from the model-visible function_calls page
            # that exposed the site, without guessing.
            for previous in reversed(answers or []):
                query_record = previous.get("query") if isinstance(
                    previous, dict) else {}
                answer = previous.get("answer") if isinstance(
                    previous, dict) else {}
                if not (isinstance(query_record, dict)
                        and query_record.get("op") == "function_calls"
                        and isinstance(answer, dict)):
                    continue
                for call in answer.get("calls") or []:
                    if not isinstance(call, dict):
                        continue
                    if cls._query_address(call.get("vaddr")) == site:
                        start = cls._query_address(query_record.get(
                            "address") or query_record.get("function")
                            or query_record.get("site"))
                        if start is not None:
                            allowed_handlers.add(start)
                        break
                if allowed_handlers:
                    break
                if isinstance(answer.get("function"), dict):
                    start = cls._query_address(
                        answer["function"].get("start"))
                    if start is not None:
                        allowed_handlers.add(start)
                        break
            for previous in reversed(answers or []):
                query_record = previous.get("query") if isinstance(
                    previous, dict) else {}
                answer = previous.get("answer") if isinstance(
                    previous, dict) else {}
                if (isinstance(query_record, dict)
                        and query_record.get("op") == "function_calls"
                        and isinstance(answer, dict)
                        and isinstance(answer.get("function"), dict)):
                    start = cls._query_address(
                        answer["function"].get("start"))
                    if start is not None:
                        allowed_handlers.add(start)
                        break
        if not allowed_sites:
            return None
        op = query.get("op")
        if op in {"disassemble", "call_arguments"}:
            address = cls._query_address(
                query.get("address") or query.get("site") or query.get("call"))
            if address in allowed_sites:
                return None
        elif op == "function_calls":
            address = cls._query_address(
                query.get("address") or query.get("function")
                or query.get("site"))
            if address in allowed_handlers:
                return None
        elif op in {"ascii_search", "data_references", "data_table_context",
                    "containing_function"} and (
            set(missing) & {
                "confirmed_request_string",
                "request_data_reference",
                "handler_table_context",
                "recovered_handler",
                "request_string",
            }
        ):
            return None
        return {
            "stage_category": "registration_recovery_required",
            "error": ("A deferred patch-site nomination still needs its "
                      "listed read-only evidence"),
            "submitted_query": EvidenceSession.compact_query(query),
            "required_missing_evidence": missing,
            "allowed": {
                "exact_site_disassembly_addresses": [
                    f"0x{item:08x}" for item in sorted(allowed_sites)],
                "handler_function_calls_addresses": [
                    f"0x{item:08x}" for item in sorted(allowed_handlers)],
            },
            "rule": ("Run only the decisive read-only query implied by "
                     "missing_evidence, then register that site or a better "
                     "one. Broad unrelated sweeps are temporarily rejected."),
            "budget_charged": False,
        }

    @classmethod
    def _marker_site_evidence_eligibility(
            cls, entry: dict, fault: dict, session,
            reproduction: dict | None, plan: dict | None) -> dict:
        """Require a request-string -> handler -> exact-call evidence chain."""
        if fault.get("outcome") != "command_injection_marker":
            return {"decision": "accepted",
                    "semantic_class": "not_marker_fault"}
        requests = cls._confirmed_marker_requests(reproduction, plan, fault)
        signatures = [signature for signature in
                      (cls._marker_request_signature(item)
                       for item in requests) if signature]
        if not signatures:
            return {"decision": "accepted",
                    "semantic_class": "marker_chain_not_evaluatable"}
        answers = getattr(session, "answers", [])
        if not isinstance(answers, list):
            answers = []
        # A command-execution sink whose call_arguments already shows a
        # stack-loaded argument (the request-derived value the handler
        # parsed out of its input) is direct data-flow evidence.  It is
        # stronger than the string-reference chain below, which only
        # recovers *which handler* runs; accept it without forcing the
        # model to re-derive the handler from a URL literal.
        site_address = cls._query_address(entry.get("site"))
        if cls._callee_tokens(entry.get("callee")) & COMMAND_EXECUTION_CALLEE_TOKENS:
            for record in answers:
                if not isinstance(record, dict):
                    continue
                query, answer = record.get("query"), record.get("answer")
                if not isinstance(query, dict) or not isinstance(answer, dict):
                    continue
                if query.get("op") != "call_arguments":
                    continue
                target_addr = cls._query_address(
                    answer.get("site") or query.get("address")
                    or query.get("site") or query.get("call"))
                if target_addr != site_address:
                    continue
                arguments = answer.get("arguments")
                def request_owned(binding: object) -> bool:
                    if not isinstance(binding, dict):
                        return False
                    kind = binding.get("kind")
                    if kind in {"memory_load", "callee_return", "call_result"}:
                        return True
                    if kind == "register_offset":
                        return (request_owned(binding.get("base_binding"))
                                or binding.get("base_register") in {29, 30})
                    if kind == "conditional":
                        return any(request_owned(alt) for alt in (
                            binding.get("alternatives") or ()))
                    if kind == "clobbered_by_call":
                        return request_owned(binding.get("previous"))
                    if kind == "call_output_buffer":
                        producer = binding.get("produced_by") or {}
                        arguments = producer.get("arguments", [])
                        return any(request_owned(item) for item in arguments) \
                            or any(isinstance(item, dict) and item.get(
                                "kind") in {"caller_argument", "register_offset", "call_result"}
                                for item in arguments[1:])
                    return False
                if isinstance(arguments, list) and any(
                        request_owned(item) for item in arguments):
                    return {
                        "decision": "accepted",
                        "semantic_class": "marker_argument_flow",
                        "chain": {
                            "site_call_arguments_observed": True,
                            "stack_loaded_argument": True,
                            "argument_shapes": sorted({
                                str(item.get("kind")) for item in arguments
                                if isinstance(item, dict)}),
                            "callee": entry.get("callee"),
                        },
                    }
        ascii_addresses: dict[int, str] = {}
        references: dict[int, list[dict]] = {}
        tables: dict[int, list[dict]] = {}
        functions: dict[int, dict] = {}
        calls: dict[int, list[dict]] = {}
        disassembly_windows: list[tuple[int, int]] = []
        for record in answers:
            if not isinstance(record, dict):
                continue
            query, answer = record.get("query"), record.get("answer")
            if not isinstance(query, dict) or not isinstance(answer, dict):
                continue
            op = query.get("op")
            address = cls._query_address(
                query.get("address") or query.get("site")
                or query.get("function"))
            if op == "ascii_search":
                text = query.get("text")
                if isinstance(text, str) and any(
                        len(text) >= 4 and text.lower() in signature
                        for signature in signatures):
                    for match in answer.get("matches", []):
                        if not isinstance(match, dict):
                            continue
                        for key in ("address", "string_start"):
                            found = match.get(key)
                            if type(found) is int and found > 0:
                                ascii_addresses[found] = text
            elif op == "data_references":
                raw_addr = (answer.get("address")
                            if type(answer.get("address")) is int
                            else cls._query_address(
                                query.get("address") or query.get("site")
                                or query.get("function")))
                visible = answer.get("references")
                if type(raw_addr) is int and raw_addr > 0 and isinstance(visible, list):
                    cleaned = [item for item in visible if isinstance(item, dict)]
                    references[raw_addr] = cleaned
                    rstart = answer.get("resolved_string_start")
                    if type(rstart) is int and rstart > 0:
                        references[rstart] = cleaned
            elif op == "data_table_context" and address is not None:
                visible = answer.get("words")
                if isinstance(visible, list):
                    tables[address] = [item for item in visible
                                       if isinstance(item, dict)]
            elif op == "containing_function" and address is not None:
                function = answer.get("function")
                if isinstance(function, dict):
                    functions[address] = function
            elif op == "function_calls" and address is not None:
                visible = answer.get("calls")
                if isinstance(visible, list):
                    # A broad page and later narrow pages are complementary
                    # evidence. Replacing the former with the latter erased
                    # the only visible occurrence of some exact call sites.
                    calls.setdefault(address, []).extend(
                        item for item in visible if isinstance(item, dict))
            elif op == "disassemble":
                window = answer.get("window")
                if (address is not None and isinstance(window, dict)
                        and isinstance(window.get("instructions"), list)):
                    instructions = window["instructions"]
                    start = cls._query_address(window.get("start"))
                    end = cls._query_address(window.get("end"))
                    if end is None and instructions:
                        end = max((cls._query_address(item.get("vaddr"))
                                   or address) for item in instructions)
                    if start is not None:
                        disassembly_windows.append(
                            (start, end if end is not None else address))

        def observed_disassembly(address: int) -> bool:
            return any(start <= address <= end
                       for start, end in disassembly_windows)

        site = entry.get("site")

        def contains_site(function: dict) -> bool:
            return (type(site) is int
                    and function.get("start") <= site < function.get("end"))

        def observed_site_call(function: dict) -> bool:
            if type(site) is not int:
                return False
            for query_address, visible in calls.items():
                if not (function.get("start", 0) <= query_address
                        < function.get("end", 0)):
                    continue
                if any(cls._query_address(item.get("vaddr")) == site
                       or item.get("vaddr") == site for item in visible):
                    return True
            return False

        candidate_handlers: list[dict] = []
        for string_address, text in ascii_addresses.items():
            for reference in references.get(string_address, []):
                if reference.get("kind") in {"literal_pair", "gp_base_offset", "gp_base_addend"}:
                    reference_address = cls._query_address(
                        reference.get("offset_vaddr") or reference.get("vaddr"))
                    if reference_address is None:
                        continue
                    function = functions.get(reference_address)
                    if isinstance(function, dict):
                        candidate_handlers.append(function)
                    if (isinstance(function, dict) and contains_site(function)
                        and observed_site_call(function)
                        and observed_disassembly(site)):
                        return {
                            "decision": "accepted",
                            "semantic_class": "marker_request_chain",
                            "chain": {
                                "request_string": text,
                                "reference_kind": "literal_pair",
                                "handler": function,
                                "site_call_observed": True,
                            },
                        }
                elif reference.get("kind") == "word":
                    table_address = cls._query_address(reference.get("vaddr"))
                    if table_address is None:
                        continue
                    table_words = tables.get(table_address, [])
                    for word in table_words:
                        value = cls._query_address(word.get("value"))
                        if (word.get("classification") != "ascii_pointer"
                                or value != string_address):
                            continue
                        for handler_word in table_words:
                            if handler_word.get("classification") != \
                                    "executable_pointer":
                                continue
                            handler = cls._query_address(
                                handler_word.get("value"))
                            if handler is None:
                                continue
                            function = handler_word.get("function")
                            if not isinstance(function, dict):
                                function = functions.get(handler)
                            if isinstance(function, dict):
                                candidate_handlers.append(function)
                            if (isinstance(function, dict)
                                    and contains_site(function)
                                    and observed_site_call(function)
                                    and observed_disassembly(site)):
                                return {
                                    "decision": "accepted",
                                    "semantic_class": "marker_request_chain",
                                    "chain": {
                                        "request_string": text,
                                        "reference_kind": "word_table",
                                        "handler": function,
                                        "site_call_observed": True,
                                    },
                                }
        missing: list[str] = []
        if not ascii_addresses:
            missing.append("confirmed_request_string")
        if not any(references.get(address) for address in ascii_addresses):
            missing.append("request_data_reference")
        if not any(
                any(word.get("classification") == "ascii_pointer"
                    and cls._query_address(word.get("value")) in ascii_addresses
                    for word in tables.get(address, []))
                for reference_address in
                [cls._query_address(reference.get("vaddr"))
                 for address in ascii_addresses
                 for reference in references.get(address, [])
                 if reference.get("kind") == "word"]
                for address in [reference_address or -1]):
            missing.append("handler_table_context")
        unique_handlers = {
            (function.get("start"), function.get("end")): function
            for function in candidate_handlers
            if isinstance(function, dict)
        }
        candidate_handlers = list(unique_handlers.values())
        if candidate_handlers:
            containing = [function for function in candidate_handlers
                          if contains_site(function)]
            if not containing:
                return {
                    "decision": "rejected",
                    "semantic_class": "marker_handler_does_not_contain_site",
                    "required": (
                        "The registered site must be inside a handler recovered "
                        "from a confirmed request string's reference/table; "
                        "choose an exact call in that handler"),
                }
            if not any(observed_site_call(function)
                       for function in containing):
                missing.append("exact_site_in_function_calls")
            if not observed_disassembly(site):
                missing.append("disassemble_exact_site")
        else:
            missing.append("recovered_handler")
        return {
            "decision": "deferred",
            "semantic_class": "marker_request_chain_incomplete",
            "missing_evidence": missing,
            "required": (
                "Complete the chain with decisive read-only queries: "
                "ascii_search a confirmed request path/form-field string; "
                "follow its data_reference; recover the handler from a "
                "literal pair or data_table_context; use function_calls with "
                "contains/paging when the handler is large; and disassemble "
                "the exact registered site before concluding"),
        }
