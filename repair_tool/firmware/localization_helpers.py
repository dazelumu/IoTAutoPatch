"""Pure localization prompt, provenance, and indirect-call paging helpers."""
from __future__ import annotations

import copy
import json

from ..errors import RepairError
from .query import EvidenceSession
from .trigger import query_address

O32_WRAPPER_ARGUMENT_NAMES = ("$a0", "$a1", "$a2", "$a3")
INPLACE_NORMALIZATION_MAX_BOUND = 4096
FAULT_CONTEXT_FIELDS = {
    "source", "pc", "ra", "sp", "gp", "a0", "a1", "a2", "a3",
    "static_code_words",
}
FAULT_CONTEXT_HEX_FIELDS = ("pc", "ra", "sp", "gp", "a0", "a1", "a2", "a3")
COMMAND_EXECUTION_CALLEE_TOKENS = {
    "system", "popen", "exec", "execl", "execlp", "execle", "execv",
    "execvp", "execve", "posix_spawn", "spawn",
}


def finalize_fatal_probe_dominance(
        results: list[dict], *,
        has_existing_dominator: bool,
        block_only_retired: set[int],
        structured_retired: set[int],
        retired: set[int]) -> dict | None:
    """Retire non-dominating fatal probes only when a dominator exists.

    When zero single probed sink dominates a crash (for example multiple
    independent overflows in `#6` or stacked caller/callee overflows in `#5`),
    retiring every ``path_relevant_non_dominating`` hit locks out all sinks.
    Keep them eligible instead and return neutral multi-site guidance.
    """
    has_dominator = bool(has_existing_dominator) or any(
        isinstance(item, dict)
        and item.get("status") == "completed"
        and item.get("dominance") == "dominating"
        for item in results)
    non_dom_sites: list[int] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        site = query_address(item.get("site"))
        if (item.get("status") == "completed"
                and item.get("dominance") == "path_relevant_non_dominating"
                and site is not None):
            block_only_retired.add(site)
            non_dom_sites.append(site)
            if has_dominator:
                structured_retired.add(site)
                retired.add(site)
    if has_dominator or not non_dom_sites:
        return None
    unique_sites = sorted(set(non_dom_sites))
    return {
        "reason": "no_single_dominating_sink_observed",
        "non_dominating_hit_sites": [f"0x{s:08x}" for s in unique_sites],
        "rule": (
            "No single probed sink eliminated the crash alone because multiple "
            "independent buffer writes along the path can overflow on this "
            "input (or an earlier copy feeds a downstream helper limit). Do NOT "
            "rely on a single block-only guard; either inspect and register an "
            "earlier dominating copy/input boundary, or submit a batch of 2 to "
            "4 register_patch_site queries covering these co-crashing sinks so "
            "repair can bound all of them together in edits."),
        "batch_register_example": {
            "queries": [
                {"op": "register_patch_site", "address": f"0x{s:08x}"}
                for s in unique_sites[:4]
            ],
        },
    }


def binding_request_strings(value: object) -> set[str]:
    """Extract confirmed field names from nested static provenance."""
    if not isinstance(value, dict):
        return set()
    result: set[str] = set()
    if value.get("kind") == "address" and isinstance(value.get("ascii"), str):
        result.add(value["ascii"])
    if value.get("kind") == "callee_return":
        for argument in value.get("arguments", []):
            result.update(binding_request_strings(argument))
    if value.get("kind") == "clobbered_by_call":
        result.update(binding_request_strings(value.get("previous")))
    if value.get("kind") == "call_output_buffer":
        for argument in (value.get("produced_by") or {}).get("arguments", []):
            result.update(binding_request_strings(argument))
    for child in (value.get("base_binding"),
                  value.get("value_binding")):
        result.update(binding_request_strings(child))
    if isinstance(value.get("alternatives"), list):
        for alternative in value["alternatives"]:
            result.update(binding_request_strings(alternative))
    return result


def binding_from_confirmed_input(value: object, terms: set[str]) -> bool:
    """Whether an argument subtree returns a confirmed input lookup result."""
    if not isinstance(value, dict):
        return False
    if value.get("kind") == "callee_return":
        # Identify the lookup by data shape: a callee handed the confirmed
        # request field is that field's lookup whatever the firmware names
        # it (getenv, get_cgi, websGetVar, ixmlGetElementValueByTag, ...).
        # Helpers that merely consume the literal are not lookups; this is
        # the same rule the architecture backend applies when recovering
        # ``input_lookups`` for request_source_dataflow.
        from repair_tool.arch.mips32 import REQUEST_SOURCE_LITERAL_CONSUMERS
        is_input_lookup = str(value.get("callee") or "").lower() not in \
            REQUEST_SOURCE_LITERAL_CONSUMERS
        for argument in value.get("arguments", []):
            if is_input_lookup and {
                    item.lower() for item in
                    binding_request_strings(argument)} & {
                    item.lower() for item in terms}:
                return True
            if binding_from_confirmed_input(argument, terms):
                return True
    if value.get("kind") == "clobbered_by_call" and binding_from_confirmed_input(
            value.get("previous"), terms):
        return True
    if value.get("kind") == "call_output_buffer":
        for argument in (value.get("produced_by") or {}).get("arguments", []):
            if binding_from_confirmed_input(argument, terms):
                return True
    if binding_from_confirmed_input(value.get("base_binding"), terms):
        return True
    if binding_from_confirmed_input(value.get("value_binding"), terms):
        return True
    for alternative in value.get("alternatives", []):
        if binding_from_confirmed_input(alternative, terms):
            return True
    return False


def confirmed_input_argument_registers(arguments: object,
                                        terms: set[str]) -> set[int]:
    """Return o32 argument registers bound to a confirmed request input."""
    registers: set[int] = set()
    if not isinstance(arguments, list):
        return registers
    for argument in arguments:
        if (isinstance(argument, dict)
                and type(argument.get("register")) is int
                and 4 <= argument["register"] < 4 + len(
                    O32_WRAPPER_ARGUMENT_NAMES)
                and binding_from_confirmed_input(argument, terms)):
            registers.add(argument["register"] - 4)
    return registers


def finish_reason_from_model_error(exc: RepairError) -> str | None:
    """Recover the provider finish reason from ModelClient's structured error."""
    try:
        value = json.loads(str(exc))
    except (TypeError, ValueError):
        return None
    if not isinstance(value, dict):
        return None
    reason = value.get("finish_reason")
    return reason if isinstance(reason, str) else None


def fault_context_for_prompt(context: dict | None) -> dict | None:
    """Add unambiguous hex aliases to neutral fault facts.

    Provider reasoning frequently converts MIPS registers from decimal to hex
    by hand before choosing the first disassembly query.  That arithmetic is
    unrelated to localization quality and has produced visible correction
    loops.  The aliases are derived only from already-neutral runtime facts;
    no candidate address or function name is introduced.
    """
    if not isinstance(context, dict) or not context:
        return None
    prompt_context = {key: context[key] for key in FAULT_CONTEXT_FIELDS
                      if key in context}
    for field in FAULT_CONTEXT_HEX_FIELDS:
        value = prompt_context.get(field)
        if type(value) is int and value >= 0:
            prompt_context[f"{field}_hex"] = f"0x{value:08x}"
    words = prompt_context.get("static_code_words")
    if isinstance(words, list):
        converted = []
        for word in words:
            if not isinstance(word, dict):
                converted.append(word)
                continue
            item = dict(word)
            address = item.get("vaddr")
            if type(address) is int and address >= 0:
                item["vaddr_hex"] = f"0x{address:08x}"
            converted.append(item)
        prompt_context["static_code_words"] = converted
    return prompt_context


def length_recovery_payload(*, stage: str, source_payload: dict,
                             budget: int, queries: int, turns: int,
                             max_turns: int, history: list[dict],
                             registration_answer: dict | None) -> dict:
    """Replace a prompt that exhausted tokens with a compact recovery prompt.

    The provider has already proved that the prior prompt plus high-effort
    reasoning can consume the output limit.  Keep only decision facts, bounded
    historical summaries, and the exact next JSON contract; never replay large
    current disassemblies or the full vocabulary prose.
    """
    compact_history = EvidenceSession.compact_answers(
        history, max_entries=8, max_bytes=8192)
    reg_list = ([item for item in registration_answer if isinstance(item, dict)]
                if isinstance(registration_answer, list)
                else ([registration_answer]
                      if isinstance(registration_answer, dict) else []))
    if reg_list:
        contract = {
            "return": {"evidence": [item.get("evidence") for item in reg_list],
                       "reasoning": "<compact conclusion>"},
            "querying_allowed": False,
        }
    elif queries >= budget:
        contract = {
            "return_one_of": [
                {"query": {"op": "register_patch_site", "address": "<vaddr>"}},
                {"localization_failed": True,
                 "reasoning": "<why evidence is insufficient>"},
            ],
            "querying_allowed": "register_patch_site only",
        }
    else:
        contract = {
            "return_one_of": [
                {"query": {"op": "<one compact op>", "<required fields>": "<values>"}},
                {"query": {"op": "register_patch_site", "address": "<vaddr>"}},
            ],
            "batching_allowed": False,
        }
    fault = source_payload.get("fault", {})
    localization = source_payload.get("localization", {})
    return {
        "task": stage,
        "length_recovery_required": {
            "finish_reason": "length",
            "previous_prompt_discarded": True,
            "rule": ("The previous response was truncated by "
                     "finish_reason=length. Do not reason extensively. "
                     "Return only one compact JSON object. No explanation."),
        },
        "response_contract": contract,
        "localization": {
            "target_sha256": localization.get("target_sha256"),
            "targets": localization.get("targets", []),
        },
        "fault": fault,
        "localization_budget": {
            "stage": stage,
            "query_budget": budget,
            "queries_used": queries,
            "queries_remaining": max(0, budget - queries),
            "turn_budget": max_turns,
            "turns_used": turns,
            "turns_remaining": max(0, max_turns - turns),
        },
        "query_history": compact_history,
        **({} if registration_answer is not None else {
            "compact_query_vocabulary": [
                {"op": item.get("op"), "fields": item.get("fields")}
                for item in EvidenceSession.describe_static(
                    include_diagnostics=(
                        source_payload.get("diagnostics", {}).get("available")
                        is True))
            ]
        }),
    }


def registration_decision_payload(*, stage: str, source_payload: dict,
                                   budget: int, queries: int, turns: int,
                                   max_turns: int, history: list[dict],
                                   observed_sites: list[dict],
                                   reason: str) -> dict:
    """Build a bounded final-decision prompt without broad-query context.

    The site facts below all came from the model's own earlier queries.  The
    controller records that enough of those sites were independently inspected
    and then asks for a decision; it still does not nominate a patch site.
    """
    compact_history = EvidenceSession.compact_answers(
        history, max_entries=12, max_bytes=16384)
    # Redirectable direct helpers are durable localization facts. Keep them
    # even when ordinary query history must be bounded.
    for record in reversed(history):
        if not isinstance(record, dict):
            continue
        query = record.get("query")
        answer = record.get("answer")
        if not (isinstance(query, dict) and isinstance(answer, dict)
                and query.get("op") == "function_calls"):
            continue
        calls = [
            call for call in answer.get("calls", [])
            if isinstance(call, dict)
            and call.get("kind") == "direct_jal"
            and call.get("redirectable") is True]
        if not calls:
            continue
        compact_history.insert(0, {
            "query": EvidenceSession.compact_query(query),
            "answer": {
                "op": "function_calls",
                "function": answer.get("function"),
                "calls": calls,
                "retained_direct_jal": True,
            },
            "target_kind": record.get("target_kind", "baseline"),
            "target_sha256": record.get("target_sha256"),
        })
        break
    fault = source_payload.get("fault", {})
    localization = source_payload.get("localization", {})
    decision_payload = {
        "task": stage,
        "registration_decision_required": {
            "stage": stage,
            "reason": reason,
            "rule": ("Investigation checkpoint reached. Return exactly one "
                     "action: register_patch_site for the exact site you "
                     "selected, or localization_failed when the collected "
                     "evidence is insufficient for a safe patch-site choice"),
            "querying_allowed": "register_patch_site only",
        },
        "response_contract": {
            "return_one_of": [
                {"query": {"op": "register_patch_site",
                           "address": "<vaddr>"}},
                {"queries": [{"op": "register_patch_site",
                              "address": "<vaddr>"}]},
                {"localization_failed": True,
                 "reasoning": "<why evidence is insufficient>"},
            ],
            "batching_allowed": (
                "register_patch_site only (up to 4 co-crashing or stacked sites)"
                if (source_payload.get("multi_site_non_dominating_guidance")
                    or (isinstance(source_payload.get("feedback"), dict)
                        and source_payload["feedback"].get("partially_effective_sites")))
                else False),
        },
        "localization": {
            "target_sha256": localization.get("target_sha256"),
            "targets": localization.get("targets", []),
        },
        "fault": fault,
        "localization_budget": {
            "stage": stage,
            "query_budget": budget,
            "queries_used": queries,
            "queries_remaining": max(0, budget - queries),
            "turn_budget": max_turns,
            "turns_used": turns,
            "turns_remaining": max(0, max_turns - turns),
        },
        "model_observed_memory_sites": copy.deepcopy(observed_sites),
        "query_history": compact_history,
    }
    if source_payload.get("feedback") is not None:
        decision_payload["feedback"] = source_payload["feedback"]
    for extra_key in ("multi_site_non_dominating_guidance",
                      "runtime_sink_probes"):
        if source_payload.get(extra_key) is not None:
            decision_payload[extra_key] = source_payload[extra_key]
    return decision_payload


def selected_observed_sites(sites: list[dict], *, limit: int = 24) -> list[dict]:
    """Bound site summaries without erasing the sites model inspected.

    A broad indirect-call page can contain dozens of legitimate hits. Keep
    inspected sites first, then preserve both ends of the model-visible page so
    early and late entries are not silently lost by an arbitrary tail slice.
    """
    if len(sites) <= limit:
        return copy.deepcopy(sites)
    selected: dict[int, dict] = {}
    inspected = [site for site in sites if site.get("inspected") is True]
    for site in inspected[-limit:]:
        selected[site["address"]] = copy.deepcopy(site)
    uninspected = [site for site in sites if site.get("inspected") is not True]
    remaining = limit - len(selected)
    front_count = min(len(uninspected), remaining // 2)
    back_count = min(len(uninspected) - front_count, remaining - front_count)
    followups = [*uninspected[:front_count],
                 *uninspected[len(uninspected) - back_count:]]
    for site in followups:
        if len(selected) >= limit:
            break
        selected[site["address"]] = copy.deepcopy(site)
    return [selected[address] for address in sorted(selected)]


def incomplete_indirect_call_page(answers: list[dict]) -> dict | None:
    """Describe the newest indirect-call result set with an actual gap.

    Pages for one model-provided filter are merged before deciding whether
    another page is needed.  A later page that closes an earlier suffix must
    therefore not cause the controller to request that suffix again.
    """
    groups: dict[str, dict] = {}
    for sequence, item in enumerate(answers):
        query = item.get("query", {}) if isinstance(item, dict) else {}
        answer = item.get("answer", {}) if isinstance(item, dict) else {}
        if (not isinstance(query, dict) or not isinstance(answer, dict)
                or query.get("op") != "indirect_calls"):
            continue
        contains = answer.get("contains", query.get("contains"))
        calls = answer.get("calls")
        offset, total = answer.get("offset"), answer.get("total")
        if (not isinstance(contains, str) or type(offset) is not int
                or type(total) is not int or not isinstance(calls, list)
                or offset < 0 or total < 0 or offset + len(calls) > total):
            continue
        group = groups.setdefault(contains, {
            "contains": contains, "totals": set(), "intervals": [],
            "latest_sequence": sequence,
        })
        group["latest_sequence"] = sequence
        group["totals"].add(total)
        if calls:
            group["intervals"].append((offset, offset + len(calls)))
    for group in sorted(groups.values(),
                        key=lambda item: item["latest_sequence"], reverse=True):
        totals = sorted(group["totals"])
        total = max(totals)
        covered: list[list[int]] = []
        for start, end in sorted(group["intervals"]):
            if covered and start <= covered[-1][1]:
                covered[-1][1] = max(covered[-1][1], end)
            else:
                covered.append([start, end])
        missing: list[list[int]] = []
        cursor = 0
        for start, end in covered:
            if cursor < start:
                missing.append([cursor, start])
            cursor = max(cursor, end)
        if cursor < total:
            missing.append([cursor, total])
        totals_consistent = len(totals) == 1
        if missing or not totals_consistent:
            next_offset = missing[0][0] if missing else 0
            return {
                "contains": group["contains"],
                "total": total,
                "observed_totals": totals,
                "covered_intervals": covered,
                "missing_intervals": missing,
                "next_offset": next_offset,
                "totals_consistent": totals_consistent,
            }
    return None
