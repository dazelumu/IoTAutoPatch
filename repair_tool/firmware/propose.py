"""Repair-proposal contract: the model proposes, deterministic validators
decide.

A proposal is a list of edits. Each edit must cite code-site evidence, place
its site on the exact call sequence recorded in that evidence, and match
the recorded bytes (expected_hex) -- fabricating an address or bytes is
structurally impossible. ``model_code_site`` records a location selected through
the model's own investigation. A normal edit is a C leaf function. A wrapper
edit supplies only the C decision function; the controller generates the
call-preservation trampoline. The implant stage cross-compiles the result and
rejects unsupported relocations or external calls.
"""
from __future__ import annotations

import re

from ..config import RepairError
from .evidence import EvidenceLedger
from .patch_primitives import compile_patch_primitive, validate_patch_primitive

MAX_SOURCE_BYTES = 8192
MAX_EDITS = 8
MAX_REJECTION_REASON_CHARS = 2000

CONTRACT_FIELDS = {"abi": r".{1,800}", "bounds": r".{1,800}",
                   "preserve": r".{1,800}", "invalid": r".{1,800}"}
STRUCTURED_EFFECT_FIELDS = {
    "bounded_normalization": {
        "kind", "argument", "max_offset", "termination", "fallback",
        "evidence"},
    "capacity_guard": {
        "kind", "argument", "max_offset", "fallback", "evidence"},
    "bounded_copy": {
        "kind", "source", "destination", "max_bytes", "termination",
        "evidence"},
    "allocation_expansion": {
        "kind", "argument", "old_size", "new_size", "evidence"},
    "return_normalization": {
        "kind", "max_offset", "termination", "fallback", "evidence"},
}
STRUCTURED_EFFECT_KINDS_REQUIRING_AUTHORIZATION = {
    "capacity_guard", "bounded_copy", "allocation_expansion",
    "return_normalization",
}


def _site_hex(text) -> bool:
    return (isinstance(text, str)
            and re.fullmatch(r"[0-9a-fA-F]{8,}", text) is not None
            and len(text) % 2 == 0)


def _contains_local_path(text: str) -> bool:
    return re.search(
        r"(?:[A-Za-z]:[\\/][^\r\n]+|"
        r"/(?:tmp|mnt|home|root|Users|var|opt|workspace)(?:/[^\r\n]+)?)",
        text) is not None


def _validate_semantic_rejection(proposal: dict) -> dict:
    """Validate the one controlled no-edit outcome.

    An empty edit list is not a generic escape hatch.  It means the currently
    selected redirect site cannot preserve required valid behavior, so the
    controller must relocalize instead of forcing the model to fabricate a
    leaf replacement.
    """
    allowed = {"edits", "rejection_reason", "retry_scope", "rationale"}
    extra = set(proposal) - allowed
    if extra:
        raise RepairError("model_output_invalid",
                          "Semantic rejection has unexpected top-level keys: "
                          f"{sorted(extra)}")
    reason = proposal.get("rejection_reason")
    if (not isinstance(reason, str) or not 20 <= len(reason)
            <= MAX_REJECTION_REASON_CHARS or _contains_local_path(reason)):
        raise RepairError(
            "model_output_invalid",
            "rejection_reason must be 20..2000 chars and contain no local path")
    if proposal.get("retry_scope", "relocalize") != "relocalize":
        raise RepairError("model_output_invalid",
                          "A semantic rejection must request relocalize")
    clean = {"edits": [], "rejection_reason": reason,
             "retry_scope": "relocalize"}
    rationale = proposal.get("rationale")
    if rationale is not None:
        if not isinstance(rationale, str) or not 1 <= len(rationale) <= 2000:
            raise RepairError("model_output_invalid",
                              "rationale must be 1..2000 chars")
        clean["rationale"] = rationale
    return clean


def _runtime_hit_for_site(ledger: EvidenceLedger, site: int) -> dict | None:
    probes = (ledger.effective_patch_site_probes()
              if hasattr(ledger, "effective_patch_site_probes")
              else ledger.by_kind("patch_site_probe"))
    return next((entry for entry in reversed(probes)
                 if entry.get("site") == site), None)


def validate_proposal(proposal, ledger: EvidenceLedger, *,
                      target_sha: str | None = None,
                      require_runtime_hit: bool = False,
                      authorized_effects: set[str] | None = None) -> dict:
    """Validate one model proposal against the ledger. Returns the sanitized
    proposal or raises with a machine-readable reason. Explanatory keys the
    model sometimes adds (analysis/notes/explanation) are tolerated -- they
    are dropped from the sanitized result."""
    allowed_effects = set() if authorized_effects is None else {
        item for item in authorized_effects if isinstance(item, str)}
    if not isinstance(proposal, dict):
        raise RepairError("model_output_invalid",
                          "Proposal must contain exactly edits (+ optional rationale)")
    explanatory = {"analysis", "notes", "explanation", "comment", "comments"}
    semantic_keys = {"rejection_reason", "retry_scope"}
    extra = (set(proposal) - {"edits", "rationale", "plan_id"} - semantic_keys
             - explanatory)
    if extra:
        raise RepairError("model_output_invalid",
                          "Proposal must contain exactly edits (+ optional "
                          f"rationale); unexpected keys: {sorted(extra)}")
    edits = proposal.get("edits")
    if edits == []:
        return _validate_semantic_rejection(proposal)
    if set(proposal) & semantic_keys:
        raise RepairError("model_output_invalid",
                          "Semantic rejection keys require an empty edits list")
    if not isinstance(edits, list) or not 1 <= len(edits) <= MAX_EDITS:
        raise RepairError("model_output_invalid",
                          f"Between 1 and {MAX_EDITS} edits required")
    if target_sha is not None and ledger.target_sha != target_sha:
        raise RepairError("model_output_invalid",
                          "Evidence ledger belongs to a different target build")
    clean = []
    seen_ranges: list[tuple[int, int]] = []
    for edit in edits:
        misplaced_contract_fields = set(edit) & (
            set(CONTRACT_FIELDS) - {"contract"})
        if isinstance(edit, dict) and misplaced_contract_fields:
            misplaced = sorted(misplaced_contract_fields)
            raise RepairError(
                "model_output_invalid",
                f"contract fields {misplaced} must be placed inside "
                "edit.contract, not at edit/proposal top level")
        if not isinstance(edit, dict) or set(edit) - {"site", "expected_hex",
                                                      "evidence", "contract",
                                                      "source", "mode",
                                                      "effect", "primitive"}:
            raise RepairError("model_output_invalid",
                              "Edit fields: site, expected_hex, evidence, "
                              "contract, source, mode, effect, primitive")
        mode = edit.get("mode", "leaf")
        if mode not in {"leaf", "wrapper"}:
            raise RepairError("model_output_invalid",
                              "edit.mode must be leaf or wrapper")
        site = edit.get("site")
        if type(site) is not int or not 0 < site < (1 << 48) or site % 4 != 0:
            raise RepairError("model_output_invalid",
                              "site must be a word-aligned virtual address")
        if any(e["site"] == site for e in clean):
            raise RepairError("model_output_invalid", "Duplicate or overlapping edit sites")
        if not _site_hex(edit.get("expected_hex")):
            raise RepairError("model_output_invalid",
                              "expected_hex must be complete site bytes in hex")
        cited = edit.get("evidence")
        if not isinstance(cited, list) or not cited \
                or not all(isinstance(e, str) for e in cited):
            raise RepairError("model_output_invalid",
                              "evidence must be a non-empty list of ledger ids")
        entries = []
        for evidence_id in cited:
            entry = ledger.get(evidence_id)
            if entry is None:
                raise RepairError("model_output_invalid",
                                  f"Unknown evidence id: {evidence_id}")
            if entry.get("kind") == "model_code_site" and ledger.code_site_rejected(evidence_id):
                raise RepairError("model_output_invalid",
                                  "Proposal cites rejected nomination evidence")
            entries.append(entry)
        anchors = [e for e in entries if e["kind"] == "model_code_site"]
        if not anchors:
            raise RepairError("model_output_invalid",
                              "No model_code_site evidence cited; register a "
                              "model-selected redirectable call site before "
                              "proposing")
        matching_anchor = next(
            (a for a in anchors
             if a["site"] == site and a["bytes_hex"].lower() == edit["expected_hex"].lower()),
            None,
        )
        if matching_anchor is None:
            raise RepairError("model_output_invalid",
                              "site/expected_hex do not match any cited evidence "
                              "(fabricated or stale edit)")
        r_start = (
            matching_anchor.get("redirect_vaddr")
            if isinstance(matching_anchor.get("redirect_vaddr"), int)
            else site
        )
        r_span = (
            matching_anchor.get("redirect_span")
            if isinstance(matching_anchor.get("redirect_span"), int)
            and matching_anchor["redirect_span"] > 0
            else max(4, len(bytes.fromhex(edit["expected_hex"])))
        )
        r_end = r_start + r_span
        if any(r_start < prev_end and prev_start < r_end for prev_start, prev_end in seen_ranges):
            raise RepairError("model_output_invalid", "Duplicate or overlapping edit sites")
        seen_ranges.append((r_start, r_end))
        if require_runtime_hit:
            probe = _runtime_hit_for_site(ledger, site)
            if probe is None or probe.get("outcome") != "hit":
                controller_failure = bool(
                    probe is not None
                    and probe.get("claim_kind") == "controller_probe_failure")
                error = RepairError(
                    "model_output_invalid",
                    f"Patch site {site:#x} has no confirmed runtime hit; "
                    + ("the last probe was a controller failure, so this site "
                       "is unproven rather than rejected"
                       if controller_failure else
                       "localization must select a site executed by the trigger"))
                error.details = {
                    "category": "runtime_gate_rejected",
                    "site": site,
                    "runtime_probe": {
                        "evidence": probe.get("id") if probe else None,
                        "site": probe.get("site") if probe else site,
                        "site_hex": probe.get("site_hex")
                                    if probe else f"0x{site:08x}",
                        "outcome": probe.get("outcome") if probe else None,
                        "failure_kind": probe.get("failure_kind")
                                        if probe else None,
                        "claim_kind": (probe.get("claim_kind")
                                       if probe else "site_observation"),
                        "affects_site_fact": (probe.get("affects_site_fact", True)
                                              if probe else True),
                    },
                    "retry_scope": "relocalize",
                }
                raise error
        raw_primitive = edit.get("primitive")
        effect = edit.get("effect")
        if effect is not None and raw_primitive is not None:
            raise RepairError("model_output_invalid",
                              "edit cannot set both effect and primitive")
        compiled_primitive = None
        clean_primitive = None
        if raw_primitive is not None:
            clean_primitive = validate_patch_primitive(raw_primitive)
            compiled_primitive = compile_patch_primitive(clean_primitive)
        contract = edit.get("contract")
        if contract is None and compiled_primitive is not None:
            contract = compiled_primitive["contract"]
        if not isinstance(contract, dict):
            raise RepairError(
                "model_output_invalid",
                "edit.contract must be an object containing exactly "
                "abi, bounds, preserve, invalid; contract fields are "
                "never top-level")
        unexpected = sorted(set(contract) - set(CONTRACT_FIELDS))
        missing = sorted(set(CONTRACT_FIELDS) - set(contract))
        if unexpected or missing:
            raise RepairError(
                "model_output_invalid",
                "edit.contract requires exactly abi, bounds, preserve, "
                f"invalid; unexpected={unexpected}, missing={missing}")
        for field, pattern in CONTRACT_FIELDS.items():
            value = contract.get(field)
            if not isinstance(value, str) or not re.fullmatch(pattern, value, re.DOTALL):
                raise RepairError("model_output_invalid",
                                  f"contract.{field} must be 1..800 chars")
        effect = edit.get("effect")
        if effect is None:
            source = edit.get("source")
            if source is None and compiled_primitive is not None:
                source = compiled_primitive["source"]
            if not isinstance(source, str) or not 16 <= len(source) <= MAX_SOURCE_BYTES:
                raise RepairError(
                    "model_output_invalid",
                    f"source must be {16}..{MAX_SOURCE_BYTES} chars of C")
        elif not isinstance(effect, dict):
            raise RepairError("model_output_invalid",
                              "edit.effect must be an object")
        elif effect.get("kind") not in STRUCTURED_EFFECT_FIELDS:
            raise RepairError(
                "model_output_invalid",
                "edit.effect.kind must be one of "
                f"{sorted(STRUCTURED_EFFECT_FIELDS)}")
        elif (effect.get("kind")
              in STRUCTURED_EFFECT_KINDS_REQUIRING_AUTHORIZATION
              and effect.get("kind") not in allowed_effects):
            raise RepairError(
                "model_output_invalid",
                f"effect kind {effect.get('kind')} requires controller "
                "authorization")
        elif set(effect) != STRUCTURED_EFFECT_FIELDS[effect["kind"]]:
            raise RepairError(
                "model_output_invalid",
                f"edit.effect fields for {effect['kind']}: "
                f"{sorted(STRUCTURED_EFFECT_FIELDS[effect['kind']])}")
        else:
            source = None
            effect_evidence = effect.get("evidence")
            if (not isinstance(effect_evidence, list)
                    or not effect_evidence
                    or not all(isinstance(item, str)
                               for item in effect_evidence)):
                raise RepairError("model_output_invalid",
                                  "effect.evidence must be ledger evidence ids")
            unknown = [
                item for item in effect_evidence
                if ledger.get(item) is None
            ]
            if unknown:
                raise RepairError(
                    "model_output_invalid",
                    f"effect evidence not cited by this edit: {unknown}")
            clean_effect = {key: effect[key]
                            for key in STRUCTURED_EFFECT_FIELDS[effect["kind"]]}
            required_fallback = {
                "bounded_normalization": "call_original",
                "capacity_guard": "skip_original",
                "return_normalization": "return_original",
            }.get(clean_effect["kind"])
            if (required_fallback is not None
                    and clean_effect.get("fallback") != required_fallback):
                raise RepairError(
                    "model_output_invalid",
                    f"edit.effect.fallback for {clean_effect['kind']} must be "
                    f"{required_fallback!r}")
            if clean_effect["kind"] == "bounded_normalization":
                for ev_id in effect_evidence:
                    ev_entry = ledger.get(ev_id) or {}
                    if (ev_entry.get("observation") == "callee_return_value"
                            or ev_entry.get("argument_index") == -1):
                        raise RepairError(
                            "model_output_invalid",
                            "bounded_normalization cannot cite "
                            "callee_return_value capacity evidence")
        clean.append({"site": site,
                      "expected_hex": edit["expected_hex"].lower(),
                      "evidence": cited,
                      "mode": mode,
                      "contract": {f: contract[f] for f in CONTRACT_FIELDS},
                      **({"source": source} if effect is None else {}),
                      **({"primitive": clean_primitive} if clean_primitive is not None else {}),
                      **({"effect": clean_effect} if effect is not None else {})})
    rationale = proposal.get("rationale")
    if rationale is not None and (not isinstance(rationale, str)
                                  or not 1 <= len(rationale) <= 2000):
        raise RepairError("model_output_invalid", "rationale must be 1..2000 chars")
    plan_id = proposal.get("plan_id")
    if plan_id is not None and (
            not isinstance(plan_id, str)
            or not re.fullmatch(r"[0-9a-f]{64}", plan_id)):
        raise RepairError("model_output_invalid",
                          "plan_id must be a lowercase SHA-256 digest")
    return {
        "edits": clean,
        **({"plan_id": plan_id} if plan_id is not None else {}),
        **({"rationale": rationale} if rationale is not None else {}),
    }


def candidate_payload(entry: dict) -> dict:
    """Return only fields needed to cite one model-selected code site."""
    payload = {"evidence": entry.get("evidence", entry.get("id")),
               "site": entry["site"], "bytes_hex": entry["bytes_hex"]}
    for key in ("sequence", "kind", "redirect_span", "target", "target_hex",
                "delay_slot_hex"):
        if entry.get(key) is not None:
            payload[key] = entry[key]
    runtime_probe = entry.get("runtime_probe")
    if isinstance(runtime_probe, dict):
        payload["runtime_probe"] = {
            key: runtime_probe.get(key)
            for key in ("evidence", "site", "site_hex", "outcome")
            if runtime_probe.get(key) is not None
        }
    call_arguments = entry.get("call_arguments")
    if isinstance(call_arguments, dict):
        payload["call_arguments_evidence"] = {
            key: call_arguments[key]
            for key in ("evidence", "site", "site_hex", "callee",
                        "op", "arguments", "destination_stack_capacity",
                        "callee_internal_stack_buffer",
                        "downstream_callee_stack_buffer",
                        "request_source_decision",
                        "request_source_warnings", "capacity",
                        "wrapper_guard_evidence", "return_value_usage")
            if key in call_arguments
        }
    return payload
