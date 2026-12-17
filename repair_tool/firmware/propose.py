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

import json
import re

from ..arch.platforms import platform
from ..arch.registry import architecture_backend
from ..config import RepairError
from .evidence import EvidenceLedger
from .patch_primitives import compile_patch_primitive, validate_patch_primitive
from .semantic_oracle import is_semantic_violation_outcome

MAX_SOURCE_BYTES = 8192
MAX_EDITS = 4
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
        if any(abs(e["site"] - site) < 16 for e in clean):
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
        if not any(a["site"] == site and a["bytes_hex"].lower() == edit["expected_hex"].lower()
                   for a in anchors):
            raise RepairError("model_output_invalid",
                              "site/expected_hex do not match any cited evidence "
                              "(fabricated or stale edit)")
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
                        "wrapper_guard_evidence")
            if key in call_arguments
        }
    return payload


def proposal_prompt(localization: dict, fault: dict, *, rounds_left: int,
                    feedback: dict | None = None,
                    architecture: str = "mips32be") -> str:
    """Prompt for one repair round using only model-selected code sites."""
    candidates = localization.get("model_code_sites", [])
    backend = architecture_backend(architecture)
    compiler = " ".join((
        "clang", f"--target={backend.compiler_target}",
        *backend.compiler_flags,
    ))
    target_description = (
        f"Target: {platform(architecture).label} {backend.endianness}-endian ELF "
        f"(sha256 {localization['target_sha256'][:16]}...).")
    listing = "\n".join(
        "  - " + json.dumps(candidate_payload(c), separators=(",", ":"),
                            ensure_ascii=False)
        for c in candidates[:40])
    if not listing:
        listing = "  (no model-selected code-site evidence supplied)"
    request = fault.get("request") if isinstance(fault.get("request"), dict) else {}
    if request.get("method") is not None and request.get("path") is not None:
        outcome_label = (
            str(fault.get("outcome")).replace("_", " ")
            if is_semantic_violation_outcome(fault.get("outcome"))
            else fault.get("signal", "fatal exit")
        )
        fault_description = (
            f"request {request.get('method', 'GET')} {request['path']} causes "
            f"{outcome_label}")
    else:
        marker = fault.get("marker") if isinstance(fault.get("marker"), dict) else {}
        marker_description = ""
        if marker:
            marker_description = (
                f" The confirmed marker is {marker.get('guest_path')!r}"
                f" (created={bool(marker.get('created'))}, "
                f"empty={bool(marker.get('empty'))}).")
        fault_description = (
            f"outcome {fault.get('outcome', 'fault confirmed')} under protocol "
            f"{fault.get('protocol', 'unknown')}.{marker_description}")
    exit_record = (fault.get("exit_record")
                   if isinstance(fault.get("exit_record"), dict) else {})
    pid_description = (
        f" in target process (pid {exit_record.get('pid')})"
        if exit_record.get("pid") is not None else
        " with stable target identity and no fatal exit")
    anomalous = localization.get("anomalous_request_fields")
    if isinstance(anomalous, list) and anomalous:
        sizes = "; ".join(
            f"{item.get('location')} field {item.get('field')!r} measured "
            f"{item.get('trigger_length_bytes')} bytes on the confirmed "
            f"trigger"
            + (f" (normal request: {item.get('baseline_length_bytes')} bytes)"
               if item.get("baseline_length_bytes") is not None else
               " (absent on the normal control request)")
            for item in anomalous if isinstance(item, dict))
        trigger_sizes_description = (
            "\nController-measured trigger sizes (compare each with the "
            "statically recovered destination capacity before judging "
            "whether a copy can overflow): " + sizes + ".")
    else:
        trigger_sizes_description = ""
    candidates_block = f"""Code sites selected during model localization:
Each item is one evidence record. Use its evidence id and copy its site and
bytes_hex exactly.
{listing}"""
    localization_rules = """Critical localization/feedback rules:
- The already selected site is not mandatory when prior candidate feedback
  shows that its layer cannot preserve required behavior. In that case return
  the explicit semantic rejection form so the controller relocalizes; do not
  invent a leaf replacement that guesses behavior.
- A command sink, input lookup, and state lookup have different effects on
  valid requests. A replacement that returns a status cannot perform the
  original callee's effect. Only propose an edit when the cited call evidence
  shows how both the confirmed invalid trigger and every required control
  request are preserved or safely bypassed.
- Feedback with retry_scope=relocalize is authoritative process direction.
  Only use it as a site fact when the feedback says the observation
  affects_site_fact=true. If it is a controller/probe infrastructure failure,
  the site remains unproven rather than rejected; find decisive new evidence or
  a different confirmed layer, but do not claim the original site was unsafe.
- Feedback with retry_scope=same_localization and controller_required_edits
  means the controller authorized one wrapper-predicate correction. Keep every
  required site and mode exactly unchanged and correct only repair_entry. Do
  not spend that correction on a new site or a leaf mode.
- A block-only wrapper is insufficient when the confirmed attacker value can
  reach later copies. If prior feedback says the site executed but the trigger
  still crashed, either bound the exact writable request-owned argument in
  place and return 0 to preserve the callee, or use the explicit semantic
  rejection form and relocalize to the downstream sink. Do not claim write
  safety without ownership and bounds evidence. In-place mutation is allowed
  only when feedback contains inplace_normalization.authorized=true for this
  exact site and the cited argument chain reaches a confirmed input lookup."""
    authorization = (
        feedback.get("inplace_normalization")
        if isinstance(feedback, dict) else None)
    if isinstance(authorization, dict) \
            and authorization.get("authorized") is True \
            and type(authorization.get("max_bound")) is int:
        max_bound = authorization["max_bound"]
        structured = authorization.get("patch_ir") is True
        capacity_evidence = authorization.get("capacity_evidence")
        localization_rules += (
            f"\n- In-place authorization is a fact, not an algorithm: one "
            f"write to the cited request-owned argument is allowed, and its "
            f"offset/value must be no larger than the controller maximum "
            f"{max_bound}. Choose and justify the offset, terminating value, "
            "and required-control preservation yourself.")
        if structured:
            localization_rules += (
                "\n- For patch_ir=true, submit edit.effect with "
                "kind=bounded_normalization, the authorized argument index, "
                "your chosen maximum offset/value bounds, and "
                "fallback=call_original. Omit source. The controller "
                "generates and proves all machine code; do not write C.")
            if capacity_evidence is not None:
                localization_rules += (
                    f"\n- effect.evidence must include {capacity_evidence}; "
                    "it records the runtime read/mapping capacity decision.")
    capacity_authorization = (
        feedback.get("controller_authorized_effect")
        if isinstance(feedback, dict) else None)
    if isinstance(capacity_authorization, dict) \
            and capacity_authorization.get("kind") in {
                "capacity_guard", "bounded_normalization",
                "return_normalization"}:
        fields_note = (
            "plan_id, max_offset, termination, fallback, and every required "
            if capacity_authorization.get("kind") == "return_normalization"
            else "plan_id, argument, max_offset, fallback, and every required "
        )
        localization_rules += (
            "\n- A controller repair plan authorizes exactly one "
            f"{capacity_authorization.get('kind')} structured effect for site "
            f"{capacity_authorization.get('site_hex')}. Copy the supplied "
            f"{fields_note}"
            "evidence id exactly. Omit C source. Do not choose another site, "
            "argument, bound, or fallback.")
    if isinstance(feedback, dict) \
            and feedback.get("controller_repair_plan") is not None:
        localization_rules += (
            "\n- controller_repair_plan is authoritative; copy its plan_id "
            "verbatim. Do not compute, infer, or reuse a plan id from "
            "another run or candidate.")
    shared_constraints = (
        feedback.get("repair_shared_constraints")
        if isinstance(feedback, dict) else None)
    if isinstance(shared_constraints, dict):
        hypotheses = shared_constraints.get("hypotheses")
        hypotheses = (
            [item for item in hypotheses if isinstance(item, dict)]
            if isinstance(hypotheses, list) else [])
        constraint_lines = []
        for item in hypotheses[:16]:
            entry = {
                "hypothesis": item.get("hypothesis"),
                "status": item.get("status"),
                "runtime_state": item.get("runtime_state"),
                "evidence": item.get("evidence"),
                "meaning": item.get("meaning"),
            }
            if item.get("actionable") is True:
                entry["actionable"] = True
                entry["required_action"] = (
                    "this lookup-return site is a valid patch target: wrap "
                    "the original call, bound the returned request-owned "
                    "value in place or truncate at the controller-proven "
                    "bound, then return the original lookup result")
            constraint_lines.append(
                "  - " + json.dumps(entry, separators=(",", ":"),
                                   ensure_ascii=False))
        if constraint_lines:
            localization_rules += (
                "\n- Shared runtime constraints below are authoritative "
                "history. Never revive a hypothesis marked "
                "contradicted_by_runtime unless newer runtime evidence "
                "explicitly supersedes it.\n" + "\n".join(constraint_lines))
            inference = shared_constraints.get("controller_inference")
            if isinstance(inference, str) and inference:
                localization_rules += (
                    "\n- Controller inference over these constraints: "
                    + inference)
    source_escalation = (
        feedback.get("source_first_escalation")
        if isinstance(feedback, dict) else None)
    if isinstance(source_escalation, dict):
        exact = source_escalation.get("required_exact_site")
        exact = exact if isinstance(exact, dict) else {}
        localization_rules += (
            "\n- Source-boundary escalation is active. The selected "
            "input-lookup call returns the request value; a wrapper around "
            "it must call the original lookup and preserve its return value. "
            "Do not replace the callee or fabricate a null result. Do not "
            f"treat the lookup as a downstream copy. Required exact site: "
            f"{exact.get('site_hex')} with expected bytes "
            f"{exact.get('expected_hex')}.")
    analogies = (
        feedback.get("repair_analogies")
        if isinstance(feedback, dict) else None)
    if isinstance(analogies, dict):
        records = analogies.get("analogies")
        records = ([item for item in records if isinstance(item, dict)]
                   if isinstance(records, list) else [])
        if records:
            localization_rules += (
                "\n- Advisory analogies below are prior-case patterns, not "
                "facts about this target. Use them to choose investigation "
                "and repair layers, never to justify an unobserved write.\n"
                + "\n".join(
                    "  - " + json.dumps({
                        "lesson": item.get("lesson"),
                        "preferred_layer": item.get("preferred_layer"),
                        "avoid": item.get("avoid"),
                    }, separators=(",", ":"), ensure_ascii=False)
                    for item in records[:4]))
    fmt_constraints = localization.get("format_string_constraints")
    if isinstance(fmt_constraints, dict) and fmt_constraints.get("rule"):
        localization_rules += (
            "\n- Format-string constraint: " + str(fmt_constraints["rule"]))
    if len(candidates) > 1:
        localization_rules += (
            "\n- Multiple model_code_sites are registered above. When a "
            "single edit cannot protect every buffer/callee limit along the "
            "path, `edits` may contain 1 to 4 edit entries (each citing its "
            "own `model_code_site` evidence id and exact `site` + "
            "`expected_hex`). Respect any `downstream_callee_stack_buffer` or "
            "`callee_internal_stack_buffer` bounds alongside destination "
            "capacity.")
    if isinstance(fault, dict) and is_semantic_violation_outcome(fault.get("outcome")):
        sem_outcome = str(fault.get("outcome"))
        localization_rules += (
            f"\n- Non-crash semantic violation (`{sem_outcome}`): this "
            "defect is NOT a buffer overflow. `safe_max_offset`, destination-buffer "
            "capacity proofs, and `inplace_normalization.authorization` are NOT required "
            "for a read-only `mode=\"wrapper\"` guard. Do NOT return semantic rejection "
            "merely because `safe_max_offset` is null or `inplace_normalization` is absent.\n"
            "- Prefer a read-only `mode=\"wrapper\"` at an execution/render/SQL/auth sink "
            "(such as `exec_sql`, `sprintf`, `websParaRequest`, `websCheckRealm`, "
            "`fputs`, `printf`, `b64_decode`, or `system`). Inspect the o32 request/query/"
            "SQL/path pointer argument read-only via bounded byte loops and character/hex "
            "comparisons (never C string literals), return nonzero ONLY to block/fail-closed "
            "on the confirmed unauthorized path, SQL metacharacter (`'`, `\"`, `;`), XSS/CRLF "
            "sequence (`<`, `>`, `\"`, `'`, `\\r`, `\\n`), or violation trigger, and return 0 "
            "so all valid/normal control requests invoke the original callee unchanged.\n"
            "- Wrapper return ABI (`repair_trampoline`): returning nonzero skips the original "
            "callee and sets `$v0 = 0` (`NULL` / `0`) for the caller! Never wrap a pointer-"
            "returning allocator/lookup (e.g. `strdup*`, `malloc`) if the caller dereferences "
            "the result or wraps a comparator (`strcmp`/`webncasestrcmp`) where `$v0 == 0` means "
            "equal/match unless skipping with `$v0 = 0` is what fails closed; prefer `void`/"
            "output/dispatch/SQL/auth calls where skipping suppresses the unsafe action or returns "
            "denied (`0`).\n"
            "- Always verify the exact o32 register mapping (`$a0`..`$a3`) from the cited "
            "disassembly/call_arguments evidence before inspecting an argument (for instance, "
            "confirm which register holds `src` vs `dst` vs `sql` vs `path` vs `len`).\n"
            "- URL-encoded and pre-decode carriers: when inspecting pre-decode URL/query/"
            "form buffers (e.g. `strcat`/`sprintf`/`sobj_add_string`/`websWrite`), remember "
            "equivalences test raw (`<`, `>`, `'`, `\"`) AND URL-encoded (`%3c`, `%3e`, `%22`, "
            "`%27`, `%25`) metacharacters; reject `'%'` (`0x25`) too when the input before "
            "decoding should be plain text/tokens and vendor code later decodes `%XX`.\n"
            "- Vendor string/template sinks (such as `sobj_add_string`, `xmldbc_ephp`, "
            "`websWrite`) are valid `mode=\"wrapper\"` sinks when one argument holds the "
            "user-controlled fragment.")
    if isinstance(fault, dict) and fault.get("outcome") == "command_injection_marker":
        localization_rules += (
            "\n- Command-injection non-NULL handle warning: some callers check `FILE *fp = "
            "popen(cmd, \"r\")` (or similar non-NULL allocator/stream handle) and exit(1)/"
            "abort if skipping the call returns `$v0 == 0` (`NULL`). If disassembly shows the "
            "caller exits on `$v0 == 0` at a formatted command call where `a0` points into a "
            "writable caller buffer (such as a stack array built by `snprintf`/`sprintf`), you "
            "may safely inspect `a0`, NUL-terminate `a0[0] = '\\0'` (when an attacker shell "
            "metacharacter outside legitimate tokens appears), and return `0` so the original "
            "callee executes an empty harmless command and still returns a valid non-NULL handle.")
    return f"""{target_description}
Confirmed fault: {fault_description}{pid_description}.
{trigger_sizes_description}

{candidates_block}

{localization_rules}

You must output exactly ONE of two JSON forms.

Normal repair proposal:
{{"edits": [{{"site": <vaddr int>, "expected_hex": "<complete site bytes hex>",
             "evidence": ["e3"], "contract": {{"abi": "...", "bounds": "...",
             "preserve": "...", "invalid": "..."}},
             "mode": "leaf",
             "source": "<complete C source>"}}]}}

Structured effect (only when the controller authorizes patch_ir=true for this
exact site):
{{"plan_id": "<controller plan id when supplied>", "edits":
    [{{"site": <vaddr int>, "expected_hex": "<complete site bytes hex>",
             "evidence": ["e3"], "contract": {{"abi": "...", "bounds": "...",
             "preserve": "...", "invalid": "..."}}, "mode": "wrapper",
              "effect": {{"kind": "<authorized kind>",
             "argument": <o32 argument index>, "max_offset": <int>,
              "termination": 0, "fallback": "<authorized fallback>",
             "evidence": ["argument-flow evidence id",
                          "capacity evidence id"]}}}}]}}

Semantic rejection (only when the already selected site cannot preserve a
required valid behavior; do not use it for missing evidence):
{{"edits": [], "rejection_reason": "<why neither a wrapper nor a leaf at this
site can preserve the observed valid behavior>", "retry_scope": "relocalize"}}

Rules:
- site+expected_hex MUST copy one selected code-site record above exactly.
- evidence MUST cite that record's evidence id.
- source must define exactly one function named `repair_entry`.
- mode=leaf is the default when mode is omitted: source must be a
  self-contained leaf replacement with no external calls, libc, globals, or
  helper functions.
- mode=wrapper: source must still define exactly one C function
  `repair_entry`, and it must only decide whether to permit the original call.
  Return 0 to call the original callee with all original arguments; return
  nonzero to block the original call. Do not call or reimplement the original
  callee. The controller generates the trampoline and derives the original
  callee from the verified call site; never hard-code an address in C.
  Normally do not modify argument memory. Two controlled exceptions exist:
  (1) explicit feedback with inplace_normalization.authorized=true for this site:
  you may perform one bounded terminating write to the cited request-owned pointer
  (decide offset/value from evidence, keep within max, explain preservation,
  return 0); or (2) command-injection non-NULL stream handle feedback when
  skipping the call caused the caller to exit on `$v0 == 0` and `a0` points to
  a writable caller command buffer: you may set `a0[0] = '\0'` on invalid input
  and return 0 so the original callee returns a valid non-NULL handle.
  Never write through a destination pointer, format pointer, or unrelated
  argument.
- At an exact call site, wrapper `repair_entry` receives the o32 argument
  registers after the original delay-slot argument setup, and when
  `call_arguments` includes `stack_offset: 16` / `20` (`$a4_stack_16` /
  `$a5_stack_20`), those 5th/6th o32 stack arguments are forwarded as parameters
  `a4` / `a5` of `repair_entry`. `runtime_probe`
  with outcome=hit only proves that this call executes during the confirmed
  trigger replay; it is not evidence that a predicate is correct. If
  `call_arguments_evidence` is attached to a candidate, its exact-site
  register/origin facts are authoritative and must drive the wrapper; do not
  rely on an unverified prototype.
- At a `sequence=direct_jal` site, wrapper return 0 also invokes the original
  direct target recorded by the verified site evidence; return nonzero skips
  that helper. A leaf replaces the helper call and must preserve its complete
  required effect itself.
  claim they are missing or substitute another argument. Otherwise use the
  cited `call_arguments`/disassembly history to identify the bounded argument
  whose side effect must be gated, and keep unrelated calls permissive.
- For a wrapper, derive the decision from the actual command/argument format
  and attacker-controlled fragment. Do not reject merely because any shell
  metacharacter occurs anywhere in the whole vendor command: a legitimate
  command may contain such characters outside attacker-controlled data. You
  must justify why every required valid/control request returns 0. If you
  cannot prove that, return semantic rejection instead of guessing.
- If in-place normalization is authorized, contract.bounds must name the exact
  request-owned argument, the model-selected write offset/value, and the
  controller maximum;
  contract.preserve must explain why required normal controls remain valid
  and still receive the original callee.
- Do not use string literals, compound literals, static/const data, or other
  constants that require an allocated data section. The object must contain
  executable `.text` only; derive pointers from the caller-provided arguments
  when an empty string is needed.
- Infer the parameter use, original semantics, safety conditions, and repair
  behavior from the cited disassembly and query evidence. Do not assume a
  fixed C prototype or a predetermined repair algorithm.
- The redirect replaces the original call. A leaf replacement cannot perform
  the original callee's external effect. If valid requests depend on that
  effect and the call arguments are already available at the selected site,
  prefer mode=wrapper: return nonzero only for the confirmed invalid trigger
  and return 0 for required valid triggers. If neither leaf nor wrapper can
  preserve the observed valid behavior, return the explicit semantic
  rejection form. Never fabricate a patch merely to make edits non-empty.
- contract: abi=the inferred calling convention; bounds=memory access
  assumptions and limits; preserve=behavior retained for valid inputs;
  invalid=behavior for invalid inputs.
- contract.preserve must reference observed valid/control behavior, and
  contract.invalid must explain how the confirmed malicious trigger is blocked.
- The compiler is {compiler}; the generated object must satisfy the
  leaf-function restrictions above.
- rounds_left: {rounds_left}. If the supplied evidence and failure feedback
  are insufficient, investigate in the localization/relocalization phase
  instead of guessing; only return the proposal JSON when you can justify
  the cited edit.
"""
