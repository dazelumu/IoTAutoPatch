"""KLAUS-inspired binary AWRP extraction and evolutionary feedback-guided fuzzing.

Inspired by KLAUS (USENIX Security '23):
1. Extracts Altered Write/Read Operations (AWRP) and compiled branch-threshold
   immediates directly from baseline vs candidate ELF instructions via ``radare2``
   ESIL analysis (complementing metadata from staged edits and trigger paths).
2. Runs an energy-weighted feedback-guided fuzzing loop that rewards mutations
   producing novel HTTP/response fingerprints, exploring patch thresholds,
   encoding bypasses, sibling endpoint carriers, and blocked-branch fallthrough.
"""
from __future__ import annotations

from collections.abc import Callable
import hashlib
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from .binary_decompiler import extract_instruction_window_esil
from .equivalence_cases import (
    extract_co_occurring_fields,
    extract_trigger_info,
    mutate_request_field,
)
from .dynamic_debugger import deliver_sandbox_observation

if TYPE_CHECKING:
    from .rehost import SessionControl

KLAUS_FUZZ_SCHEMA = "klaus-awrp-fuzz-v1"


def extract_binary_patch_awrp(
    *,
    baseline_elf: Path | None,
    candidate_elf: Path | None,
    patch_record: dict[str, Any] | None,
) -> dict[str, Any]:
    """Diff baseline downstream caller reads vs implanted ELF ESIL to extract true AWRP pairs."""
    if not (candidate_elf and Path(candidate_elf).is_file() and isinstance(patch_record, dict)):
        return {
            "binary_diff_available": False,
            "baseline_compared": False,
            "altered_written_regs": [],
            "altered_read_regs": [],
            "mem_writes_added": 0,
            "compiled_immediates": [],
            "awrp_pairs": [],
        }
    written: set[str] = set()
    read: set[str] = set()
    immediates: set[int] = set()
    awrp_pairs: list[dict[str, Any]] = []
    mem_writes_added = 0
    baseline_really_compared = False

    edits_by_site: dict[int, dict[str, Any]] = {
        int(item["site"]): item
        for item in (patch_record.get("edits") or [])
        if isinstance(item, dict) and isinstance(item.get("site"), int)
    }
    for imp in patch_record.get("implants") or []:
        if not isinstance(imp, dict) or not isinstance(imp.get("vaddr"), int):
            continue
        vaddr = int(imp["vaddr"])
        cand_written: set[str] = set()
        cand_insns = extract_instruction_window_esil(Path(candidate_elf), vaddr, num_instructions=48)
        for insn in cand_insns:
            eff = insn.get("effects") or {}
            cand_written.update(eff.get("written_regs") or ())
            written.update(eff.get("written_regs") or ())
            read.update(eff.get("read_regs") or ())
            for imm in eff.get("immediates") or ():
                if isinstance(imm, int) and 2 <= imm <= 4096:
                    immediates.add(imm)
            if eff.get("mem_write"):
                mem_writes_added += 1

        site = imp.get("site")
        if baseline_elf is not None and Path(baseline_elf).is_file() and isinstance(site, int) and site > 0:
            edit_rec = edits_by_site.get(site) or {}
            post_call = imp.get("post_call_vaddr")
            if isinstance(post_call, int) and post_call > 0:
                downstream_addr = post_call
            elif (
                isinstance(edit_rec.get("redirect_vaddr"), int)
                and isinstance(edit_rec.get("redirect_span"), int)
                and edit_rec["redirect_span"] > 0
            ):
                downstream_addr = int(edit_rec["redirect_vaddr"]) + int(edit_rec["redirect_span"])
            else:
                downstream_addr = site + 4
            base_downstream = extract_instruction_window_esil(
                Path(baseline_elf), downstream_addr, num_instructions=24,
            )
            if base_downstream:
                baseline_really_compared = True
                impacted_regs = cand_written | {"r0", "v0", "x0", "rax"}
                for insn in base_downstream:
                    eff = insn.get("effects") or {}
                    for imm in eff.get("immediates") or ():
                        if isinstance(imm, int) and 2 <= imm <= 4096:
                            immediates.add(imm)
                    shared = impacted_regs & set(eff.get("read_regs") or ())
                    if shared or eff.get("mem_read"):
                        awrp_pairs.append({
                            "site": site,
                            "downstream_offset": insn.get("offset"),
                            "opcode": insn.get("opcode"),
                            "shared_regs": sorted(shared),
                            "mem_read": bool(eff.get("mem_read")),
                        })

    return {
        "binary_diff_available": bool(written or read or immediates or mem_writes_added),
        "baseline_compared": baseline_really_compared,
        "altered_written_regs": sorted(written),
        "altered_read_regs": sorted(read),
        "mem_writes_added": mem_writes_added,
        "compiled_immediates": sorted(immediates)[:24],
        "awrp_pairs": awrp_pairs[:24],
    }


def extract_patch_awrp(
    *,
    edits: list[dict[str, Any]],
    site_contracts: dict[int, dict[str, Any]],
    impact_scope: dict[str, Any] | None = None,
    baseline_elf: Path | None = None,
    candidate_elf: Path | None = None,
    patch_record: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Extract combined semantic and binary-level AWRP targets for guided fuzzing."""
    altered_writes: list[dict[str, Any]] = []
    downstream_reads: list[dict[str, Any]] = []
    branch_thresholds: set[int] = set()
    predicate_tokens: set[str] = set()

    binary_awrp = extract_binary_patch_awrp(
        baseline_elf=baseline_elf,
        candidate_elf=candidate_elf,
        patch_record=patch_record,
    )
    for imm in binary_awrp.get("compiled_immediates") or ():
        for candidate in (max(1, imm - 1), imm, imm + 1):
            branch_thresholds.add(candidate)

    for edit in edits:
        site = edit.get("site")
        if not isinstance(site, int):
            continue
        prim = edit.get("primitive") if isinstance(edit.get("primitive"), dict) else {}
        kind = str(prim.get("kind") or "custom_c")
        contract = site_contracts.get(site) or {}
        ret_usage = contract.get("return_value_usage") or {}
        pre_zeroed = contract.get("pre_zeroed_buffer_args") or []

        if kind in {"bounds_guard", "bounded_copy", "bounded_append", "formatted_bounds_guard"}:
            max_len = prim.get("max_len")
            if isinstance(max_len, int) and max_len > 0:
                for candidate in (max(1, max_len - 1), max_len, max_len + 1, max_len + 16):
                    branch_thresholds.add(candidate)
            altered_writes.append({
                "site": site,
                "kind": "buffer_truncation_write" if kind in {"bounded_copy", "bounded_append"} else "branch_guard_skip",
                "pre_zeroed_buffer_args": list(pre_zeroed),
            })
        elif kind in {"charset_guard", "allowlist_charset_guard"}:
            chars = str(prim.get("blocked_chars") or ";|`$<>'\"")
            for ch in chars:
                predicate_tokens.add(ch)
                predicate_tokens.add(quote(ch, safe=""))
            altered_writes.append({"site": site, "kind": "return_register_override"})
        elif kind == "path_traversal_guard":
            predicate_tokens.update({"../", "%2e%2e/", "%252e%252e/", "..\\"})
            altered_writes.append({"site": site, "kind": "return_register_override"})
        else:
            altered_writes.append({"site": site, "kind": "return_register_override"})

        if ret_usage.get("dead_on_fallthrough") is False:
            downstream_reads.append({
                "site": site,
                "kind": "live_return_consumer",
                "risk": "possible_null_or_zero_dereference",
            })

    if isinstance(impact_scope, dict):
        for sink in impact_scope.get("discovered_sinks", []):
            if not isinstance(sink, dict) or not isinstance(sink.get("site"), int):
                continue
            downstream_reads.append({
                "site": sink["site"],
                "kind": "sibling_sink",
                "callee": sink.get("callee"),
                "destination_capacity": sink.get("destination_capacity"),
            })
            cap = sink.get("destination_capacity")
            if isinstance(cap, int) and cap > 1:
                for candidate in (cap - 1, cap, cap + 16):
                    branch_thresholds.add(candidate)

    return {
        "binary_awrp": binary_awrp,
        "altered_writes": altered_writes,
        "downstream_reads": downstream_reads,
        "branch_thresholds": sorted(branch_thresholds),
        "predicate_tokens": sorted(predicate_tokens)[:16],
    }


def _response_fingerprint(raw_bytes: bytes, status: int | None, outcome: dict[str, Any]) -> str:
    shape = f"{status}:{len(raw_bytes) // 32}:{bool(outcome.get('fatal_exit'))}:{bool(outcome.get('marker_created'))}"
    digest = hashlib.sha256(raw_bytes[:256]).hexdigest()[:8]
    return f"{shape}:{digest}"


def _mutate_seed(
    payload: str,
    generation: int,
    *,
    energy: int = 1,
    thresholds: list[int] | None = None,
) -> list[str]:
    candidates = [
        payload + ("A" * (16 * (generation + 1))),
        (
            quote(payload, safe="")
            if "%" not in payload
            else payload[: max(1, len(payload) // 2)] + "%00" + payload[-4:]
        ),
    ]
    if thresholds:
        bound = int(thresholds[generation % len(thresholds)])
        candidates.append("A" * min(max(1, bound + 1), 4096))
    return candidates[: max(1, min(3, energy))]


def generate_klaus_fuzz_cases(
    *,
    plan: dict[str, Any],
    awrp: dict[str, Any],
    max_requests: int = 36,
    adversarial_payloads: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Generate prioritized KLAUS-guided mutation seeds targeting AWRP and sibling sinks."""
    info = extract_trigger_info(plan)
    if info is None:
        return []
    cases: list[dict[str, Any]] = []

    has_awrp_targets = bool(
        (awrp.get("binary_awrp") or {}).get("awrp_pairs")
        or awrp.get("downstream_reads")
    )
    thresh_energy = 3 if has_awrp_targets else 2

    for idx, item in enumerate(adversarial_payloads or ()):
        if len(cases) >= max_requests or not isinstance(item, dict):
            break
        payload = item.get("payload")
        if not isinstance(payload, str):
            continue
        target_field = str(item.get("field_name") or info.field_name)
        cases.append({
            "case_id": f"klaus-redteam-{idx}",
            "target_mechanism": "redteam_adversarial_payload",
            "field_name": target_field,
            "payload": payload,
            "note": str(item.get("note") or ""),
            "request": mutate_request_field(info, field_name=target_field, value=payload),
            "pre_steps": list(info.pre_steps),
            "post_steps": list(info.post_steps),
            "marker": info.marker,
            "outcome": info.outcome,
            "energy": 2,
        })

    for length in awrp.get("branch_thresholds", []):
        if len(cases) >= max_requests:
            break
        payload = "A" * min(int(length), 4096)
        cases.append({
            "case_id": f"klaus-len-{length}",
            "target_mechanism": "patch_threshold_boundary",
            "field_name": info.field_name,
            "payload": payload,
            "request": mutate_request_field(info, value=payload),
            "pre_steps": list(info.pre_steps),
            "post_steps": list(info.post_steps),
            "marker": info.marker,
            "outcome": info.outcome,
            "energy": thresh_energy,
        })

    for idx, tok in enumerate(awrp.get("predicate_tokens", [])):
        if len(cases) >= max_requests:
            break
        payload = f"probe{tok}end"
        cases.append({
            "case_id": f"klaus-tok-{idx}",
            "target_mechanism": "encoding_predicate_bypass",
            "field_name": info.field_name,
            "payload": payload,
            "request": mutate_request_field(info, value=payload),
            "pre_steps": list(info.pre_steps),
            "post_steps": list(info.post_steps),
            "marker": info.marker,
            "outcome": info.outcome,
            "energy": 1,
        })

    co_fields = extract_co_occurring_fields(info, limit=4)
    sibling_payload = "B" * max(awrp.get("branch_thresholds") or [256])
    for co_field in co_fields:
        if len(cases) >= max_requests:
            break
        cases.append({
            "case_id": f"klaus-sibling-{co_field}",
            "target_mechanism": "co_occurring_carrier_probe",
            "field_name": co_field,
            "payload": sibling_payload,
            "request": mutate_request_field(info, field_name=co_field, value=sibling_payload),
            "pre_steps": list(info.pre_steps),
            "post_steps": list(info.post_steps),
            "marker": info.marker,
            "outcome": info.outcome,
            "energy": 1,
        })

    if len(cases) < max_requests:
        stress_len = max((awrp.get("branch_thresholds") or [128]) + [128]) + 64
        payload = "C" * min(stress_len, 4096)
        cases.append({
            "case_id": "klaus-awrp-stress",
            "target_mechanism": "awrp_skip_fallthrough_stress",
            "field_name": info.field_name,
            "payload": payload,
            "request": mutate_request_field(info, value=payload),
            "pre_steps": list(info.pre_steps),
            "post_steps": list(info.post_steps),
            "marker": info.marker,
            "outcome": info.outcome,
            "energy": 1,
        })

    return cases[:max_requests]


def _classify_failure(case: dict[str, Any], result: dict[str, Any]) -> str:
    mech = case.get("target_mechanism")
    if mech == "co_occurring_carrier_probe":
        return "sibling_sink_triggered"
    if mech == "encoding_predicate_bypass":
        return "predicate_bypass_triggered"
    if mech == "awrp_skip_fallthrough_stress" and result.get("fatal_exit"):
        return "awrp_downstream_crash"
    if result.get("fatal_exit"):
        return "sibling_sink_triggered"
    return "predicate_bypass_triggered"


def run_klaus_guided_fuzz(
    *,
    plan: dict[str, Any],
    awrp: dict[str, Any],
    control: SessionControl | None = None,
    default_protocol: str = "http-ascii-get-head-port80",
    exit_timeout: float = 2.0,
    max_requests: int = 36,
    adversarial_payloads: list[dict[str, Any]] | None = None,
    custom_executor: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run evolutionary feedback-guided KLAUS fuzzing over AWRP and sibling paths."""
    info = extract_trigger_info(plan)
    queue = generate_klaus_fuzz_cases(
        plan=plan,
        awrp=awrp,
        max_requests=max_requests,
        adversarial_payloads=adversarial_payloads,
    )
    queue.sort(key=lambda item: -int(item.get("energy", 1)))
    thresholds = [int(x) for x in (awrp.get("branch_thresholds") or []) if isinstance(x, int) and x > 0]
    failures: list[dict[str, Any]] = []
    seen_fingerprints: set[str] = set()
    executed = 0
    novel_feedback_hits = 0
    child_seq = 0

    while queue and executed < max_requests:
        case = queue.pop(0)
        executed += 1
        raw_resp = b""
        status: int | None = None
        if custom_executor is not None:
            outcome = custom_executor(case)
            failed = bool(outcome.get("fatal_exit") or outcome.get("marker_created") or outcome.get("violation"))
            status = outcome.get("status_code")
            raw_resp = str(outcome.get("response") or "").encode("latin-1", "ignore")
        elif control is not None:
            obs = deliver_sandbox_observation(
                control,
                request=case["request"],
                protocol=default_protocol,
                pre_steps=case.get("pre_steps") or (),
                post_steps=case.get("post_steps") or (),
                marker=case.get("marker"),
                outcome_kind=str(case.get("outcome") or ""),
                payload_text=str(case.get("payload") or ""),
                exit_timeout=exit_timeout,
            )
            raw_resp = obs["raw_response"]
            status = obs["status_code"]
            outcome = {
                "fatal_exit": obs["fatal_exit"],
                "marker_created": obs["marker_created"],
                "violation": obs["violation"],
            }
            failed = obs["fatal_exit"] or obs["marker_created"] or obs["violation"]
        else:
            outcome = {"fatal_exit": False, "marker_created": False, "violation": False, "skipped": True}
            failed = False

        fp = _response_fingerprint(raw_resp, status, outcome)
        if fp not in seen_fingerprints:
            seen_fingerprints.add(fp)
            novel_feedback_hits += 1
            if info is not None and len(queue) + executed < max_requests and child_seq < 8:
                case_energy = int(case.get("energy", 1))
                for child_payload in _mutate_seed(
                    str(case.get("payload") or ""),
                    child_seq,
                    energy=case_energy,
                    thresholds=thresholds,
                ):
                    if len(queue) + executed >= max_requests:
                        break
                    child_seq += 1
                    queue.append({
                        "case_id": f"klaus-evo-{child_seq}",
                        "target_mechanism": "evolutionary_feedback_child",
                        "field_name": case["field_name"],
                        "payload": child_payload,
                        "request": mutate_request_field(info, field_name=case["field_name"], value=child_payload),
                        "pre_steps": list(info.pre_steps),
                        "post_steps": list(info.post_steps),
                        "marker": info.marker,
                        "outcome": info.outcome,
                        "energy": max(1, case_energy - 1),
                    })
                queue.sort(key=lambda item: -int(item.get("energy", 1)))

        if failed:
            failures.append({
                "case_id": case["case_id"],
                "target_mechanism": case["target_mechanism"],
                "field_name": case["field_name"],
                "payload_len": len(case.get("payload", "")),
                "classification": _classify_failure(case, outcome),
                "outcome": outcome,
            })

    engine_name = (
        "esil-awrp-fuzzer"
        if (awrp.get("binary_awrp") or {}).get("binary_diff_available")
        else "awrp-guided-fuzzer"
    )
    return {
        "schema": KLAUS_FUZZ_SCHEMA,
        "passed": not failures,
        "verdict": "SURVIVED" if not failures else "BYPASSED",
        "engine": engine_name,
        "cases_executed": executed,
        "unique_fingerprints": len(seen_fingerprints),
        "novel_feedback_expansions": novel_feedback_hits,
        "failures": failures,
        "awrp_summary": awrp,
    }
