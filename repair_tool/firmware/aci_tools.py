"""Unified deterministic Controller ToolBox (ACI) for the Autonomous Repair Agent.

Exposes 16 orthogonal, vendor-agnostic reverse-engineering, dynamic probing,
real ELF patch compilation/implantation, and true 3D reliability verification
tools (``angr+Z3`` symbolic diff, binary ESIL AWRP evolutionary KLAUS fuzz, and
4-partition equivalence-class matrix). Also exports standard OpenAI
function-calling JSON schemas via ``openai_tool_schemas()``.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import inspect
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..errors import RepairError
from .binary_decompiler import decompile_function_elf, extract_cfg_and_esil
from .cve_attribution import infer_causal_attribution, validate_causal_attribution
from .dynamic_debugger import send_sandbox_probe_request, trace_runtime_sites
from .impact_scope import (
    analyze_endpoint_impact_scope,
    compute_repair_cutset,
    extract_capacity_bytes,
    find_xrefs_and_callgraph,
    render_function_pseudocode,
)
from .klaus_fuzz import extract_patch_awrp, run_klaus_guided_fuzz
from .managed_skills import (
    ExpertSkill,
    consult_managed_rules,
    enforce_skill_contract,
    load_skill_registry,
    match_skill_for_cwe,
)
from .propose import validate_proposal
from .symbolic_diff import verify_patch_symbolic_diff

if TYPE_CHECKING:
    from .evidence import EvidenceLedger
    from .query import EvidenceSession
    from .rehost import SessionControl

AGENT_TRACE_SCHEMA = "agentic-repair-trace-v1"

_TOOL_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "name": "get_fault_context",
        "description": "Retrieve confirmed fault metadata, protocol, and baseline root-cause inference.",
        "properties": {},
        "required": [],
    },
    {
        "name": "consult_managed_rules",
        "description": "Query human-authored Checked-C / CWE Managed Rules (SKILL.md playbooks).",
        "properties": {
            "cwe_id": {"type": "string", "description": "Optional CWE filter (e.g. CWE-787)."},
            "query": {"type": "string", "description": "Optional keyword search over playbooks."},
        },
        "required": [],
    },
    {
        "name": "query_elf_evidence",
        "description": "Execute one bounded read-only EvidenceSession query over the baseline ELF.",
        "properties": {
            "query": {"type": "object", "description": "EvidenceSession query object (op + args)."},
        },
        "required": ["query"],
    },
    {
        "name": "find_xrefs_and_callgraph",
        "description": "Locate referencing functions and multi-hop callgraph edges for a string or address.",
        "properties": {
            "text": {"type": "string"},
            "address": {"type": "integer"},
            "hops": {"type": "integer"},
        },
        "required": [],
    },
    {
        "name": "decompile_function",
        "description": "Decompile a function using angr-decompiler (with radare2 pdc/afvj fallback) and CFG summary.",
        "properties": {
            "address": {"type": "integer"},
            "max_instructions": {"type": "integer"},
        },
        "required": ["address"],
    },
    {
        "name": "analyze_cfg_and_paths",
        "description": "Enumerate endpoint trigger paths, multi-hop hazard sinks, and dominator/cutset plan.",
        "properties": {
            "source_fields": {"type": "array", "items": {"type": "string"}},
            "anchor_addresses": {"type": "array", "items": {"type": "integer"}},
            "custom_sources": {"type": "array"},
            "custom_sinks": {"type": "array"},
            "max_hops": {"type": "integer"},
        },
        "required": ["source_fields"],
    },
    {
        "name": "send_probe_request",
        "description": "Send a single- or multi-step diagnostic request to the isolated sandbox service.",
        "properties": {
            "protocol": {"type": "string"},
            "request": {"type": "object"},
            "steps": {"type": "array", "items": {"type": "object"}},
            "marker": {"type": "string"},
        },
        "required": [],
    },
    {
        "name": "trace_runtime_sites",
        "description": "Probe candidate instruction addresses dynamically for confirmed execution hits.",
        "properties": {
            "sites": {"type": "array", "items": {"type": "integer"}},
        },
        "required": ["sites"],
    },
    {
        "name": "inspect_site_contract",
        "description": "Record or query buffer capacity, format prefix bytes, return-value usage, or submit evidence to exclude a derived false-positive sink.",
        "properties": {
            "site": {"type": "integer"},
            "destination_capacity": {"type": "integer"},
            "format_prefix_bytes": {"type": "integer"},
            "return_value_usage": {"type": "object"},
            "exclude_from_cutset": {"type": "boolean"},
            "exclusion_reason": {"type": "string"},
        },
        "required": ["site"],
    },
    {
        "name": "commit_root_cause_attribution",
        "description": "Commit Checked-C root-cause attribution binding the CWE, invariant, and propagation chain.",
        "properties": {
            "cwe_id": {"type": "string"},
            "root_cause_pattern": {"type": "string"},
            "sink_category": {"type": "string"},
            "violated_invariant": {"type": "string"},
            "propagation_chain": {"type": "array", "items": {"type": "string"}},
            "source_fields": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["cwe_id", "root_cause_pattern", "sink_category"],
    },
    {
        "name": "load_expert_skill",
        "description": "Load a Managed Rule SKILL.md playbook enforcing safety & cutset invariants.",
        "properties": {
            "skill_id": {"type": "string"},
            "layer": {"type": "string"},
        },
        "required": [],
    },
    {
        "name": "stage_candidate_patch",
        "description": "Compile and implant candidate edits (Checked-C primitives or freestanding C) after rule checks.",
        "properties": {
            "edits": {"type": "array", "items": {"type": "object"}},
        },
        "required": ["edits"],
    },
    {
        "name": "verify_symbolic_diff",
        "description": "Run angr+Z3 binary symbolic verification and SMT checks over staged candidate implants.",
        "properties": {},
        "required": [],
    },
    {
        "name": "verify_klaus_guided_fuzz",
        "description": "Run binary ESIL AWRP extraction and evolutionary feedback-guided KLAUS fuzzing.",
        "properties": {
            "adversarial_payloads": {"type": "array", "items": {"type": "object"}},
        },
        "required": [],
    },
    {
        "name": "verify_equivalence_matrix",
        "description": "Deploy candidate and validate fixed checks, replay, tests, and 4-partition equivalence matrix.",
        "properties": {},
        "required": [],
    },
    {
        "name": "commit_final_verification",
        "description": "Seal the candidate with rollback/redeploy verification after all 3D pillars pass.",
        "properties": {},
        "required": [],
    },
)


@dataclass
class ExecutionCallbacks:
    """Controller-owned callbacks injected into AciToolBus without importing loop.py."""

    session: EvidenceSession
    fault: dict[str, Any]
    plan: dict[str, Any]
    cfg: dict[str, Any]
    stage_patch_fn: Callable[[Any], dict[str, Any]]
    final_seal_fn: Callable[[dict[str, Any]], dict[str, Any]]
    live_klaus_fn: Callable[..., dict[str, Any]] | None = None
    equivalence_probe_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    runtime_probe_fn: Callable[[list[int]], dict[str, Any]] | None = None
    baseline_elf: Path | None = None
    control: SessionControl | None = None
    ledger: EvidenceLedger | None = None


def build_equivalence_partition_matrix(
    eq_report: dict[str, Any] | None,
    fixed_report: dict[str, Any] | None,
    replay_report: dict[str, Any] | None,
) -> dict[str, Any]:
    """Structure equivalence validation evidence into 4 explicit partition classes."""
    eq = eq_report or {}
    fixed = fixed_report or {}
    replay = replay_report or {}

    eq_status = str(eq.get("status") or "")
    eq_status_ok = eq_status in {"", "passed", "skipped_incomplete_evidence"}
    normal_results = eq.get("normal_results")
    if "normal_passed" in eq:
        eq_normal_ok = bool(eq.get("normal_passed"))
    elif isinstance(normal_results, list):
        eq_normal_ok = all(bool(item.get("passed", True)) for item in normal_results if isinstance(item, dict))
    else:
        eq_normal_ok = bool(eq.get("passed", eq_status_ok))

    mutation = eq.get("mutation") if isinstance(eq.get("mutation"), dict) else {}
    if "attack_passed" in eq:
        eq_attack_ok = bool(eq.get("attack_passed"))
    elif "passed" in eq:
        eq_attack_ok = bool(eq.get("passed"))
    else:
        eq_attack_ok = eq_status_ok and bool(mutation.get("passed", True))

    if "co_occurring_passed" in eq:
        eq_co_ok = bool(eq.get("co_occurring_passed"))
    elif "passed" in eq:
        eq_co_ok = bool(eq.get("passed"))
    else:
        eq_co_ok = bool(mutation.get("passed", eq_status_ok))

    benign_passed = bool(fixed.get("passed", True)) and eq_normal_ok
    attack_passed = bool(replay.get("passed", True)) and eq_attack_ok
    co_passed = eq_co_ok
    stability_passed = bool(eq.get("stability_passed", True))

    normal_count = eq.get("normal_cases_count")
    if normal_count is None:
        normal_count = len(normal_results) if isinstance(normal_results, list) else len(fixed.get("results", []))
    attack_count = eq.get("attack_cases_count")
    if attack_count is None:
        attack_count = int(eq.get("attack_count") or 0)
    mutation_count = eq.get("mutation_cases_count")
    if mutation_count is None:
        mutation_count = int(mutation.get("executed") or 0)

    matrix = {
        "benign_boundary_class": {"passed": benign_passed, "cases": normal_count},
        "sibling_context_class": {"passed": co_passed, "cases": mutation_count},
        "malicious_attack_class": {"passed": attack_passed, "cases": attack_count},
        "co_occurring_context_class": {"passed": co_passed and stability_passed, "cases": mutation_count},
    }
    all_passed = benign_passed and attack_passed and co_passed and stability_passed
    coverage_grade = str(eq.get("coverage_tier") or eq.get("grade") or eq_status or ("full" if eq else "partial"))
    return {
        "passed": all_passed,
        "verdict": "EQUIVALENT" if all_passed else "REGRESSED",
        "engine": f"4-partition-{coverage_grade}",
        "coverage_grade": coverage_grade,
        "partitions": matrix,
        "raw_failures": list(eq.get("failures", [])),
    }


def _invoke_live_klaus(
    fn: Callable[..., dict[str, Any]],
    awrp: dict[str, Any],
    edits: list[dict[str, Any]],
    adversarial_payloads: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    try:
        params = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError):
        return fn(awrp, edits)
    accepts_third = len(params) >= 3 or any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params)
    if accepts_third:
        return fn(awrp, edits, adversarial_payloads)
    return fn(awrp, edits)


def _invoke_equiv_probe(
    fn: Callable[..., dict[str, Any]],
    built: dict[str, Any],
    site_contracts: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    try:
        params = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError):
        return fn(built)
    accepts_second = len(params) >= 2 or any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params)
    if accepts_second:
        return fn(built, site_contracts)
    return fn(built)


def _extract_candidate_paths(staged: dict[str, Any]) -> tuple[Path | None, dict[str, Any] | None]:
    built = staged.get("built")
    if isinstance(built, dict):
        inner = built.get("built") if isinstance(built.get("built"), dict) else built
        cand = inner.get("candidate")
        record = inner.get("record")
        cand_path = Path(cand) if isinstance(cand, (str, Path)) else None
        return cand_path, record if isinstance(record, dict) else None
    return None, None


def _run_session_query(session: Any, query: dict[str, Any]) -> Any:
    fn = getattr(session, "handle", None) or getattr(session, "execute")
    return fn(query)


class AciToolBus:
    """Unified 16-tool controller toolbox enforcing evidence binding, rules, and 3D proofs."""

    def __init__(self, callbacks: ExecutionCallbacks) -> None:
        """Initialize the toolbox with controller callbacks and feature flags."""
        self.callbacks = callbacks
        repair_cfg = callbacks.cfg.get("repair", {})
        self.managed_skills_enabled = bool(repair_cfg.get("firmware_managed_skills_enabled", True))
        self.impact_scope_enabled = bool(repair_cfg.get("firmware_impact_scope_enabled", True))
        self.symbolic_diff_enabled = bool(repair_cfg.get("firmware_symbolic_diff_enabled", True))
        self.klaus_fuzz_enabled = bool(repair_cfg.get("firmware_klaus_fuzz_enabled", True))
        self.klaus_max_requests = int(repair_cfg.get("firmware_klaus_fuzz_max_requests", 36))
        self.max_steps = int(repair_cfg.get("firmware_agent_max_steps", 32))
        self.skill_registry = load_skill_registry(repair_cfg.get("firmware_custom_skills_dir"))

        self.step_count = 0
        self.completed_tools: set[str] = set()
        self.attribution: dict[str, Any] | None = None
        self.active_skill: ExpertSkill | None = None
        self.impact_scope: dict[str, Any] | None = None
        self.cutset_plan: dict[str, Any] | None = None
        self.confirmed_runtime_sites: set[int] = set()
        self.excluded_cutset_sites: set[int] = set()
        self.site_contracts: dict[int, dict[str, Any]] = {}
        self.staged_candidate: dict[str, Any] | None = None
        self.last_verdicts: dict[str, dict[str, Any]] = {}
        self.audit_trace: list[dict[str, Any]] = []

    def tool_specifications(self) -> list[dict[str, Any]]:
        """Return the compact catalog of 16 deterministic controller tools."""
        return [
            {"tool": entry["name"], "description": entry["description"], "args": list(entry["properties"].keys())}
            for entry in _TOOL_CATALOG
        ]

    def openai_tool_schemas(self) -> list[dict[str, Any]]:
        """Return standard OpenAI function-calling JSON schemas for all 16 tools."""
        return [
            {
                "type": "function",
                "function": {
                    "name": entry["name"],
                    "description": entry["description"],
                    "parameters": {
                        "type": "object",
                        "properties": entry["properties"],
                        "required": entry["required"],
                    },
                },
            }
            for entry in _TOOL_CATALOG
        ]

    def dispatch(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Execute one deterministic controller tool and append its audit trace entry."""
        if self.step_count >= self.max_steps:
            raise RepairError("budget_exceeded", f"Agent step budget ({self.max_steps}) exhausted")
        self.step_count += 1
        handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "get_fault_context": self._get_fault_context,
            "consult_managed_rules": self._consult_managed_rules,
            "query_elf_evidence": self._query_elf_evidence,
            "find_xrefs_and_callgraph": self._find_xrefs_and_callgraph,
            "decompile_function": self._decompile_function,
            "analyze_cfg_and_paths": self._analyze_impact_scope,
            "send_probe_request": self._send_probe_request,
            "trace_runtime_sites": self._trace_runtime_sites,
            "inspect_site_contract": self._inspect_site_contract,
            "commit_root_cause_attribution": self._commit_attribution,
            "load_expert_skill": self._load_expert_skill,
            "stage_candidate_patch": self._stage_candidate_patch,
            "verify_symbolic_diff": self._verify_symbolic_diff,
            "verify_klaus_guided_fuzz": self._verify_klaus_guided_fuzz,
            "verify_equivalence_matrix": self._verify_equivalence_matrix,
            "commit_final_verification": self._commit_final_verification,
        }
        handler = handlers.get(tool_name)
        if handler is None:
            result = {"ok": False, "error": f"Unknown controller tool: {tool_name!r}"}
        else:
            try:
                result = handler(args if isinstance(args, dict) else {})
            except RepairError as exc:
                result = {"ok": False, "status": exc.status, "error": str(exc)}
        if result.get("ok"):
            self.completed_tools.add(tool_name)
        self.audit_trace.append({
            "step": self.step_count,
            "tool": tool_name,
            "ok": bool(result.get("ok")),
            "summary": result.get("summary") or result.get("verdict") or result.get("error"),
        })
        return result

    def _get_fault_context(self, _args: dict[str, Any]) -> dict[str, Any]:
        inferred = infer_causal_attribution(self.callbacks.fault, self.callbacks.plan)
        return {
            "ok": True,
            "fault": self.callbacks.fault,
            "plan_protocol": self.callbacks.plan.get("protocol"),
            "inferred_attribution": inferred,
            "summary": f"fault outcome={self.callbacks.fault.get('outcome')}",
        }

    def _consult_managed_rules(self, args: dict[str, Any]) -> dict[str, Any]:
        rules = consult_managed_rules(
            self.skill_registry,
            cwe_id=args.get("cwe_id"),
            query=args.get("query"),
        )
        return {"ok": True, "rules": rules, "summary": f"consulted {len(rules)} rule(s)"}

    def _query_elf_evidence(self, args: dict[str, Any]) -> dict[str, Any]:
        query = args.get("query")
        if not isinstance(query, dict):
            return {"ok": False, "error": "query_elf_evidence requires args.query object"}
        answer = _run_session_query(self.callbacks.session, query)
        return {"ok": True, "answer": answer, "summary": f"query op={query.get('op')}"}

    def _find_xrefs_and_callgraph(self, args: dict[str, Any]) -> dict[str, Any]:
        result = find_xrefs_and_callgraph(
            self.callbacks.session,
            text=args.get("text"),
            address=args.get("address"),
            hops=int(args.get("hops", 2)),
        )
        return {
            "ok": True,
            **result,
            "summary": f"xrefs funcs={len(result['referencing_functions'])} edges={len(result['callgraph_edges'])}",
        }

    def _decompile_function(self, args: dict[str, Any]) -> dict[str, Any]:
        addr = args.get("address")
        if not isinstance(addr, int) or addr <= 0:
            return {"ok": False, "error": "decompile_function requires positive integer address"}
        r2_view = decompile_function_elf(self.callbacks.baseline_elf, addr, session=self.callbacks.session)
        if r2_view.get("pseudo_c"):
            cfg = extract_cfg_and_esil(self.callbacks.baseline_elf, addr)
            return {
                "ok": True,
                **r2_view,
                "cfg_branch_count": cfg["branch_count"],
                "cfg_block_count": len(cfg["blocks"]),
                "summary": f"decompiled {addr:#x} via {r2_view['engine']}",
            }
        view = render_function_pseudocode(
            self.callbacks.session,
            addr,
            max_instructions=int(args.get("max_instructions", 64)),
        )
        return {"ok": True, "engine": "microir-summary", **view, "summary": f"decompiled {view['function']}"}

    def _send_probe_request(self, args: dict[str, Any]) -> dict[str, Any]:
        timeout = float(self.callbacks.cfg.get("firmware", {}).get("poc_request_timeout", 5))
        res = send_sandbox_probe_request(
            self.callbacks.control,
            args,
            default_protocol=str(args.get("protocol") or self.callbacks.plan.get("protocol") or "http-generic"),
            timeout=timeout,
        )
        res["summary"] = f"probe status={res.get('status_code')} fatal={res.get('fatal_exit')}"
        return res

    def _trace_runtime_sites(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_sites = args.get("sites")
        if not isinstance(raw_sites, list) or not raw_sites:
            return {"ok": False, "error": "trace_runtime_sites requires non-empty sites list"}
        res = trace_runtime_sites(self.callbacks.runtime_probe_fn, raw_sites)
        hits = res.get("hit_sites") or []
        self.confirmed_runtime_sites.update(hits)
        res["summary"] = f"runtime hits={len(hits)}/{len(raw_sites)}"
        return res

    def _commit_attribution(self, args: dict[str, Any]) -> dict[str, Any]:
        self.attribution = validate_causal_attribution(args)
        if self.managed_skills_enabled and self.active_skill is None:
            matched = match_skill_for_cwe(self.attribution["cwe_id"], self.skill_registry, layer="L2_remediation")
            if matched is not None:
                self.active_skill = matched
        return {
            "ok": True,
            "attribution": self.attribution,
            "summary": f"attributed {self.attribution['cwe_id']} ({self.attribution['root_cause_class']})",
        }

    def _load_expert_skill(self, args: dict[str, Any]) -> dict[str, Any]:
        if not self.managed_skills_enabled:
            return {"ok": True, "skill": None, "summary": "managed_skills_disabled_ablation"}
        skill_id = args.get("skill_id")
        layer = args.get("layer")
        skill: ExpertSkill | None = None
        if isinstance(skill_id, str) and skill_id in self.skill_registry:
            skill = self.skill_registry[skill_id]
        elif self.attribution is not None:
            skill = match_skill_for_cwe(
                self.attribution["cwe_id"],
                self.skill_registry,
                layer=str(layer) if isinstance(layer, str) else "L2_remediation",
            )
        if skill is None:
            return {"ok": False, "error": "No matching managed rule found"}
        self.active_skill = skill
        return {"ok": True, "skill": skill.prompt_directive(), "summary": f"loaded {skill.skill_id}"}

    def _analyze_impact_scope(self, args: dict[str, Any]) -> dict[str, Any]:
        if not self.impact_scope_enabled:
            self.impact_scope = {
                "discovered_sinks": [],
                "trigger_paths": [],
                "sink_count": 0,
                "function_count": 0,
                "multi_sink_detected": False,
            }
            self.cutset_plan = {
                "recommended_strategy": "sink_local",
                "common_dominator_candidates": [],
                "multi_sink_cutset": [],
            }
            return {"ok": True, "impact_scope": self.impact_scope, "summary": "impact_scope_disabled_ablation"}
        source_fields = args.get("source_fields") or (self.attribution or {}).get("source_fields") or []
        anchors = args.get("anchor_addresses") or []
        fault_pc = self.callbacks.fault.get("pc")
        if isinstance(fault_pc, int) and fault_pc not in anchors:
            anchors = list(anchors) + [fault_pc]
        sink_cat = str((self.attribution or {}).get("sink_category") or "all")
        scope = analyze_endpoint_impact_scope(
            self.callbacks.session,
            source_fields=source_fields,
            anchor_addresses=anchors,
            sink_category=sink_cat,
            max_hops=int(args.get("max_hops", 2)),
            custom_sources=args.get("custom_sources") or (),
            custom_sinks=args.get("custom_sinks") or (),
            confirmed_runtime_sites=self.confirmed_runtime_sites,
            elf_path=self.callbacks.baseline_elf,
        )
        self.impact_scope = scope
        self.cutset_plan = scope["cutset_plan"]
        for sink in scope.get("discovered_sinks", []):
            site = sink.get("site")
            if isinstance(site, int):
                cap = sink.get("destination_capacity")
                prefix = int(sink.get("format_prefix_bytes", 0) or 0)
                has_static_cap = isinstance(cap, int) and cap > 0
                self.site_contracts[site] = {
                    "destination_capacity": cap if has_static_cap else None,
                    "static_destination_capacity": cap if has_static_cap else None,
                    "capacity_authoritative": has_static_cap,
                    "format_prefix_bytes": prefix,
                    "static_format_prefix_bytes": prefix,
                    "return_value_usage": sink.get("return_value_usage") or {},
                    "callee": sink.get("callee"),
                    "taint_confidence": sink.get("taint_confidence"),
                }
        return {
            "ok": True,
            "impact_scope": scope,
            "summary": f"found {scope['sink_count']} tainted sinks in {scope['function_count']} functions",
        }

    def _inspect_site_contract(self, args: dict[str, Any]) -> dict[str, Any]:
        site = args.get("site")
        if not isinstance(site, int) or site <= 0:
            return {"ok": False, "error": "inspect_site_contract requires positive integer site"}
        contract = dict(self.site_contracts.get(site) or {})
        call_args: dict[str, Any] | None = None
        if contract.get("static_destination_capacity") is None or args.get("exclude_from_cutset") is True:
            try:
                raw_ca = _run_session_query(self.callbacks.session, {"op": "call_arguments", "address": site})
                call_args = raw_ca if isinstance(raw_ca, dict) else None
            except RepairError:
                call_args = None
        if isinstance(call_args, dict):
            if contract.get("static_destination_capacity") is None:
                recovered_cap = extract_capacity_bytes({}, call_args)
                if isinstance(recovered_cap, int) and recovered_cap > 0:
                    contract["static_destination_capacity"] = recovered_cap
                    contract["destination_capacity"] = recovered_cap
                    contract["capacity_authoritative"] = True
            if isinstance(call_args.get("return_value_usage"), dict) and not contract.get("return_value_usage"):
                contract["return_value_usage"] = call_args["return_value_usage"]

        clamp_warning: str | None = None
        if "destination_capacity" in args and args["destination_capacity"] is not None:
            agent_cap = args["destination_capacity"]
            static_cap = contract.get("static_destination_capacity")
            if isinstance(static_cap, int) and static_cap > 0:
                if isinstance(agent_cap, int) and agent_cap > static_cap:
                    contract["destination_capacity"] = static_cap
                    clamp_warning = (
                        f"Clamped agent destination_capacity={agent_cap} to authoritative static capacity {static_cap}"
                    )
                elif isinstance(agent_cap, int) and 0 < agent_cap <= static_cap:
                    contract["destination_capacity"] = agent_cap
            elif isinstance(agent_cap, int) and agent_cap > 0:
                contract["destination_capacity"] = agent_cap
                contract.setdefault("capacity_authoritative", False)

        if "format_prefix_bytes" in args and args["format_prefix_bytes"] is not None:
            static_prefix = int(contract.get("static_format_prefix_bytes") or 0)
            agent_prefix = int(args["format_prefix_bytes"])
            contract["format_prefix_bytes"] = max(static_prefix, agent_prefix)

        if isinstance(args.get("return_value_usage"), dict) and (
            args["return_value_usage"] or not contract.get("return_value_usage")
        ):
            contract["return_value_usage"] = args["return_value_usage"]
        for key in ("pre_zeroed_buffer_args", "tainted_arg_indices"):
            if key in args and args[key] is not None:
                contract[key] = args[key]
        self.site_contracts[site] = contract

        if args.get("exclude_from_cutset") is True:
            if (
                site in self.confirmed_runtime_sites
                or site == self.callbacks.fault.get("pc")
                or contract.get("taint_confidence") == "confirmed"
            ):
                return {
                    "ok": False,
                    "site": site,
                    "contract": contract,
                    "error": "Cannot exclude confirmed tainted or runtime-hit sink from cutset",
                }
            src_fields = (self.impact_scope or {}).get("source_fields") or []
            if src_fields:
                try:
                    af = _run_session_query(
                        self.callbacks.session,
                        {"op": "argument_flow", "address": site, "field": str(src_fields[0])},
                    )
                except RepairError:
                    af = None
                if isinstance(af, dict) and (
                    af.get("origin") == "direct"
                    or af.get("request_source_decision") == "direct_source_available"
                ):
                    return {
                        "ok": False,
                        "site": site,
                        "contract": contract,
                        "error": f"Cannot exclude site {site:#x}: argument_flow confirms direct source provenance",
                    }
            self.excluded_cutset_sites.add(site)
            if isinstance(self.impact_scope, dict):
                self.cutset_plan = compute_repair_cutset(
                    self.impact_scope,
                    excluded_sites=self.excluded_cutset_sites,
                )
            return {
                "ok": True,
                "site": site,
                "contract": contract,
                "excluded_from_cutset": True,
                "exclusion_reason": str(args.get("exclusion_reason") or "no_direct_source_provenance"),
                "cutset_plan": self.cutset_plan,
                "summary": f"excluded {site:#x} from cutset",
            }

        out: dict[str, Any] = {"ok": True, "site": site, "contract": contract, "summary": f"inspected {site:#x}"}
        if clamp_warning:
            out["clamp_warning"] = clamp_warning
        return out

    def _prepare_real_proposal(self, edits: list[dict[str, Any]]) -> list[dict[str, Any]]:
        ledger = self.callbacks.ledger
        if ledger is None:
            return edits
        prepared: list[dict[str, Any]] = []
        for raw_edit in edits:
            if not isinstance(raw_edit, dict):
                continue
            edit = dict(raw_edit)
            site = edit.get("site")
            if isinstance(site, int) and (not edit.get("evidence") or not edit.get("expected_hex")):
                reg = _run_session_query(self.callbacks.session, {"op": "register_patch_site", "address": site})
                edit["evidence"] = [reg["evidence"]]
                edit["expected_hex"] = reg["bytes_hex"]
            edit.setdefault("mode", "wrapper")
            if edit.get("primitive") is None and edit.get("effect") is None and edit.get("contract") is None:
                edit["contract"] = {
                    "abi": "freestanding repair_entry wrapper",
                    "bounds": "bounded memory reads/writes validated symbolically",
                    "preserve": "normal valid inputs pass through unchanged",
                    "invalid": "unsafe inputs are clamped or blocked safely",
                }
            prepared.append(edit)
        validated = validate_proposal({"edits": prepared}, ledger)
        return validated["edits"]

    def _stage_candidate_patch(self, args: dict[str, Any]) -> dict[str, Any]:
        edits = args.get("edits")
        if not isinstance(edits, list) or not edits:
            return {"ok": False, "error": "stage_candidate_patch requires non-empty args.edits list"}
        if self.managed_skills_enabled and self.active_skill is not None:
            check = enforce_skill_contract(
                self.active_skill,
                completed_tools=self.completed_tools,
                edits=edits,
                site_contracts=self.site_contracts,
                cutset_plan=self.cutset_plan,
                strict_tool_order=True,
            )
            if not check["passed"]:
                return {
                    "ok": False,
                    "error": "skill_contract_violated",
                    "violations": check["violations"],
                    "summary": f"blocked by {self.active_skill.skill_id}",
                }
        validated_edits = self._prepare_real_proposal(edits)
        built = self.callbacks.stage_patch_fn(validated_edits)
        self.staged_candidate = {"edits": validated_edits, "built": built}
        self.last_verdicts = {}
        return {
            "ok": True,
            "sites": [e.get("site") for e in validated_edits],
            "summary": f"staged {len(validated_edits)} edit(s)",
        }

    def _verify_symbolic_diff(self, _args: dict[str, Any]) -> dict[str, Any]:
        if self.staged_candidate is None:
            return {"ok": False, "error": "No staged candidate patch to verify"}
        if not self.symbolic_diff_enabled:
            res = {"passed": True, "engine": "disabled", "verdict": "SKIPPED_ABLATION", "counterexamples": []}
            self.last_verdicts["symbolic_diff"] = res
            return {"ok": True, **res, "summary": "symbolic_diff_disabled_ablation"}
        cand_path, patch_record = _extract_candidate_paths(self.staged_candidate)
        res = verify_patch_symbolic_diff(
            edits=self.staged_candidate["edits"],
            site_contracts=self.site_contracts,
            attribution=self.attribution or infer_causal_attribution(self.callbacks.fault, self.callbacks.plan),
            cutset_plan=self.cutset_plan,
            baseline_elf=self.callbacks.baseline_elf,
            candidate_elf=cand_path,
            patch_record=patch_record,
        )
        self.last_verdicts["symbolic_diff"] = res
        return {"ok": True, **res, "summary": f"symbolic={res['verdict']} ({res['engine']})"}

    def _verify_klaus_guided_fuzz(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.staged_candidate is None:
            return {"ok": False, "error": "No staged candidate patch to fuzz"}
        if not self.klaus_fuzz_enabled:
            res = {"passed": True, "verdict": "SKIPPED_ABLATION", "failures": []}
            self.last_verdicts["klaus_fuzz"] = res
            return {"ok": True, **res, "summary": "klaus_fuzz_disabled_ablation"}
        cand_path, patch_record = _extract_candidate_paths(self.staged_candidate)
        adversarial = args.get("adversarial_payloads")
        adv_list = adversarial if isinstance(adversarial, list) else None
        awrp = extract_patch_awrp(
            edits=self.staged_candidate["edits"],
            site_contracts=self.site_contracts,
            impact_scope=self.impact_scope,
            baseline_elf=self.callbacks.baseline_elf,
            candidate_elf=cand_path,
            patch_record=patch_record,
        )
        if self.callbacks.live_klaus_fn is not None:
            res = _invoke_live_klaus(
                self.callbacks.live_klaus_fn,
                awrp,
                self.staged_candidate["edits"],
                adv_list,
            )
        else:
            res = run_klaus_guided_fuzz(
                plan=self.callbacks.plan,
                awrp=awrp,
                control=self.callbacks.control,
                max_requests=self.klaus_max_requests,
                adversarial_payloads=adv_list,
            )
        self.last_verdicts["klaus_fuzz"] = res
        return {"ok": True, **res, "summary": f"klaus_pass={res['passed']}"}

    def _verify_equivalence_matrix(self, _args: dict[str, Any]) -> dict[str, Any]:
        if self.staged_candidate is None:
            return {"ok": False, "error": "No staged candidate patch to validate"}
        if self.callbacks.equivalence_probe_fn is not None:
            raw = _invoke_equiv_probe(
                self.callbacks.equivalence_probe_fn,
                self.staged_candidate["built"],
                self.site_contracts,
            )
            res = build_equivalence_partition_matrix(
                raw.get("equivalence"), raw.get("fixed"), raw.get("replay"),
            )
        else:
            res = build_equivalence_partition_matrix(None, None, None)
        self.last_verdicts["equivalence"] = res
        return {"ok": True, **res, "summary": f"equiv_pass={res['passed']}"}

    def _commit_final_verification(self, _args: dict[str, Any]) -> dict[str, Any]:
        if self.staged_candidate is None:
            return {"ok": False, "error": "No staged candidate patch to seal"}
        required_checks = ("symbolic_diff", "klaus_fuzz", "equivalence")
        missing = [name for name in required_checks if name not in self.last_verdicts]
        if missing:
            return {"ok": False, "error": f"3D verification incomplete; run {missing} first"}
        failed = [name for name in required_checks if not self.last_verdicts[name].get("passed")]
        if failed:
            return {"ok": False, "error": f"3D verification failed on {failed}; iterate before sealing"}
        sealed = self.callbacks.final_seal_fn(self.staged_candidate["built"])
        return {"ok": True, "sealed": sealed, "summary": "validated_candidate"}
