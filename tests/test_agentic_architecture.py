"""Comprehensive tests for the unified 0.6.0 Autonomous Agent architecture (Design 1/2/3)."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from repair_tool.config import DEFAULTS, load_config
from repair_tool.errors import RepairError
from repair_tool.firmware.aci_tools import (
    AGENT_TRACE_SCHEMA,
    AciToolBus,
    ExecutionCallbacks,
)
from repair_tool.firmware.agent_runtime import WorkingMemory, parse_agent_tool_call
from repair_tool.firmware.agent_workflow import AgenticFirmwareWorkflow
from repair_tool.firmware.cve_attribution import (
    CAUSAL_ATTRIBUTION_SCHEMA,
    analyze_cve_dataset,
    infer_causal_attribution,
    validate_causal_attribution,
)
from repair_tool.firmware.dynamic_debugger import (
    deliver_sandbox_observation,
    send_sandbox_probe_request,
)
from repair_tool.firmware.impact_scope import (
    IMPACT_SCOPE_SCHEMA,
    _looks_like_input_getter,
    _matches_callee_category,
    analyze_endpoint_impact_scope,
    compute_repair_cutset,
)
from repair_tool.firmware.klaus_fuzz import KLAUS_FUZZ_SCHEMA, run_klaus_guided_fuzz
from repair_tool.firmware.managed_skills import (
    enforce_skill_contract,
    load_skill_registry,
    match_skill_for_cwe,
)
from repair_tool.firmware.symbolic_diff import verify_patch_symbolic_diff


class _FakeSession:
    """Minimal EvidenceSession stub implementing ``handle(query)``."""

    def __init__(self) -> None:
        self.calls_by_func = {
            0x401000: [
                {"site": 0x401020, "callee": "websGetVar", "target": 0x400500, "redirectable": True},
                {"site": 0x401040, "callee": "sprintf", "target": 0x400510, "redirectable": True},
                {"site": 0x401060, "callee": "strcpy", "target": 0x400520, "redirectable": True},
                {"site": 0x401080, "callee": "doSystemCmd", "target": 0x400530, "redirectable": True},
            ]
        }

    def handle(self, query: dict) -> dict:
        op = query.get("op")
        if op == "request_source_dataflow":
            return {
                "input_lookups": [
                    {"function": {"start": 0x401000, "name": "handle_cfg"}, "site": 0x401020, "callee": "websGetVar"}
                ],
                "direct_source_consumers": [
                    {"function": {"start": 0x401000, "name": "handle_cfg"}, "site": 0x401040, "callee": "sprintf"},
                ],
                "derived_source_consumers": [
                    {"function": {"start": 0x401000, "name": "handle_cfg"}, "site": 0x401060, "callee": "strcpy"},
                ],
            }
        if op == "containing_function":
            return {"start": 0x401000, "name": "handle_cfg"}
        if op == "function_calls":
            return {"calls": self.calls_by_func.get(query.get("address"), []), "truncated": False}
        if op == "call_arguments":
            site = query.get("address")
            if site == 0x401040:
                return {"arguments": [{"ascii": "cmd=%s"}]}
            return {"arguments": []}
        if op == "argument_flow":
            return {"destination_capacity": 64}
        if op == "disassemble":
            return {"instructions": [{"vaddr": query.get("address"), "text": "nop"}]}
        raise RepairError("model_output_invalid", f"unexpected op: {op}")


def test_single_source_skills_load_and_enforce_strict_tool_order():
    registry = load_skill_registry()
    assert len(registry) >= 8
    skill = match_skill_for_cwe("CWE-787", registry, layer="L2_remediation")
    assert skill is not None
    assert "bounds_guard" in skill.allowed_primitives

    # Strict tool order rejects missing prerequisite tool calls.
    bad = enforce_skill_contract(
        skill,
        completed_tools={"inspect_site_contract"},
        edits=[{"site": 0x401040, "primitive": {"kind": "bounds_guard", "max_len": 32}}],
        site_contracts={},
        strict_tool_order=True,
    )
    assert bad["passed"] is False
    assert any(v["rule"] == "mandatory_tools_missing" for v in bad["violations"])

    # Canonical tool names pass without legacy aliases.
    res = enforce_skill_contract(
        skill,
        completed_tools=set(skill.mandatory_tools),
        edits=[{"site": 0x401040, "primitive": {"kind": "bounds_guard", "max_len": 32}}],
        site_contracts={},
        strict_tool_order=True,
    )
    assert res["passed"] is True

    # Draft alias in historical traces still normalizes cleanly.
    aliased_tools = {
        "analyze_endpoint_impact_scope" if t == "analyze_cfg_and_paths" else t
        for t in skill.mandatory_tools
    }
    res_alias = enforce_skill_contract(
        skill,
        completed_tools=aliased_tools,
        edits=[{"site": 0x401040, "primitive": {"kind": "bounds_guard", "max_len": 32}}],
        site_contracts={},
        strict_tool_order=True,
    )
    assert res_alias["passed"] is True


def test_impact_scope_detects_vendor_sdk_wrappers_and_multi_sink_cutset():
    assert _looks_like_input_getter("websGetVar") is True
    assert _looks_like_input_getter("nvram_safe_get") is True
    assert _matches_callee_category("doSystemCmd", "command") is True
    assert _matches_callee_category("websWrite", "output") is True

    scope = analyze_endpoint_impact_scope(_FakeSession(), source_fields=["hostname"], sink_category="all")
    assert scope["schema"] == IMPACT_SCOPE_SCHEMA
    assert scope["multi_sink_detected"] is True
    sinks = {s["site"] for s in scope["discovered_sinks"]}
    assert {0x401040, 0x401060, 0x401080}.issubset(sinks)
    cutset = compute_repair_cutset(scope)
    assert cutset["total_redirectable_sinks"] >= 3


def test_aci_tool_bus_exposes_16_orthogonal_tools_and_openai_schemas():
    cb = ExecutionCallbacks(
        session=_FakeSession(),
        fault={"outcome": "fatal_exit", "signal": "SIGSEGV"},
        plan={"protocol": "http-ascii-get-head-port80", "requests": []},
        cfg={"repair": {"firmware_agent_max_steps": 16}},
        stage_patch_fn=lambda edits: {"edits": edits},
        final_seal_fn=lambda built: {"status": "validated_candidate"},
    )
    bus = AciToolBus(cb)
    schemas = bus.openai_tool_schemas()
    assert len(schemas) == 16
    names = {item["function"]["name"] for item in schemas}
    assert "analyze_cfg_and_paths" in names
    assert "decompile_function" in names
    assert "send_probe_request" in names
    assert "commit_final_verification" in names
    for removed in (
        "analyze_endpoint_impact_scope",
        "decompile_function_view",
        "probe_runtime_addresses",
        "submit_for_final_verdict",
        "commit_scout_impact_brief",
    ):
        assert removed not in names
    assert AGENT_TRACE_SCHEMA == "agentic-repair-trace-v1"


def test_symbolic_diff_compiles_primitive_source_and_enforces_cutset():
    attr = infer_causal_attribution({"outcome": "fatal_exit", "signal_name": "SIGSEGV"}, {})
    assert attr["schema"] == CAUSAL_ATTRIBUTION_SCHEMA
    assert validate_causal_attribution(attr)["cwe_id"] == "CWE-787"

    cutset = {
        "common_dominator_candidates": [],
        "multi_sink_cutset": [
            {"site": 0x401040, "callee": "sprintf", "destination_capacity": 64},
            {"site": 0x401060, "callee": "strcpy", "destination_capacity": 64},
        ],
    }
    # Missing 2nd sink fails symbolic diff even when 1st edit primitive is safe.
    bad = verify_patch_symbolic_diff(
        edits=[{"site": 0x401040, "primitive": {"kind": "bounds_guard", "max_len": 64}}],
        site_contracts={0x401040: {"destination_capacity": 64}},
        attribution=attr,
        cutset_plan=cutset,
    )
    assert bad["passed"] is False
    assert any(ce["reason"] == "unpatched_reachable_sink" for ce in bad["counterexamples"])

    # Covering both sinks with primitive-only edits (no explicit C source) passes UNSAT.
    good = verify_patch_symbolic_diff(
        edits=[
            {"site": 0x401040, "primitive": {"kind": "bounds_guard", "max_len": 64}},
            {"site": 0x401060, "primitive": {"kind": "bounded_copy", "max_len": 64}},
        ],
        site_contracts={
            0x401040: {"destination_capacity": 64},
            0x401060: {"destination_capacity": 64},
        },
        attribution=attr,
        cutset_plan=cutset,
    )
    assert good["passed"] is True
    assert good["verdict"] == "UNSAT"


def test_deliver_sandbox_observation_and_send_probe_request(tmp_path: Path, monkeypatch):
    from repair_tool.firmware import dynamic_debugger as dd

    calls: list[dict] = []

    def fake_execute_steps(control, steps, *, protocol, phase, exit_timeout, marker=None, allow_fatal_exit=False):
        calls.append({
            "steps": steps,
            "protocol": protocol,
            "phase": phase,
            "marker": marker,
            "allow_fatal_exit": allow_fatal_exit,
        })
        return {
            "passed": True,
            "results": [{"id": "probe", "status": "ok", "http_status": 200, "response": b"HTTP/1.1 200 OK\r\n\r\nok"}],
        }

    monkeypatch.setattr(dd, "execute_steps", fake_execute_steps)
    monkeypatch.setattr(dd, "deliver_request", lambda *a, **k: {"response": b"HTTP/1.1 200 OK\r\n\r\nok"})
    monkeypatch.setattr(dd, "observe_exits", lambda control, exits_before, timeout: [])
    ctrl = SimpleNamespace(
        session=tmp_path,
        target_exits=lambda: [],
        current_target=lambda: {"pid": 1, "sha256": "abc"},
    )

    obs = deliver_sandbox_observation(
        ctrl,
        steps=[{"id": "probe", "method": "GET", "path": "/", "expect": "response"}],
        protocol="http-ascii-get-head-port80",
        exit_timeout=2.0,
    )
    assert obs["fatal_exit"] is False
    assert obs["status_code"] == 200
    assert calls[0]["protocol"] == "http-ascii-get-head-port80"
    assert calls[0]["allow_fatal_exit"] is True

    probe = send_sandbox_probe_request(
        ctrl,
        {"method": "GET", "path": "/index.html"},
        default_protocol="http-ascii-get-head-port80",
        timeout=2.0,
    )
    assert probe["ok"] is True
    assert probe["fatal_exit"] is False
    assert probe["status_code"] == 200


def test_klaus_fuzz_and_working_memory_and_deprecated_yaml_compat(tmp_path: Path):
    mem = WorkingMemory(window_turns=4)
    for i in range(6):
        mem.append(step=i + 1, thought=f"step {i}", tool="disassemble", args={"address": i}, result={"ok": True})
    msgs = mem.build_messages(initial_context={}, tool_specs=[])
    assert mem.compacted_turns == 2
    assert len(mem.turns) == 6
    assert len(msgs) == 13

    parsed = parse_agent_tool_call({
        "thought": "ok",
        "tool": "load_expert_skill",
        "args": {"skill_id": "cwe787_checkedc_spatial_bounds"},
    })
    assert parsed["tool"] == "load_expert_skill"

    parsed_native = parse_agent_tool_call({
        "tool_calls": [{"function": {"name": "get_fault_context", "arguments": "{}"}}]
    })
    assert parsed_native["tool"] == "get_fault_context"
    assert parsed_native["args"] == {}

    # Deprecated v0.5.x keys in case.yaml are tolerated cleanly and do not fail load_config.
    rootfs = tmp_path / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "sbin" / "httpd").write_bytes(b"ELF")
    poc = tmp_path / "poc.py"
    poc.write_text("print('poc')\n", encoding="utf-8")
    case_yaml = tmp_path / "case.yaml"
    case_yaml.write_text(yaml.safe_dump({
        "firmware": {
            "mode": True,
            "rootfs": str(rootfs),
            "target": "sbin/httpd",
            "checks": [{"request": {"path": "/"}, "statuses": [200], "contains": ""}],
        },
        "poc": {"path": str(poc)},
        "model": {"base_url": "https://example.test/v1", "name": "test", "api_key": "k"},
        "repair": {
            "firmware_max_rounds": 4,
            "firmware_localize_queries": 12,
            "firmware_query_reasoning_effort": "high",
            "firmware_agent_max_steps": 24,
        },
    }), encoding="utf-8")
    cfg = load_config(case_yaml)
    assert cfg["repair"]["firmware_agent_max_steps"] == 24
    assert "firmware_max_rounds" not in DEFAULTS["repair"]
    assert "firmware_max_rounds" not in cfg["repair"]

    # KLAUS campaign gracefully runs without crashing when control is None (unit dry-run).
    fuzz = run_klaus_guided_fuzz(
        plan={"protocol": "http-ascii-get-head-port80", "requests": [{"method": "GET", "path": "/?x=AAAA"}]},
        awrp={"branch_thresholds": [8], "predicate_tokens": []},
        control=None,
        max_requests=4,
    )
    assert fuzz["schema"] == KLAUS_FUZZ_SCHEMA
    assert hasattr(AgenticFirmwareWorkflow, "run")

    manifest = tmp_path / "cves.json"
    manifest.write_text(json.dumps([{"id": "CVE-TEST-1", "cwe": "CWE-787", "status": "validated_candidate"}]), encoding="utf-8")
    cve_report = analyze_cve_dataset([manifest])
    assert cve_report["total_records"] >= 1


def test_capacity_ground_truth_clamping_and_evidence_verified_cutset_exclusion():
    from repair_tool.firmware.aci_tools import build_equivalence_partition_matrix
    from repair_tool.firmware.agent_runtime import parse_agent_tool_calls

    cb = ExecutionCallbacks(
        session=_FakeSession(),
        fault={"outcome": "fatal_exit", "signal": "SIGSEGV", "pc": 0x401040},
        plan={"protocol": "http-ascii-get-head-port80", "requests": []},
        cfg={"repair": {"firmware_agent_max_steps": 16}},
        stage_patch_fn=lambda edits: {"edits": edits},
        final_seal_fn=lambda built: {"status": "validated_candidate"},
    )
    bus = AciToolBus(cb)
    bus.dispatch("analyze_cfg_and_paths", {"source_fields": ["hostname"]})
    # Agent tries to inflate authoritative static capacity 64 -> 1024; controller MUST clamp back to 64.
    insp = bus.dispatch("inspect_site_contract", {"site": 0x401040, "destination_capacity": 1024})
    assert insp["ok"] is True
    assert insp["contract"]["destination_capacity"] == 64
    assert "clamp_warning" in insp

    # Tightening capacity (64 -> 32) IS allowed.
    tighter = bus.dispatch("inspect_site_contract", {"site": 0x401040, "destination_capacity": 32})
    assert tighter["ok"] is True
    assert tighter["contract"]["destination_capacity"] == 32

    # Confirmed sink 0x401040 cannot be excluded from cutset.
    rej = bus.dispatch("inspect_site_contract", {"site": 0x401040, "exclude_from_cutset": True})
    assert rej["ok"] is False

    # Derived unconfirmed sink 0x401080 can be excluded when argument_flow shows no direct provenance.
    exc = bus.dispatch("inspect_site_contract", {"site": 0x401080, "exclude_from_cutset": True, "exclusion_reason": "local_only"})
    assert exc["ok"] is True
    assert exc["excluded_from_cutset"] is True
    assert 0x401080 in bus.cutset_plan["excluded_sites"]

    # Equivalence matrix exposes concrete verdict/engine for explainability-report.md.
    eq = build_equivalence_partition_matrix(None, None, None)
    assert eq["verdict"] == "EQUIVALENT"
    assert eq["engine"].startswith("4-partition-")

    # Multi-tool parsing + native OpenAI assistant(tool_calls) + role:tool history.
    calls = parse_agent_tool_calls({
        "thought": "batch",
        "tool_calls": [
            {"id": "c1", "function": {"name": "get_fault_context", "arguments": "{}"}},
            {"id": "c2", "function": {"name": "consult_managed_rules", "arguments": '{"cwe_id":"CWE-787"}'}},
        ],
    })
    assert [c["tool"] for c in calls] == ["get_fault_context", "consult_managed_rules"]
    mem = WorkingMemory(window_turns=4)
    mem.append(step=1, thought="batch", tool="get_fault_context", args={}, result={"ok": True}, call_id="c1", batch_id=1)
    mem.append(step=2, thought="", tool="consult_managed_rules", args={"cwe_id": "CWE-787"}, result={"ok": True}, call_id="c2", batch_id=1)
    msgs = mem.build_messages(initial_context={}, tool_specs=[], native_tools=True)
    assert len(msgs) == 4  # user bootstrap + 1 assistant(tool_calls) + 2 role=tool
    assert msgs[1]["role"] == "assistant" and len(msgs[1]["tool_calls"]) == 2
    assert msgs[2]["role"] == "tool" and msgs[2]["tool_call_id"] == "c1"
    assert msgs[3]["role"] == "tool" and msgs[3]["tool_call_id"] == "c2"


def test_nested_containing_function_normalization_and_cutset_priority(monkeypatch):
    from repair_tool.firmware import binary_decompiler
    from repair_tool.firmware.impact_scope import (
        find_xrefs_and_callgraph,
        normalize_func_meta,
        render_function_pseudocode,
    )

    class _NestedSession:
        def handle(self, query: dict) -> dict:
            op = query.get("op")
            if op == "ascii_search":
                return {"matches": [{"address": 0x3168}]}
            if op == "data_references":
                return {"references": [{"vaddr": 0x1944}]}
            if op == "containing_function":
                addr = query.get("address")
                if addr in {0x1900, 0x1944, 0x1960}:
                    return {"function": {"start": 0x1854, "end": 0x1A18, "name": "lua_duaLogoutInfoGet"}}
                return {"function": {"start": 0x1B00, "end": 0x1B80, "name": "helper_fn"}}
            if op == "callers":
                return {"callers": []}
            if op == "function_calls":
                if query.get("address") == 0x1854:
                    return {
                        "calls": [
                            {"site": 0x1900, "callee": "strcpy", "target": 0x800, "redirectable": True},
                            {"site": 0x1960, "callee": "strcpy", "target": 0x800, "redirectable": True},
                        ],
                        "truncated": False,
                    }
                return {"calls": [], "truncated": False}
            if op == "request_source_dataflow":
                return {}
            if op == "call_arguments":
                return {"arguments": []}
            if op == "argument_flow":
                return {"destination_capacity": 64}
            if op == "inline_copy_sequence":
                return {"store_count": 0}
            raise RepairError("model_output_invalid", f"unexpected op: {op}")

    sess = _NestedSession()
    assert normalize_func_meta({"function": {"start": 0x1854, "name": "foo"}}, fallback_addr=0x1944) == (0x1854, "foo")
    xrefs = find_xrefs_and_callgraph(sess, text="clientMac", hops=1)
    assert xrefs["referencing_functions"] == [
        {"start": 0x1854, "name": "lua_duaLogoutInfoGet", "ref_site": 0x1944}
    ]
    pseudo = render_function_pseudocode(sess, 0x1944)
    assert pseudo["start"] == 0x1854 and pseudo["function"] == "lua_duaLogoutInfoGet"

    # Anchors inside the same function deduplicate instead of creating bogus dict-named entries.
    scope = analyze_endpoint_impact_scope(sess, source_fields=["clientMac"], anchor_addresses=[0x1900, 0x1960])
    assert scope["function_count"] == 1
    assert scope["impacted_functions"][0]["name"] == "lua_duaLogoutInfoGet"
    assert all(not str(s.get("function") or "").startswith("{") for s in scope["discovered_sinks"])

    # decompile_function_elf passes the normalized nested start hint into _decompile_with_angr.
    seen_hints: list[int | None] = []

    def _fake_angr(elf_path, address, *, func_start_hint=None):
        del elf_path, address
        seen_hints.append(func_start_hint)
        return {"engine": "angr-decompiler", "pseudo_c": "void f() {}", "stack_vars": [], "truncated": False}

    monkeypatch.setattr(binary_decompiler, "_decompile_with_angr", _fake_angr)
    monkeypatch.setattr(binary_decompiler, "r2_available", lambda: False)
    dec = binary_decompiler.decompile_function_elf(Path(__file__), 0x1944, session=sess)
    assert dec["engine"] == "angr-decompiler"
    assert seen_hints == [0x1854]

    # Confirmed / hop_depth=0 sinks outrank lower-address hop_depth=1 derived sinks in cutset.
    cutset = compute_repair_cutset({
        "discovered_sinks": [
            {"site": 0x1000, "function_start": 0x1000, "callee": "strcpy", "taint_confidence": "derived", "hop_depth": 1, "redirectable": True},
            {"site": 0x1010, "function_start": 0x1000, "callee": "strcpy", "taint_confidence": "derived", "hop_depth": 1, "redirectable": True},
            {"site": 0x1020, "function_start": 0x1000, "callee": "strcpy", "taint_confidence": "derived", "hop_depth": 1, "redirectable": True},
            {"site": 0x1030, "function_start": 0x1000, "callee": "strcpy", "taint_confidence": "derived", "hop_depth": 1, "redirectable": True},
            {"site": 0x2000, "function_start": 0x2000, "callee": "sprintf", "taint_confidence": "confirmed", "hop_depth": 0, "redirectable": True},
        ],
        "upstream_sources": [],
    }, max_edits=4)
    assert [s["site"] for s in cutset["multi_sink_cutset"]][0] == 0x2000


def test_aci_equiv_probe_forwards_site_contracts_and_stays_backward_compatible():
    seen: list[dict] = []

    def _make_bus(equiv_fn):
        bus = AciToolBus(ExecutionCallbacks(
            session=_FakeSession(),
            fault={"outcome": "fatal_exit", "pc": 0x401040},
            plan={"protocol": "http-generic", "outcome": "fatal_exit"},
            cfg={"repair": {}},
            stage_patch_fn=lambda edits: {"candidate": "cand", "record": {"edits": edits}},
            final_seal_fn=lambda built: {"status": "validated_candidate"},
            equivalence_probe_fn=equiv_fn,
        ))
        bus.site_contracts[0x401040] = {"destination_capacity": 64, "static_destination_capacity": 64}
        bus.staged_candidate = {"edits": [{"site": 0x401040}], "built": {"record": {"edits": [{"site": 0x401040}]}}}
        return bus

    def _two_arg(built, site_contracts):
        del built
        seen.append(dict(site_contracts))
        return {"equivalence": {"status": "passed", "coverage_tier": "full"}, "fixed": {"passed": True}, "replay": {"passed": True}}

    res2 = _make_bus(_two_arg).dispatch("verify_equivalence_matrix", {})
    assert res2["ok"] is True and res2["engine"] == "4-partition-full"
    assert seen == [{0x401040: {"destination_capacity": 64, "static_destination_capacity": 64}}]

    def _one_arg(built):
        del built
        return {"equivalence": {"status": "passed"}, "fixed": {"passed": True}, "replay": {"passed": True}}

    res1 = _make_bus(_one_arg).dispatch("verify_equivalence_matrix", {})
    assert res1["ok"] is True and res1["verdict"] == "EQUIVALENT"
