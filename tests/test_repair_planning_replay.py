from __future__ import annotations

import json
from pathlib import Path

from scripts.repair_planning_replay import diagnose_run, main


def write_run(root: Path, *, status: str, rounds: list[dict]) -> Path:
    run = root / status
    (run / "final").mkdir(parents=True)
    (run / "rounds" / "001").mkdir(parents=True)
    report = {"status": status, "stage": "repair-round-1", "seconds": 1.0,
              "model_calls": [{}], "rounds": rounds}
    (run / "final" / "report.json").write_text(
        json.dumps(report), encoding="utf-8")
    (run / "rounds" / "001" / "proposal.json").write_text(json.dumps({
        "rejection_reason": "Blocking this sprintf left the trigger unchanged."
    }), encoding="utf-8")
    ledger = [
        {"kind": "controller_query", "query": {"op": "noop"}},
        {"kind": "patch_site_probe", "site": 4268768, "site_hex": "0x004122e0",
         "outcome": "inconclusive", "failure_kind": "probe_infrastructure_failed"},
        {"kind": "patch_site_probe", "site": 4275052, "site_hex": "0x00413b6c",
         "outcome": "inconclusive", "failure_kind": "probe_infrastructure_failed"},
        {"id": "e7", "kind": "controller_query", "status": "answered",
         "query": {"op": "request_source_dataflow", "field": "HTTP_SOAPACTION"},
         "answer": {
             "op": "request_source_dataflow", "field": "HTTP_SOAPACTION",
             "decision": "direct_source_available", "input_lookups": [],
             "direct_source_consumers": [], "derived_source_consumers": [{
                 "site": 4268768, "callee": "sprintf",
                 "function": {"start": 4267904, "end": 4269248,
                              "name": "hnap_main"},
                 "origin_class": "derived", "redirectable": True,
             }],
         }},
    ]
    (run / "evidence").mkdir()
    (run / "evidence" / "evidence-ledger.json").write_text(
        json.dumps(ledger), encoding="utf-8")
    return run


def test_goert_failure_identifies_non_dominating_loop(tmp_path: Path) -> None:
    run = write_run(tmp_path, status="localization_failed", rounds=[{
        "failure_triage": {"baseline_signature": {
            "signal": "SIGSEGV", "debug_context": {"pc": 4274920, "ra": 4268880}}},
        "patch_site_hit_probe": {"site": 4268768, "site_hex": "0x004122e0",
                                  "outcome": "hit", "failure_kind": None,
                                  "marker_found": True},
        "runtime_site_failure": {"status": "hit_but_unfixed"},
    }, {
        "patch_site_hit_probe": {"site": 4268768, "site_hex": "0x004122e0",
                                  "outcome": "inconclusive",
                                  "failure_kind": "probe_infrastructure_failed",
                                  "marker_found": False},
    }])

    result = diagnose_run(run)

    assert result["crash"] == {"pc": 4274920, "ra": 4268880, "signal": "SIGSEGV"}
    assert result["probe_summary"]["hit_but_unfixed"] == 1
    assert result["probe_summary"]["infrastructure_failures"] == 3
    assert result["repeated_sites"] == [{"site": 4268768, "count": 3}]
    assert {item["kind"] for item in result["findings"]} >= {
        "non_dominating_patch", "observation_gap", "address_loop",
        "strategy_contradicted",
    }
    assert "L0_source_boundary" in result["recommended_layers"]
    assert "L4_shared_sink" in result["recommended_layers"]
    assert result["repair_graph"]["schema"] == "repair-graph-v1"
    assert result["repair_graph"]["record_counts"]["request_source_dataflow"] == 1
    assert result["property_probe_reports"]
    assert all(
        item["schema"] == "property-probe-report-v1"
        for item in result["property_probe_reports"]
    )
    assert result["property_gate"]["required"] is True
    assert result["property_gate"]["blockers"]
    assert result["property_gate"]["allowed_status"] == "proposed"
    ledger = result["strategy_ledger"]
    assert ledger["schema"] == "repair-strategy-ledger-v1"
    assert ledger["strategies"]["patch-site-capability"]["status"] == "closed"
    assert (
        ledger["strategies"]["patch-site-observation"]["status"]
        == "evidence_pending"
    )
    assert ledger["strategies"]["patch-site-observation"]["investigations"] == 0
    assert ledger["strategies"]["block_only_wrapper"]["status"] == "closed"
    assert ledger["terminal"]["status"] == "strategy_search_incomplete"
    assert ledger["terminal"]["all_strategies_closed"] is False


def test_validated_candidate_remains_compatibility_only(tmp_path: Path) -> None:
    run = write_run(tmp_path, status="validated_candidate", rounds=[])
    result = diagnose_run(run)
    assert result["findings"][0]["kind"] == "accepted_run"
    assert result["recommended_layers"] == ["compatibility"]
    assert result["rejection_summary"]["strategies"] == {"block_only_wrapper": 1}


def test_cli_writes_aggregate(tmp_path: Path) -> None:
    run = write_run(tmp_path, status="localization_failed", rounds=[{
        "patch_site_hit_probe": {"site": 1, "outcome": "not_observed"},
    }])
    output = tmp_path / "diagnosis.json"
    code = main([str(run), "--output", str(output)])
    assert code == 0
    saved = json.loads(output.read_text(encoding="utf-8"))
    assert saved["schema"] == "repair-planning-diagnosis-aggregate-v1"
    assert saved["run_count"] == 1
