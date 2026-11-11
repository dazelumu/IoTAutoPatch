"""Controller-only source boundary probe input contracts."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.loop import (
    _historical_evidence_path_for_plan,
    _import_historical_evidence,
)


class _Ledger:
    def __init__(self, root: Path, target_sha: str):
        self.root = root
        self.target_sha = target_sha
        self.entries = []

    def save(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "evidence-ledger.json").write_text(
            json.dumps(self.entries), encoding="utf-8")


def test_historical_evidence_path_is_discovered_from_plan_run(tmp_path):
    run = tmp_path / "historical-run"
    plan = run / "poc-analysis" / "plan.json"
    evidence = run / "evidence" / "evidence-ledger.json"
    evidence.parent.mkdir(parents=True)
    evidence.write_text("[]", encoding="utf-8")

    assert _historical_evidence_path_for_plan(plan) == evidence


def test_source_probe_imports_only_current_target_evidence(tmp_path):
    target_sha = "a" * 64
    ledger = _Ledger(tmp_path / "new-evidence", target_sha)
    flow = SimpleNamespace(ledger_for_target=lambda: ledger)
    historical = [
        {
            "id": "e1",
            "kind": "controller_query",
            "target_sha256": target_sha,
            "query": {"op": "request_source_dataflow",
                      "field": "HTTP_SOAPACTION"},
            "answer": {"decision": "direct_source_available"},
        },
        {
            "id": "e2",
            "kind": "model_code_site",
            "target_sha256": target_sha,
        },
        {
            "id": "e3",
            "kind": "candidate_model_query",
            "target_sha256": "b" * 64,
        },
    ]
    source = tmp_path / "old-run" / "evidence" / "evidence-ledger.json"
    source.parent.mkdir(parents=True)
    source.write_text(json.dumps(historical), encoding="utf-8")

    result = _import_historical_evidence(flow, source)

    assert [item["id"] for item in ledger.entries] == ["e1", "e2"]
    assert result["entries_imported"] == 2
    assert result["request_source_dataflows"] == 1
    assert result["model_calls_performed"] == 0
    assert json.loads((ledger.root / "evidence-ledger.json").read_text()) == [
        historical[0], historical[1]]


def test_source_probe_requires_a_source_dataflow_answer(tmp_path):
    target_sha = "c" * 64
    ledger = _Ledger(tmp_path / "new-evidence", target_sha)
    flow = SimpleNamespace(ledger_for_target=lambda: ledger)
    source = tmp_path / "old-run" / "evidence" / "evidence-ledger.json"
    source.parent.mkdir(parents=True)
    source.write_text(json.dumps([{
        "id": "e1",
        "kind": "model_code_site",
        "target_sha256": target_sha,
    }]), encoding="utf-8")

    with pytest.raises(RepairError, match="request_source_dataflow"):
        _import_historical_evidence(flow, source)


def test_source_probe_rejects_duplicate_historical_ids(tmp_path):
    target_sha = "d" * 64
    ledger = _Ledger(tmp_path / "new-evidence", target_sha)
    flow = SimpleNamespace(ledger_for_target=lambda: ledger)
    source = tmp_path / "old-run" / "evidence" / "evidence-ledger.json"
    source.parent.mkdir(parents=True)
    entry = {
        "id": "e1",
        "kind": "controller_query",
        "target_sha256": target_sha,
        "query": {"op": "request_source_dataflow"},
        "answer": {},
    }
    source.write_text(json.dumps([entry, entry]), encoding="utf-8")

    with pytest.raises(RepairError, match="invalid or duplicated"):
        _import_historical_evidence(flow, source)
