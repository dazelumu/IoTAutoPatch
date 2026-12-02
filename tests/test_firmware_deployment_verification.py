"""Target replacement identity contracts and structured probe failures."""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

if sys.platform.startswith("win"):
    _fcntl = types.ModuleType("fcntl")
    _fcntl.flock = lambda *args, **kwargs: None
    _fcntl.LOCK_EX = 2
    _fcntl.LOCK_NB = 4
    sys.modules.setdefault("fcntl", _fcntl)

from repair_tool.config import RepairError
from repair_tool.firmware.deployment import verify_replacement
from repair_tool.firmware.loop import FirmwareWorkflow
from repair_tool.storage import sha


class FakeControl:
    def __init__(self, session: Path, candidate: Path,
                 live_target: dict | None, exits: list[dict] | None = None):
        self.session = session
        self.candidate = candidate
        self._live_target = live_target
        self._exits = exits or []

    def current_target(self):
        if self._live_target is None:
            raise RepairError("infrastructure_failed",
                              "Adapter reports no valid target instance")
        return self._live_target

    def target_exits(self):
        return self._exits


def _verified(control: FakeControl, candidate: Path) -> dict:
    return verify_replacement(
        source=candidate, expected_sha256=sha(candidate),
        rpc_result={"target": {"sha256": sha(candidate), "pid": 123}},
        control=control, target_rel="bin/app", phase="test",
        layer="initial_candidate")


def test_replacement_verifies_source_rpc_live_and_disk(tmp_path: Path) -> None:
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"candidate")
    disk = tmp_path / "session" / "rootfs" / "bin" / "app"
    disk.parent.mkdir(parents=True)
    disk.write_bytes(b"candidate")
    control = FakeControl(
        tmp_path / "session", candidate,
        {"sha256": sha(candidate), "pid": 123,
         "launch_id": "launch-1", "lifecycle": "resident-daemon"})
    verified = _verified(control, candidate)
    assert verified["status"] == "verified"
    assert verified["rpc_target"]["sha256"] == sha(candidate)
    assert verified["live_target"]["pid"] == 123
    assert verified["disk_target_sha256"] == sha(candidate)
    assert verified["layer"] == "initial_candidate"


def test_replacement_rejects_missing_rpc_target(tmp_path: Path) -> None:
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"candidate")
    control = FakeControl(tmp_path / "session", candidate,
                          {"sha256": sha(candidate), "pid": 123})
    with pytest.raises(RepairError) as exc:
        verify_replacement(
            source=candidate, expected_sha256=sha(candidate),
            rpc_result={"target": None}, control=control,
            target_rel="bin/app", phase="test")
    assert exc.value.status == "infrastructure_failed"
    assert exc.value.failure["kind"] == "rpc_target_missing"


def test_exited_candidate_gets_exit_evidence(tmp_path: Path) -> None:
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"candidate")
    exit_record = {"signal": "SIGSEGV", "intentional": False,
                   "launch_id": "launch-2"}
    control = FakeControl(tmp_path / "session", candidate, None,
                          [exit_record])
    with pytest.raises(RepairError) as exc:
        _verified(control, candidate)
    assert exc.value.failure["kind"] == "candidate_exited_after_deploy"
    assert exc.value.failure["last_target_exit"] == exit_record


def test_replacement_rejects_changed_disk_target(tmp_path: Path) -> None:
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"candidate")
    disk = tmp_path / "session" / "rootfs" / "bin" / "app"
    disk.parent.mkdir(parents=True)
    disk.write_bytes(b"baseline")
    control = FakeControl(tmp_path / "session", candidate,
                          {"sha256": sha(candidate), "pid": 123})
    with pytest.raises(RepairError) as exc:
        _verified(control, candidate)
    assert exc.value.failure["kind"] == "disk_hash_mismatch"
    assert exc.value.failure["disk_target_sha256"] == sha(disk)


def test_generic_identity_reports_checks_and_exits(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from repair_tool.firmware.profiles import generic_daemon

    root = tmp_path / "rootfs"
    target = root / "bin" / "app"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"candidate")
    supervisor = object.__new__(generic_daemon.GenericDaemonSupervisor)
    supervisor.root = root
    supervisor.target_rel = "bin/app"
    supervisor.process_rel = "bin/app"
    supervisor.port = 80
    supervisor.out = tmp_path
    supervisor.target = {
        "pid": 44, "process_start_id": "start-1",
        "process_sha256": sha(target), "sha256": sha(target),
    }
    supervisor.process = types.SimpleNamespace(pid=44, poll=lambda: None)
    (tmp_path / "target-exits.jsonl").write_text("")
    monkeypatch.setattr(generic_daemon, "process_start_id",
                        lambda _pid: "start-1")
    identity = supervisor.target_identity()
    assert identity["valid"] is True
    assert identity["target"]["sha256"] == sha(target)
    assert identity["checks"]["patch_target_sha_matches"] is True
    assert identity["last_target_exits"] == []


def test_probe_infrastructure_failure_is_structured_and_fail_fast(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from repair_tool.firmware.loop import FirmwareWorkflow

    flow = object.__new__(FirmwareWorkflow)
    flow.root = tmp_path / "results"
    flow.baseline_bytes = tmp_path / "baseline"
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"baseline")
    flow.session_dir = tmp_path / "session-rootfs"
    flow.cfg = {
        "repair": {"firmware_patch_site_hit_gate": True,
                   "firmware_patch_site_probe_limit": 2},
        "firmware": {"target": "bin/app", "poc_request_timeout": 1},
    }
    flow.control = object()
    flow.plan = {}
    flow.ledger = None
    flow.report = {}
    monkeypatch.setattr(
        FirmwareWorkflow, "fault_summary",
        lambda self: {"outcome": "fatal_exit"})
    original = RepairError("integrity_failed", "Probe target identity failed")
    original.failure = {"kind": "rpc_target_missing", "phase": "probe"}

    def fail_probe(self, edit, directory):
        raise original

    monkeypatch.setattr(
        FirmwareWorkflow, "_patch_site_hit_probe", fail_probe)
    with pytest.raises(RepairError) as exc:
        flow._patch_site_runtime_reachability(
            {"evidence": "e1"},
            {"site": 0x1000, "bytes_hex": "00" * 8}, "localize")
    assert exc.value.status == "infrastructure_failed"
    assert exc.value.failure["kind"] == "rpc_target_missing"
    ledger = flow.ledger_for_target()
    probes = ledger.by_kind("patch_site_probe")
    assert probes[-1]["claim_kind"] == "controller_probe_failure"
    assert probes[-1]["failure_details"]["kind"] == "rpc_target_missing"


def test_probe_rollback_failure_preserves_primary(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from repair_tool.firmware import loop as loop_mod

    flow = object.__new__(FirmwareWorkflow)
    flow.root = tmp_path
    flow.control = object()
    flow.lock = None
    flow.report = {"warnings": []}
    flow.cfg = {"firmware": {"target": "bin/app"}}
    flow.baseline_bytes = tmp_path / "baseline"
    flow.baseline_bytes.write_bytes(b"baseline")
    primary = RepairError("integrity_failed", "deployment identity failed")
    monkeypatch.setattr(loop_mod, "restore",
                        lambda *_args, **_kwargs: (_ for _ in ()).throw(
                            RepairError("infrastructure_failed", "disk busy")))
    result = flow._restore_baseline_preserving_primary(
        tmp_path / "audit.jsonl", primary)
    assert result["status"] == "rollback_failed"
    assert (flow.report["warnings"][0]["rollback_status"] ==
            "infrastructure_failed")
    audit = (tmp_path / "audit.jsonl").read_text()
    assert "rollback_failed" in audit

