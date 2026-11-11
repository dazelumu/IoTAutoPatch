"""Firmwell diagnostic adapter and ordered backend selection tests."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

from repair_tool.firmware import triage
from repair_tool.firmware.triage import run_firmwell_triage, run_rehost_cascade
from repair_tool.firmware.triage_adapters import firmwell as firmwell_adapter


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def config(tmp_path: Path, executable: Path, work_root: Path) -> dict:
    return {
        "config_path": str(tmp_path / "case.yaml"),
        "firmware": {"target": "sbin/httpd",
                     "diagnostics": {"expose_to_model": True}},
        "triage": {
            "output_root": str(tmp_path / "triage-results"),
            "firmae": {"work_root": None},
            "greenhouse": {"work_root": None},
            "firmwell": {"enabled": True, "executable": str(executable),
                         "work_root": str(work_root), "timeout_seconds": 30,
                         "required": False},
        },
        "model": {"api_key": "must-not-reach-child"},
    }


def report_bytes(firmware: Path) -> bytes:
    value = {
        "schema": "firmwell-report-v1",
        "tool": {"name": "Firmwell", "version": "test"},
        "observed_at": "2026-11-05T00:00:00+00:00",
        "input": {"firmware_sha256": digest(firmware), "brand": "dlink"},
        "results": {"boot": "yes", "rehost": "success", "exported": True},
        "services": [{"path": "sbin/httpd", "protocol": "http", "port": 80}],
        "interventions": [],
    }
    return (firmwell_adapter._REPORT_BEGIN + b"\n" +
            json.dumps(value).encode() + b"\n" +
            firmwell_adapter._REPORT_END + b"\n")


def test_firmwell_success_is_normalized_and_non_authoritative(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware.bin"
    firmware.write_bytes(b"firmware")
    executable = tmp_path / "firmwell-wrapper"
    executable.write_text("wrapper", encoding="ascii")
    executable.chmod(0o755)
    cfg = config(tmp_path, executable, tmp_path / "triage-work" / "firmwell")

    def fake_execute(self, command, cwd, raw_dir):
        copy = Path(command[3])
        return {"returncode": 0, "stdout": report_bytes(copy), "stderr": b"log",
                "timed_out": False, "output_limited": False, "error": None,
                "duration_seconds": 1.0}

    monkeypatch.setattr(firmwell_adapter.FirmwellAdapter, "_execute", fake_execute)
    result = run_firmwell_triage(cfg, firmware, brand="dlink",
                                 service="sbin/httpd")

    assert result["status"] == "diagnostics_generated"
    assert result["authoritative"] is False
    assert result["security"]["privileged_container_required"] is True
    assert result["firmware"]["copy_unchanged"] is True
    output = Path(result["output"])
    capability = json.loads((output / "capability-report.json").read_text())
    assert capability["runtime"] == "firmwell"
    assert capability["capabilities"]["authoritative_verification"] is False
    ledger = json.loads((output / "diagnostics-ledger.json").read_text())
    assert ledger["counts"]["total"] == 2
    assert all(item["backend"] == "firmwell" for item in ledger["records"])


def test_firmwell_export_success_survives_official_cleanup_exception(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware.bin"
    firmware.write_bytes(b"firmware")
    executable = tmp_path / "firmwell-wrapper"
    executable.write_text("wrapper", encoding="ascii")
    executable.chmod(0o755)
    cfg = config(tmp_path, executable, tmp_path / "triage-work" / "firmwell")

    def fake_execute(self, command, cwd, raw_dir):
        copy = Path(command[3])
        (cwd / "export").mkdir()
        return {"returncode": 1, "stdout": report_bytes(copy),
                "stderr": (b"[+] All checks passed for http://192.168.1.1:80\n"
                           b"export rehosting result success!!!\n"
                           b"IsADirectoryError: [Errno 21] Is a directory: "
                           b"'/tmp/fixlog'\n"),
                "timed_out": False, "output_limited": False, "error": None,
                "duration_seconds": 1.0}

    monkeypatch.setattr(firmwell_adapter.FirmwellAdapter, "_execute", fake_execute)
    result = run_firmwell_triage(cfg, firmware, brand="dlink",
                                 service="sbin/httpd")
    assert result["status"] == "diagnostics_generated"
    assert result["execution"]["success_despite_nonzero_exit"] is True
    assert result["firmwell"]["results"]["rehost"] == "success"


def test_firmwell_detects_controller_copy_mutation(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware.bin"
    firmware.write_bytes(b"firmware")
    executable = tmp_path / "firmwell-wrapper"
    executable.write_text("wrapper", encoding="ascii")
    executable.chmod(0o755)
    cfg = config(tmp_path, executable, tmp_path / "triage-work" / "firmwell")

    def fake_execute(self, command, cwd, raw_dir):
        copy = Path(command[3])
        payload = report_bytes(copy)
        copy.write_bytes(b"mutated by privileged container")
        return {"returncode": 0, "stdout": payload, "stderr": b"",
                "timed_out": False, "output_limited": False, "error": None,
                "duration_seconds": 1.0}

    monkeypatch.setattr(firmwell_adapter.FirmwellAdapter, "_execute", fake_execute)
    result = run_firmwell_triage(cfg, firmware, brand="dlink",
                                 service="sbin/httpd")
    assert result["status"] == "firmwell_copy_changed"
    assert result["firmware"]["copy_unchanged"] is False
    output = Path(result["output"])
    assert not (output / "diagnostics-ledger.json").exists()


def test_rehost_cascade_uses_fixed_order_and_stops_on_success(tmp_path, monkeypatch):
    calls = []
    cfg = {"config_path": str(tmp_path / "case.yaml"),
           "triage": {"output_root": str(tmp_path / "results")}}

    def result(backend, status):
        calls.append(backend)
        return {"backend": backend, "status": status,
                "run_id": backend, "output": str(tmp_path / backend)}

    monkeypatch.setattr(triage, "run_firmae_triage",
                        lambda *a, **k: result("firmae", "firmae_boot_failed"))
    monkeypatch.setattr(triage, "run_greenhouse_triage",
                        lambda *a, **k: result("greenhouse", "greenhouse_nonzero_exit"))
    monkeypatch.setattr(triage, "run_firmwell_triage",
                        lambda *a, **k: result("firmwell", "diagnostics_generated"))

    report = run_rehost_cascade(cfg, tmp_path / "firmware.bin",
                                brand="dlink", service="sbin/httpd")
    assert calls == ["firmae", "greenhouse", "firmwell"]
    assert report["status"] == "rehost_selected"
    assert report["selected_backend"] == "firmwell"


def test_rehost_cascade_requires_adaptation_only_after_all_fail(tmp_path, monkeypatch):
    calls = []
    cfg = {"config_path": str(tmp_path / "case.yaml"),
           "triage": {"output_root": str(tmp_path / "results")}}
    for backend, name in (("firmae", "run_firmae_triage"),
                          ("greenhouse", "run_greenhouse_triage"),
                          ("firmwell", "run_firmwell_triage")):
        monkeypatch.setattr(
            triage, name,
        lambda *a, _backend=backend, **k: (
                calls.append(_backend) or
                {"backend": _backend, "status": f"{_backend}_failed",
                 "run_id": _backend, "output": str(tmp_path / _backend),
                 "not_configured_reason": f"{_backend}_disabled"}))
    report = run_rehost_cascade(cfg, tmp_path / "firmware.bin",
                                brand="dlink", service="sbin/httpd")
    assert calls == ["firmae", "greenhouse", "firmwell"]
    assert report["status"] == "adaptation_required"
    assert report["selected_backend"] is None
    assert report["failures"] == report["attempts"]
    assert [item["failure_reason"] for item in report["failures"]] == \
        ["firmae_disabled", "greenhouse_disabled", "firmwell_disabled"]
    assert report["next_action"].startswith("create_declarative_profile")


def test_wrapper_rejects_firmware_outside_firmware_lab(tmp_path, monkeypatch):
    wrapper_path = Path(__file__).parents[1] / "scripts" / "firmwell_wrapper.py"
    spec = importlib.util.spec_from_file_location("firmwell_wrapper", wrapper_path)
    assert spec and spec.loader
    wrapper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wrapper)
    root = tmp_path / "firmware-lab"
    monkeypatch.setattr(wrapper, "FIRMWARE_ROOT", root)
    outside = tmp_path / "elsewhere" / "firmware.bin"
    outside.parent.mkdir()
    outside.write_bytes(b"firmware")
    try:
        wrapper.validate_firmware(str(outside))
    except ValueError as exc:
        assert "outside firmware-lab" in str(exc)
    else:
        raise AssertionError("unsafe firmware path was accepted")

