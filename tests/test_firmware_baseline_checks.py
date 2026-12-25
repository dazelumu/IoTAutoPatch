"""Unit tests for controller-synthesized fixed baseline checks."""
from __future__ import annotations

import json
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from repair_tool.config import RepairError, load_config, load_intake_config
from repair_tool.firmware import baseline_checks as bc
from repair_tool.firmware.case import firmware_doctor, validate_checks


def _minimal_elf32_be() -> bytes:
    header = bytearray(52)
    header[:4] = b"\x7fELF"
    header[4] = 1  # ELF32
    header[5] = 2  # big-endian
    header[6] = 1
    struct.pack_into(">HHIIIIIHHHHHH", header, 16, 2, 8, 1, 0x400000, 52, 0, 0, 52, 32, 0, 0, 0, 0)
    return bytes(header)


def _make_case_yaml(tmp_path: Path, **firmware_overrides) -> Path:
    rootfs = tmp_path / "rootfs"
    (rootfs / "sbin").mkdir(parents=True, exist_ok=True)
    (rootfs / "sbin" / "httpd").write_bytes(_minimal_elf32_be())
    poc = tmp_path / "poc.py"
    poc.write_text("print('poc')\n", encoding="utf-8")
    fw = {"mode": True, "rootfs": str(rootfs), "target": "sbin/httpd", **firmware_overrides}
    cfg = {
        "firmware": fw,
        "poc": {"path": str(poc)},
        "model": {"base_url": "https://example.test/v1", "name": "test", "api_key": "k"},
    }
    path = tmp_path / "case.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return path


def _http_delivery(status: int, body: str = "", headers: dict[str, str] | None = None,
                   complete: bool = True) -> dict:
    raw_lines = [f"HTTP/1.1 {status} OK"]
    for key, value in (headers or {}).items():
        raw_lines.append(f"{key}: {value}")
    body_bytes = body.encode("utf-8")
    raw_lines.append(f"Content-Length: {len(body_bytes)}")
    raw = ("\r\n".join(raw_lines) + "\r\n\r\n").encode("ascii") + body_bytes
    return {
        "response_hex": raw.hex(),
        "receive": "eof" if complete else "timeout",
        "bytes": len(raw),
    }


class _FakeControl:
    def __init__(self, handler, *, target_sha: str = "a" * 64) -> None:
        self.handler = handler
        self.target_sha_value = target_sha
        self.pid = 100
        self.exits: list[dict] = []
        self.calls: list[tuple[str, dict]] = []
        self.restarts = 0

    def current_target(self) -> dict:
        return {"pid": self.pid, "sha256": self.target_sha_value}

    def target_exits(self) -> list[dict]:
        return list(self.exits)

    def restart(self) -> dict:
        self.restarts += 1
        self.pid += 1
        return self.current_target()

    def deliver(self, request: dict) -> dict:
        self.calls.append(("http-ascii-get-head-port80", dict(request)))
        result = self.handler("http-ascii-get-head-port80", request)
        if result == "CRASH":
            self.exits.append({"pid": self.pid, "signal_name": "SIGSEGV", "intentional": False})
            return {"response_hex": "", "receive": "eof", "bytes": 0}
        return result


def _patch_doctor_env(monkeypatch) -> None:
    import shutil
    import subprocess

    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        subprocess, "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="mips\n", stderr=""))


def test_config_and_doctor_allow_omitted_or_empty_checks(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    _patch_doctor_env(monkeypatch)

    for idx, proto in enumerate((
        "http-ascii-get-head-port80",
        "http-ascii-hnap-soapaction-port80",
        "udp-ascii-ssdp-msearch-port1900",
        "rtsp-ascii-port554",
        "udp-snmp-v2c-get-port161",
    )):
        case_dir = tmp_path / f"case-{idx}"
        case_dir.mkdir()
        path = _make_case_yaml(case_dir, protocol=proto)
        # Patch profile protocol support before load_config & doctor.
        from repair_tool.firmware import case as case_module
        import dataclasses
        orig_resolve = case_module.resolve_profile

        def _wide_resolve(name, _orig=orig_resolve, _proto=proto):
            prof = _orig(name)
            return dataclasses.replace(prof, protocols=(*prof.supported_protocols(), _proto))

        monkeypatch.setattr(case_module, "resolve_profile", _wide_resolve)
        cfg = load_config(path)
        assert cfg["firmware"]["checks"] == []
        report = firmware_doctor(cfg)
        monkeypatch.setattr(case_module, "resolve_profile", orig_resolve)
        proto_view = report["capabilities"]["case"]["protocol"]
        assert proto_view["supported"] is True
        assert proto_view["validated_checks"] == 0
        assert proto_view["checks_mode"] == "controller_auto"


def test_load_intake_config_allows_omitted_checks(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    poc = tmp_path / "poc.py"
    poc.write_text("print('poc')\n", encoding="utf-8")
    intake_path = tmp_path / "intake.yaml"
    intake_path.write_text(yaml.safe_dump({
        "firmware": {
            "mode": True,
            "adapter": "dir825",
            "target": "sbin/httpd",
        },
        "poc": {"path": str(poc)},
    }), encoding="utf-8")
    cfg = load_intake_config(intake_path)
    assert cfg["firmware"]["checks"] == []


def test_validate_checks_rejects_empty_by_default() -> None:
    with pytest.raises(RepairError, match="1..100 fixed checks"):
        validate_checks([])
    validate_checks([], allow_empty=True)


def test_synthesize_http_200_with_stable_title_and_ignores_volatile_title(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(bc, "observe_exits", lambda ctrl, before, *_a, **_kw: ctrl.exits[before:])
    ctrl = _FakeControl(
        lambda _p, req: _http_delivery(
            200, "<html><head><title>D-Link Router Login</title></head></html>"
        )
    )
    checks, report = bc.synthesize_baseline_checks(
        ctrl, logs=tmp_path / "syn", exit_timeout=0.5, repeats=2)
    assert len(checks) == 1
    assert checks[0]["statuses"] == [200]
    assert checks[0]["contains"] == "D-Link Router Login"
    assert report["schema"] == bc.BASELINE_CHECKS_SYNTHESIS_SCHEMA
    assert (tmp_path / "syn" / "synthesized-checks.json").is_file()

    # Volatile token in title must be dropped (contains == "").
    seq = iter(["<html><title>Session 123456789</title></html>",
                "<html><title>Session 123456789</title></html>"])
    ctrl_vol = _FakeControl(lambda _p, _req: _http_delivery(200, next(seq)))
    checks_vol, _ = bc.synthesize_baseline_checks(ctrl_vol, exit_timeout=0.5, repeats=2)
    assert checks_vol[0]["statuses"] == [200]
    assert "contains" not in checks_vol[0]


def test_synthesize_http_follows_302_and_handles_401(monkeypatch) -> None:
    monkeypatch.setattr(bc, "observe_exits", lambda ctrl, before, *_a, **_kw: ctrl.exits[before:])

    def redir_handler(_proto, req):
        if req["path"] == "/":
            return _http_delivery(302, "", headers={"Location": "/login.asp"})
        if req["path"] == "/login.asp":
            return _http_delivery(200, "<title>Router Auth</title>")
        return _http_delivery(404, "")

    checks, _ = bc.synthesize_baseline_checks(_FakeControl(redir_handler), exit_timeout=0.5)
    assert checks[0]["request"]["path"] == "/login.asp"
    assert checks[0]["statuses"] == [200]
    assert checks[0]["contains"] == "Router Auth"

    # Unseen HTTP firmware returning 401 on '/' still records a valid baseline check.
    ctrl_401 = _FakeControl(lambda _p, _req: _http_delivery(401, "Auth required"))
    checks_401, _ = bc.synthesize_baseline_checks(ctrl_401, exit_timeout=0.5)
    assert checks_401 == [{"request": {"method": "GET", "path": "/"}, "statuses": [401]}]


def test_synthesize_includes_benign_plan_control_and_excludes_trigger(monkeypatch) -> None:
    monkeypatch.setattr(bc, "observe_exits", lambda ctrl, before, *_a, **_kw: ctrl.exits[before:])

    def handler(_proto, req):
        if req["path"] == "/":
            return _http_delivery(200, "<title>Home Page</title>")
        if req["path"] == "/short.gif":
            return _http_delivery(404, "not found")
        if req["path"] == "/boom.gif":
            return "CRASH"
        return _http_delivery(404, "")

    plan = {
        "protocol": "http-ascii-get-head-port80",
        "confirmations": ["trig"],
        "requests": [
            {"id": "ctrl", "method": "GET", "path": "/short.gif", "expect": "response"},
            {"id": "trig", "method": "GET", "path": "/boom.gif", "expect": "fatal_exit"},
        ],
    }
    ctrl = _FakeControl(handler)
    checks, _ = bc.synthesize_baseline_checks(ctrl, plan=plan, exit_timeout=0.5)
    assert len(checks) == 2
    paths = [c["request"]["path"] for c in checks]
    assert "/" in paths
    assert "/short.gif" in paths
    assert "/boom.gif" not in paths
    assert all(req["path"] != "/boom.gif" for _p, req in ctrl.calls)


def test_synthesize_non_http_protocols(monkeypatch) -> None:
    monkeypatch.setattr(bc, "observe_exits", lambda ctrl, before, *_a, **_kw: ctrl.exits[before:])

    def fake_deliver(ctrl, req, *, protocol):
        ctrl.calls.append((protocol, dict(req)))
        return _http_delivery(200, "OK")

    monkeypatch.setattr(bc, "deliver_request", fake_deliver)

    for proto in ("udp-ascii-ssdp-msearch-port1900", "rtsp-ascii-port554"):
        ctrl = _FakeControl(lambda _p, _req: _http_delivery(200, "OK"))
        checks, _ = bc.synthesize_baseline_checks(
            ctrl, protocol=proto, supported_protocols=(proto,), exit_timeout=0.5)
        assert len(checks) == 1
        assert "protocol" not in checks[0]
        validate_checks(checks, protocol=proto, supported_protocols=(proto,))


def test_ensure_and_run_persists_synthesized_checks_and_preserves_operator_checks(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(bc, "observe_exits", lambda ctrl, before, *_a, **_kw: ctrl.exits[before:])
    ctrl = _FakeControl(
        lambda _p, _req: _http_delivery(200, "<title>Admin Portal</title>"))
    cfg = {
        "firmware": {
            "mode": True,
            "adapter": "dir825",
            "protocol": "http-ascii-get-head-port80",
            "poc_request_timeout": 1,
            "checks": [],
        },
        "model": {"api_key": "super-secret-value", "api_key_env": "REPAIR_API_KEY"},
    }
    report: dict = {}
    recorded_runs: list[list[dict]] = []

    def fake_runner(_ctrl, checks, _logs, **_kw):
        recorded_runs.append(list(checks))
        return {"passed": True, "checks": len(checks)}

    res = bc.ensure_and_run_baseline_checks(
        ctrl, cfg, root=tmp_path, logs=tmp_path / "fixed",
        report=report, fixed_checks_runner=fake_runner)
    assert res == {"passed": True, "checks": 1}
    assert cfg["firmware"]["checks"][0]["contains"] == "Admin Portal"
    assert "synthesized_baseline_checks" in report
    saved_cfg = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))
    assert saved_cfg["firmware"]["checks"] == cfg["firmware"]["checks"]
    assert saved_cfg["model"]["api_key"] is None

    # Operator-configured checks are never overwritten or re-synthesized.
    op_check = [{"request": {"path": "/custom"}, "statuses": [200], "contains": "OK"}]
    cfg_op = {
        "firmware": {
            "mode": True,
            "adapter": "dir825",
            "protocol": "http-ascii-get-head-port80",
            "poc_request_timeout": 1,
            "checks": op_check,
        },
        "model": {"api_key": None, "api_key_env": "REPAIR_API_KEY"},
    }
    ctrl_op = _FakeControl(lambda _p, _req: (_ for _ in ()).throw(AssertionError("should not probe")))
    res_op = bc.ensure_and_run_baseline_checks(
        ctrl_op, cfg_op, root=tmp_path / "op", logs=tmp_path / "op-fixed",
        fixed_checks_runner=fake_runner)
    assert res_op == {"passed": True, "checks": 1}
    assert cfg_op["firmware"]["checks"] == op_check
    assert ctrl_op.calls == []


def test_synthesize_raises_when_baseline_never_responds(monkeypatch) -> None:
    monkeypatch.setattr(bc, "observe_exits", lambda ctrl, before, *_a, **_kw: ctrl.exits[before:])
    ctrl = _FakeControl(lambda _p, _req: "CRASH")
    with pytest.raises(RepairError) as caught:
        bc.synthesize_baseline_checks(ctrl, exit_timeout=0.5)
    assert caught.value.status == "baseline_checks_failed"
