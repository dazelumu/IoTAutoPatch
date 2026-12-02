from __future__ import annotations

import importlib.util
import json
from pathlib import Path


def load_wrapper(monkeypatch, root: Path):
    path = Path(__file__).parents[1] / "scripts" / "greenhouse_wrapper.py"
    spec = importlib.util.spec_from_file_location("greenhouse_wrapper", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "FIRMWARE_ROOT", root / "firmware-lab")
    return module


def test_wrapper_rejects_firmware_outside_firmware_lab(tmp_path, monkeypatch):
    module = load_wrapper(monkeypatch, tmp_path)
    outside = tmp_path / "elsewhere" / "firmware.bin"
    outside.parent.mkdir()
    outside.write_bytes(b"firmware")
    try:
        module.validate_firmware(str(outside))
    except ValueError as exc:
        assert "outside firmware-lab" in str(exc)
    else:
        raise AssertionError("unsafe input accepted")


def test_wrapper_rejects_non_greenhouse_work_tree(tmp_path, monkeypatch):
    module = load_wrapper(monkeypatch, tmp_path)
    outside = (tmp_path / "firmware-lab" / "triage-work" / "other" /
               "firmware.bin")
    outside.parent.mkdir(parents=True)
    outside.write_bytes(b"firmware")
    try:
        module.validate_firmware(str(outside))
    except ValueError as exc:
        assert "outside a Greenhouse triage work tree" in str(exc)
    else:
        raise AssertionError("unsafe work tree accepted")


def test_wrapper_accepts_global_rehost_work_copy(tmp_path, monkeypatch):
    module = load_wrapper(monkeypatch, tmp_path)
    accepted = (tmp_path / "firmware-lab" / "rehost-global-work" /
                "greenhouse" / "run" / "firmware.bin")
    accepted.parent.mkdir(parents=True)
    accepted.write_bytes(b"firmware")

    assert module.validate_firmware(str(accepted)) == accepted.resolve()


def test_wrapper_report_requires_export_for_success(tmp_path, monkeypatch, capsys):
    module = load_wrapper(monkeypatch, tmp_path)
    firmware = (tmp_path / "firmware-lab" / "triage-work" / "greenhouse" /
                "firmware.bin")
    firmware.parent.mkdir(parents=True)
    firmware.write_bytes(b"firmware")
    captured = {}

    def fake_container(value, brand, timeout):
        captured["firmware"] = value
        captured["brand"] = brand
        marker = b"GHREHOST COMPLETE: 0\n"
        return 0, marker, b"", False, False

    monkeypatch.setattr(module, "run_container", fake_container)
    code = module.main([
        "diagnostic-only", "--mode", "rehost", "--firmware", str(firmware),
        "--brand", "dlink", "--service", "sbin/httpd", "--timeout-seconds", "60",
    ])
    assert code == 0
    assert captured == {"firmware": firmware.resolve(), "brand": "dlink"}
    lines = capsys.readouterr().out.splitlines()
    begin = lines.index(module.REPORT_BEGIN)
    end = lines.index(module.REPORT_END)
    report = json.loads("\n".join(lines[begin + 1:end]))
    assert report["results"]["rehost"] == "failed"
    assert report["results"]["official_returncode"] == 0
    assert report["results"]["exported"] is False
