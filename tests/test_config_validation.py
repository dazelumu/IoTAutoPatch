"""Nested configuration and import-only triage loading tests."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from repair_tool.config import RepairError, load_config, load_triage_config
from repair_tool.config import DEFAULTS


def write_case(tmp_path: Path, firmware: dict | None = None,
               triage: dict | None = None, *, complete: bool = False) -> Path:
    rootfs = tmp_path / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "sbin" / "httpd").write_bytes(b"target")
    (tmp_path / "poc.py").write_text("print('poc')\n", encoding="utf-8")
    data = {
        "firmware": {
            "mode": True, "rootfs": str(rootfs), "target": "sbin/httpd",
            **(firmware or {}),
        },
    }
    if triage is not None:
        data["triage"] = triage
    if complete:
        data["poc"] = {"path": str(tmp_path / "poc.py")}
        data["model"] = {"base_url": "https://model.example.test/v1",
                         "name": "test-model", "api_key": "test-key"}
    path = tmp_path / "case.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_nested_unknown_keys_are_rejected(tmp_path) -> None:
    path = write_case(
        tmp_path,
        firmware={"diagnostics": {"expose_to_model": True, "unexpected": True}},
        complete=True)
    with pytest.raises(RepairError, match="Unknown keys in firmware.diagnostics"):
        load_config(path)


def test_import_only_resolves_relative_repair_output_at_case(tmp_path, monkeypatch):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    path = write_case(tmp_path)
    data = yaml.safe_load(path.read_text())
    data["output"] = {"directory": "rootfs/results"}
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(RepairError, match="firmware.rootfs"):
        load_triage_config(path)


def test_invalid_utf8_config_uses_configuration_error(tmp_path):
    path = tmp_path / "invalid.yaml"
    path.write_bytes(b"\xff")
    with pytest.raises(RepairError, match="Cannot read configuration") as exc:
        load_triage_config(path)
    assert exc.value.status == "preparation_failed"


def test_relocalize_default_budget_and_case_override(tmp_path) -> None:
    path = write_case(tmp_path, complete=True)
    cfg = load_config(path)
    assert DEFAULTS["repair"]["firmware_relocalize_queries"] == 16
    assert cfg["repair"]["firmware_relocalize_queries"] == 16

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["repair"] = {"firmware_relocalize_queries": 8}
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    cfg = load_config(path)
    assert cfg["repair"]["firmware_relocalize_queries"] == 8


def test_non_string_yaml_keys_fail_cleanly(tmp_path) -> None:
    path = tmp_path / "case.yaml"
    path.write_text(yaml.safe_dump({123: {}}), encoding="utf-8")
    with pytest.raises(RepairError, match="Unknown or invalid section"):
        load_triage_config(path)

    path.write_text(yaml.safe_dump({"firmware": {123: "invalid"}}),
                    encoding="utf-8")
    with pytest.raises(RepairError, match="section firmware: \\[123\\]"):
        load_triage_config(path)


def test_case_rehost_backend_schema_is_still_validated(
        tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    path = write_case(
        tmp_path,
        triage={"firmae": {"timeout_seconds": True}},
        complete=True)
    with pytest.raises(RepairError, match="triage.firmae.timeout_seconds"):
        load_config(path)


def test_triage_work_roots_may_not_overlap_source_rootfs(
        tmp_path, monkeypatch) -> None:
    global_config = tmp_path / "global.yaml"
    global_config.write_text(yaml.safe_dump({
        "triage": {"firmae": {"work_root": str(tmp_path / "rootfs" / "firmae")}},
    }), encoding="utf-8")
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", str(global_config))
    path = write_case(
        tmp_path,
        triage={"output_root": str(tmp_path / "triage-results")},
        complete=True)
    with pytest.raises(RepairError, match="firmware.rootfs"):
        load_config(path)


def test_import_only_config_does_not_require_model_or_poc(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    path = write_case(tmp_path, triage={"output_root": "triage-results"})
    cfg = load_triage_config(path)
    assert cfg["model"]["name"] is None
    assert cfg["poc"]["path"] is None
    assert cfg["triage"]["output_root"] == \
        str((tmp_path / "triage-results").resolve())


def test_import_only_default_output_may_not_overlap_source_rootfs(
        tmp_path, monkeypatch) -> None:
    # A software-level config supplies an absolute triage.output_root, which
    # replaces the default this test is about.
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    rootfs = tmp_path / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "sbin" / "httpd").write_bytes(b"target")
    path = tmp_path / "rootfs" / "case.yaml"
    path.write_text(yaml.safe_dump({
        "firmware": {"mode": True, "rootfs": str(rootfs),
                     "target": "sbin/httpd"},
    }), encoding="utf-8")
    with pytest.raises(RepairError, match="firmware.rootfs"):
        load_triage_config(path)


def test_rehost_triage_defaults_come_from_global_config(tmp_path, monkeypatch) -> None:
    global_config = tmp_path / "global.yaml"
    executable = tmp_path / "tools" / "firmwell-wrapper"
    work_root = tmp_path / "rehost-work" / "firmwell"
    global_config.write_text(yaml.safe_dump({
        "triage": {
            "firmwell": {
                "enabled": True,
                "executable": str(executable),
                "work_root": str(work_root),
                "timeout_seconds": 7200,
            },
        },
    }), encoding="utf-8")
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", str(global_config))

    path = write_case(tmp_path)
    cfg = load_triage_config(path)
    assert cfg["triage"]["firmwell"] == {
        "enabled": True,
        "executable": str(executable),
        "work_root": str(work_root),
        "timeout_seconds": 7200,
        "required": False,
    }

    override_root = tmp_path / "override-case"
    override_root.mkdir()
    path = write_case(
        override_root,
        triage={"firmwell": {"work_root": str(override_root / "firmwell")}})
    cfg = load_triage_config(path)
    assert cfg["triage"]["firmwell"]["work_root"] == str(
        override_root / "firmwell")
    assert cfg["triage"]["firmwell"]["executable"] == str(executable)
    assert cfg["triage"]["firmwell"]["timeout_seconds"] == 7200


def test_partial_case_triage_keeps_unrelated_global_backends(
        tmp_path, monkeypatch) -> None:
    global_config = tmp_path / "global.yaml"
    firmae_executable = tmp_path / "tools" / "firmae-wrapper"
    greenhouse_executable = tmp_path / "tools" / "greenhouse-wrapper"
    global_config.write_text(yaml.safe_dump({
        "triage": {
            "firmae": {"enabled": True,
                       "executable": str(firmae_executable),
                       "work_root": str(tmp_path / "work" / "firmae")},
            "greenhouse": {"enabled": True,
                           "executable": str(greenhouse_executable),
                           "work_root": str(tmp_path / "work" / "greenhouse")},
        },
    }), encoding="utf-8")
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", str(global_config))

    path = write_case(
        tmp_path,
        triage={"firmae": {"timeout_seconds": 1800},
                "output_root": str(tmp_path / "case-triage")},
        complete=True)
    cfg = load_config(path)

    assert cfg["triage"]["output_root"] == str(tmp_path / "case-triage")
    assert cfg["triage"]["firmae"] == {
        "enabled": True,
        "executable": str(firmae_executable),
        "work_root": str(tmp_path / "work" / "firmae"),
        "timeout_seconds": 1800,
        "required": False,
    }
    assert cfg["triage"]["greenhouse"]["enabled"] is True
    assert cfg["triage"]["greenhouse"]["executable"] == str(
        greenhouse_executable)


def test_public_config_masks_nested_values_without_modifying_input(monkeypatch):
    from repair_tool.config import public_config

    secret = "synthetic-credential-for-test"
    monkeypatch.setenv("CUSTOM_MODEL_KEY", secret)
    cfg = {
        "model": {"api_key_env": "CUSTOM_MODEL_KEY"},
        "firmware": {"diagnostics": {"imports": [{"path": "/private/report"}]}},
        "triage": {"output_root": "/private/output"},
        "notes": [{"message": f"nested {secret}"}],
    }
    clear = public_config(cfg)
    masked = public_config(cfg, mode="placeholder")
    assert clear["notes"] == masked["notes"] == [{"message": "nested <redacted>"}]
    assert clear["model"]["api_key_env"] == "CUSTOM_MODEL_KEY"
    assert masked["model"]["api_key_env"] == "<redacted-env-name>"
    assert masked["firmware"]["diagnostics"]["imports"][0]["path"] == "<case-relative-or-absolute-path>"
    assert masked["triage"]["output_root"] == "<configured-or-null>"
    assert cfg["notes"][0]["message"] == f"nested {secret}"
