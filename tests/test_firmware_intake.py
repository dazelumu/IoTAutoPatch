"""Route-A FirmAE automated intake tests."""
from __future__ import annotations

import json
import os
import sys
import types
from pathlib import Path

import pytest
import yaml

from repair_tool.config import RepairError, load_intake_config
from repair_tool.firmware import intake
from repair_tool.firmware.intake import (parse_seven_zip_listing,
                                          run_firmae_intake,
                                          run_rehost_intake)


def mips_elf() -> bytes:
    data = bytearray(64)
    data[0:4] = b"\x7fELF"
    data[4] = 1                       # ELF32
    data[5] = 2                       # big-endian
    data[6] = 1                       # version
    data[16:18] = (2).to_bytes(2, "big")     # ET_EXEC
    data[18:20] = (8).to_bytes(2, "big")     # EM_MIPS
    data[20:24] = (1).to_bytes(4, "big")     # version
    data[36:40] = (0x00001000).to_bytes(4, "big")  # o32, not microMIPS
    return bytes(data)


def write_artifacts(root: Path, *, image: bytes = b"image-raw") -> dict:
    root.mkdir(parents=True)
    values = {
        "image.raw": image,
        "fileList": "./sbin\n./sbin/httpd\n./www\n",
        "architecture": "mipseb",
        "brand": "dlink",
        "ip": "192.168.0.1",
        "kernelVersion": "2.6.31",
        "run.sh": "#!/bin/sh\necho never-executed\n",
    }
    entries = {}
    for name, payload in values.items():
        path = root / name
        path.write_bytes(payload if isinstance(payload, bytes)
                         else payload.encode("utf-8"))
        entries[name] = {
            "sha256": intake._sha256(path),
            "size": path.stat().st_size,
            "mode": "0o444",
        }
    manifest = {
        "schema": "firmae-artifacts-v1",
        "firmware_iid": 2,
        "transformed_image": True,
        "origin": "firmae-analysis-scratch",
        "execute_policy": "data-only; artifacts are never executed",
        "artifacts": entries,
    }
    (root / "artifact-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return entries


def build_case(tmp_path: Path, *, work_root: Path, output_root: Path) -> Path:
    poc = tmp_path / "poc_trigger.py"
    poc.write_text("print('readonly poc')\n", encoding="utf-8")
    data = {
        "firmware": {
            "mode": True,
            "adapter": "dir825",
            "target": "sbin/httpd",
            "checks": [{"request": {"path": "/"}, "statuses": [200],
                        "contains": "LOGIN"}],
            "diagnostics": {"expose_to_model": True, "imports": []},
        },
        "poc": {"path": str(poc)},
        "model": {"base_url": "https://model.example.test/v1", "name": "test-model",
                  "api_key": "secret-value"},
        "triage": {
            "output_root": str(output_root),
        },
    }
    path = tmp_path / "intake.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def build_auto_case(tmp_path: Path, *, work_root: Path,
                    output_root: Path) -> Path:
    data = yaml.safe_load(build_case(
        tmp_path, work_root=work_root, output_root=output_root).read_text(
            encoding="utf-8"))
    data["firmware"]["adapter"] = "auto"
    data["firmware"].pop("target")
    path = tmp_path / "auto-intake.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def load_case_with_global_work_root(config_path: Path, backend: str) -> dict:
    """Load a backend-free case, then apply the installation-layer work root."""
    cfg = load_intake_config(config_path)
    cfg["triage"][backend]["enabled"] = True
    cfg["triage"][backend]["work_root"] = str(
        config_path.parent / "triage-work" / backend)
    return cfg


def build_run(tmp_path: Path, *, status: str = "diagnostics_generated"):
    triage_output = tmp_path / "triage-results"
    work_root = tmp_path / "triage-work" / "firmae"
    config_path = build_case(tmp_path, work_root=work_root,
                             output_root=triage_output)
    run_id = "triage-test-run"
    run_dir = triage_output / run_id
    artifact_root = work_root / run_id / "artifacts"
    entries = write_artifacts(artifact_root)
    raw = {
        "schema": "firmae-report-v1",
        "input": {"firmware_sha256": "a" * 64, "brand": "dlink"},
        "results": {"architecture": "mipseb"},
        "runs": {"firmware_iid": 2},
        "artifacts": {"schema": "firmae-artifacts-v1", "firmware_iid": 2,
                      "files": entries},
    }
    raw_path = run_dir / "raw" / "firmae-report-v1.json"
    raw_path.parent.mkdir(parents=True)
    raw_path.write_text(json.dumps(raw), encoding="utf-8")
    report = {
        "schema": "triage-report-v1",
        "kind": "firmware-triage",
        "backend": "firmae",
        "mode": "analysis",
        "status": status,
        "run_id": run_id,
        "firmware": {"sha256": "a" * 64, "original_unchanged": True},
        "execution": {
            "returncode": 0,
            "firmware_copy": str(work_root / run_id / "dir825.bin"),
        },
    }
    (run_dir / "report.json").write_text(json.dumps(report), encoding="utf-8")
    return config_path, run_dir, artifact_root, raw


def build_auto_run(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    triage_output = tmp_path / "triage-results"
    work_root = tmp_path / "triage-work" / "firmae"
    config_path = build_auto_case(
        tmp_path, work_root=work_root, output_root=triage_output)
    run_id = "triage-auto-run"
    run_dir = triage_output / run_id
    artifact_root = work_root / run_id / "artifacts"
    entries = write_artifacts(artifact_root)
    artifact_root.joinpath("fileList").unlink()
    artifact_root.joinpath("fileList").write_text(
        "./sbin\n./sbin/lighttpd\n./www\n", encoding="utf-8")
    entries["fileList"] = {
        "sha256": intake._sha256(artifact_root / "fileList"),
        "size": (artifact_root / "fileList").stat().st_size,
        "mode": "0o444",
    }
    (artifact_root / "artifact-manifest.json").write_text(
        json.dumps({
            "schema": "firmae-artifacts-v1",
            "firmware_iid": 2,
            "transformed_image": True,
            "origin": "firmae-analysis-scratch",
            "execute_policy": "data-only; artifacts are never executed",
            "artifacts": entries,
        }, indent=2) + "\n", encoding="utf-8")
    raw = {
        "schema": "firmae-report-v1",
        "input": {"firmware_sha256": "a" * 64, "brand": "dlink"},
        "results": {"architecture": "mipseb"},
        "runs": {"firmware_iid": 2},
        "artifacts": {"schema": "firmae-artifacts-v1", "firmware_iid": 2,
                      "files": entries},
    }
    raw_path = run_dir / "raw" / "firmae-report-v1.json"
    raw_path.parent.mkdir(parents=True)
    raw_path.write_text(json.dumps(raw), encoding="utf-8")
    report = {
        "schema": "triage-report-v1",
        "kind": "firmware-triage",
        "backend": "firmae",
        "mode": "analysis",
        "status": "diagnostics_generated",
        "run_id": run_id,
        "firmware": {"sha256": "a" * 64, "original_unchanged": True},
        "execution": {"returncode": 0,
                      "firmware_copy": str(work_root / run_id / "dir825.bin")},
    }
    (run_dir / "report.json").write_text(json.dumps(report), encoding="utf-8")
    return config_path, run_dir, artifact_root, raw


def fake_materialize(image: Path, file_list: Path, target: str,
                     output_root: Path):
    output_root.mkdir(parents=True)
    target_path = output_root / "sbin" / "httpd"
    target_path.parent.mkdir(parents=True)
    target_path.write_bytes(mips_elf())
    digest = intake._sha256(target_path)
    return output_root, {
        "file_count": 1, "directory_count": 1, "symlink_count": 0,
        "total_bytes": len(mips_elf()), "archive_logical_bytes": len(mips_elf()),
        "target_sha256": digest,
    }


def fake_auto_materialize(image: Path, file_list: Path, target: str | None,
                          output_root: Path):
    assert target is None
    output_root.mkdir(parents=True)
    target_path = output_root / "sbin" / "lighttpd"
    target_path.parent.mkdir(parents=True)
    target_path.write_bytes(mips_elf())
    (output_root / "etc" / "lighttpd").mkdir(parents=True)
    (output_root / "etc/lighttpd/lighttpd.conf").write_text(
        "server.port = 80\n", encoding="utf-8")
    (output_root / "www").mkdir()
    digest = intake._sha256(target_path)
    return output_root, {
        "file_count": 2, "directory_count": 2, "symlink_count": 0,
        "total_bytes": len(mips_elf()), "archive_logical_bytes": len(mips_elf()),
        "target_sha256": "",
    }


def test_load_intake_config_allows_missing_rootfs(tmp_path, monkeypatch):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    config_path, _, _, _ = build_run(tmp_path)
    cfg = load_case_with_global_work_root(config_path, "firmae")
    assert cfg["firmware"]["rootfs"] is None
    assert cfg["triage"]["firmae"]["work_root"].endswith("firmae")


def test_intake_generates_manifest_and_validated_case(tmp_path, monkeypatch):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    fcntl = types.ModuleType("fcntl")
    fcntl.LOCK_EX = 2
    fcntl.LOCK_NB = 4
    monkeypatch.setitem(sys.modules, "fcntl", fcntl)
    config_path, run_dir, _, _ = build_run(tmp_path)
    cfg = load_case_with_global_work_root(config_path, "firmae")
    monkeypatch.setattr(intake, "materialize_rootfs", fake_materialize)
    output_root = tmp_path / "generated-case"

    result = run_firmae_intake(cfg, run_dir, output_root)

    assert result["schema"] == "firmware-intake-v1"
    assert result["status"] == "intake_ready"
    assert result["materialized_rootfs"]["not_original_pristine_rootfs"] is True
    assert result["runtime"]["authoritative_verification"] is True
    generated = yaml.safe_load((output_root / "case.generated.yaml").read_text(
        encoding="utf-8"))
    assert generated["firmware"]["rootfs"] == str(
        output_root / "work" / "rootfs-firmae")
    assert generated["triage"]["output_root"] == str(tmp_path / "triage-results")
    assert "api_key" not in generated["model"]
    assert generated["firmware"]["diagnostics"]["imports"][-1]["path"] == str(
        run_dir / "raw" / "firmae-report-v1.json")
    saved = json.loads((output_root / "work" / "intake-manifest.json").read_text(
        encoding="utf-8"))
    assert saved == result


def test_firmae_auto_intake_uses_multi_candidate_boot_trial(
        tmp_path, monkeypatch):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    fcntl = types.ModuleType("fcntl")
    fcntl.LOCK_EX = 2
    fcntl.LOCK_NB = 4
    monkeypatch.setitem(sys.modules, "fcntl", fcntl)
    config_path, run_dir, _, _ = build_auto_run(tmp_path)
    cfg = load_case_with_global_work_root(config_path, "firmae")
    monkeypatch.setattr(intake, "materialize_rootfs", fake_auto_materialize)
    calls = []

    def fake_trials(rootfs, plan, *, profile_artifact, output, **kwargs):
        from repair_tool.firmware.profiles.auto_profile import (
            build_auto_profile, save_auto_profile,
        )
        profile = build_auto_profile(
            rootfs, plan, firmware_sha256="a" * 64,
            rehost_run_id="triage-auto-run", brand="dlink")
        artifact = Path(profile_artifact)
        save_auto_profile(profile, artifact)
        profile["status"] = "verified"
        profile["verification"] = {
            "boot_trial": {"schema": "boot-trial-v1", "status": "booted"},
            "ready_observed": True,
        }
        save_auto_profile(profile, artifact)
        calls.append(Path(output))
        return {
            "schema": "boot-trial-selection-v1", "status": "booted",
            "selected_candidate": profile["target"],
            "attempt_count": 1, "attempts": [],
        }

    monkeypatch.setattr(intake, "run_boot_trial_candidates", fake_trials)
    output_root = tmp_path / "generated-auto-firmae"

    result = run_firmae_intake(cfg, run_dir, output_root)

    generated = yaml.safe_load(
        (output_root / "case.generated.yaml").read_text(encoding="utf-8"))
    assert calls == [output_root / "work" / "boot-trial"]
    assert result["status"] == "intake_ready"
    assert result["auto_profile"]["status"] == "verified"
    assert generated["firmware"]["target"] == "sbin/lighttpd"
    assert generated["firmware"]["adapter"] == "auto:" + str(
        output_root / "auto-profile.json")


def test_generated_case_keeps_only_case_triage_overrides(
        tmp_path, monkeypatch):
    global_config = tmp_path / "global.yaml"
    firmae_work_root = tmp_path / "triage-work" / "firmae"
    global_config.write_text(yaml.safe_dump({"triage": {
        "firmae": {
            "enabled": True,
            "executable": str(tmp_path / "global-firmae-wrapper"),
            "work_root": str(firmae_work_root),
        },
        "firmwell": {
            "enabled": True,
            "executable": str(tmp_path / "global-firmwell-wrapper"),
            "work_root": str(tmp_path / "global-firmwell-work"),
        },
    }}), encoding="utf-8")
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", str(global_config))
    fcntl = types.ModuleType("fcntl")
    fcntl.LOCK_EX = 2
    fcntl.LOCK_NB = 4
    monkeypatch.setitem(sys.modules, "fcntl", fcntl)
    config_path, run_dir, _, _ = build_run(tmp_path)
    data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    data["triage"]["greenhouse"] = {"timeout_seconds": 5400}
    config_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    cfg = load_intake_config(config_path)
    monkeypatch.setattr(intake, "materialize_rootfs", fake_materialize)

    result = run_firmae_intake(cfg, run_dir, tmp_path / "generated-case")

    generated = yaml.safe_load(
        (tmp_path / "generated-case" / "case.generated.yaml").read_text(
            encoding="utf-8"))
    assert result["status"] == "intake_ready"
    assert generated["triage"] == {
        "output_root": str(tmp_path / "triage-results"),
        "greenhouse": {"timeout_seconds": 5400},
    }


def test_rehost_intake_accepts_legacy_verified_copy_integrity(
        tmp_path, monkeypatch):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    config_path, run_dir, _, _ = build_rehost_run(
        tmp_path, backend="greenhouse")
    report_path = run_dir / "report.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["firmware"].pop("copy_unchanged")
    report["firmware"]["copy_integrity"] = True
    report_path.write_text(json.dumps(report), encoding="utf-8")
    cfg = load_case_with_global_work_root(config_path, "greenhouse")

    result = run_rehost_intake(cfg, run_dir, tmp_path / "generated-case-legacy")
    assert result["status"] == "intake_ready"


def test_rehost_intake_rejects_missing_copy_identity(
        tmp_path, monkeypatch):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    config_path, run_dir, _, _ = build_rehost_run(
        tmp_path, backend="greenhouse")
    report_path = run_dir / "report.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["firmware"].pop("copy_unchanged")
    report_path.write_text(json.dumps(report), encoding="utf-8")
    cfg = load_case_with_global_work_root(config_path, "greenhouse")

    with pytest.raises(RepairError, match="controller copy changed"):
        run_rehost_intake(cfg, run_dir, tmp_path / "generated-case-missing")


def test_intake_rejects_unsuccessful_triage(tmp_path, monkeypatch):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    config_path, run_dir, _, _ = build_run(tmp_path, status="firmae_boot_failed")
    cfg = load_case_with_global_work_root(config_path, "firmae")
    monkeypatch.setattr(intake, "materialize_rootfs", fake_materialize)
    with pytest.raises(RepairError, match="not successful"):
        run_firmae_intake(cfg, run_dir, tmp_path / "out")


def test_intake_rejects_artifact_hash_mismatch(tmp_path, monkeypatch):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    config_path, run_dir, artifact_root, _ = build_run(tmp_path)
    (artifact_root / "architecture").write_text("mipseb-corrupt", encoding="utf-8")
    cfg = load_case_with_global_work_root(config_path, "firmae")
    monkeypatch.setattr(intake, "materialize_rootfs", fake_materialize)
    with pytest.raises(RepairError, match="artifact identity mismatch"):
        run_firmae_intake(cfg, run_dir, tmp_path / "out")


def test_intake_rejects_nonempty_output_root(tmp_path, monkeypatch):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    config_path, run_dir, _, _ = build_run(tmp_path)
    cfg = load_case_with_global_work_root(config_path, "firmae")
    monkeypatch.setattr(intake, "materialize_rootfs", fake_materialize)
    output = tmp_path / "out"
    output.mkdir()
    (output / "existing.txt").write_text("x", encoding="utf-8")
    with pytest.raises(RepairError, match="must be empty"):
        run_firmae_intake(cfg, run_dir, output)


def test_rejected_intake_output_does_not_create_directories_in_input(tmp_path):
    protected = tmp_path / "input"
    protected.mkdir()
    with pytest.raises(RepairError, match="triage/work inputs"):
        intake._prepare_output_root(protected / "new" / "out", (protected,))
    assert list(protected.iterdir()) == []


def test_seven_zip_listing_parses_sizes_and_rejects_duplicate_paths():
    text = "\n".join([
        "Path = sbin",
        "Size = 0",
        "Attributes = D_",
        "",
        "Path = sbin/httpd",
        "Size = 478344",
        "Attributes = A_",
        "",
    ])
    records = parse_seven_zip_listing(text)
    assert records["sbin/httpd"]["size"] == 478344
    with pytest.raises(RepairError, match="Duplicate archive path"):
        parse_seven_zip_listing(text + "\nPath = sbin/httpd\nSize = 1\n")


@pytest.mark.parametrize("value", ["../escape", "/absolute", "bad\\slash", "."])
def test_archive_path_safety(value):
    with pytest.raises(RepairError, match="Unsafe archive path"):
        intake._safe_archive_path(value)


def test_rehost_runtime_inventory_allows_normal_export_volume(tmp_path):
    root = tmp_path / "fs"
    for index in range(1001):
        (root / "gh_nvram").mkdir(parents=True, exist_ok=True)
        (root / "gh_nvram" / f"entry-{index}").write_text("", encoding="utf-8")
    inventory = intake._rehost_runtime_paths(root)
    assert len(inventory) == 1002
    assert inventory[0]["path"] == "gh_nvram"
    assert inventory[0]["type"] == "directory"


def build_rehost_case(tmp_path: Path, *, backend: str,
                      work_root: Path, output_root: Path,
                      returncode: int = 0,
                      adapter: str = "dir825") -> Path:
    poc = tmp_path / "poc_trigger.py"
    poc.write_text("print('readonly poc')\n", encoding="utf-8")
    data = {
        "firmware": {
            "mode": True,
            "adapter": adapter,
            **({"target": "sbin/httpd"} if adapter != "auto" else {}),
            "checks": ([{"request": {"path": "/"},
                         "statuses": [200, 401, 403, 404], "contains": ""}]
                       if adapter == "auto" else
                       [{"request": {"path": "/"}, "statuses": [200],
                        "contains": "LOGIN"}]),
            "diagnostics": {"expose_to_model": True, "imports": []},
        },
        "poc": {"path": str(poc)},
        "model": {"base_url": "https://model.example.test/v1",
                  "name": "test-model", "api_key": "secret-value"},
        "triage": {
            "output_root": str(output_root),
        },
    }
    path = tmp_path / f"{backend}-intake.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def build_rehost_run(tmp_path: Path, *, backend: str,
                     returncode: int = 0,
                     adapter: str = "dir825") -> tuple[Path, Path, Path, Path]:
    triage_output = tmp_path / "triage-results"
    work_root = tmp_path / "triage-work" / backend
    config_path = build_rehost_case(
        tmp_path, backend=backend, work_root=work_root,
        output_root=triage_output, returncode=returncode, adapter=adapter)
    run_id = "triage-test-run"
    run_dir = triage_output / run_id
    export_root = work_root / run_id / "export"
    source_root = export_root / "firmware" / "minimal" / "fs"
    (source_root / "sbin").mkdir(parents=True)
    if adapter != "auto":
        (source_root / "sbin" / "httpd").write_bytes(mips_elf())
    if adapter == "auto":
        (source_root / "etc/lighttpd").mkdir(parents=True)
        (source_root / "sbin/lighttpd").write_bytes(mips_elf())
        (source_root / "etc/lighttpd/lighttpd.conf").write_text(
            "server.port = 80\n", encoding="utf-8")
    (source_root / "greenhouse").mkdir()
    (source_root / "qemu-mips-static").write_bytes(b"qemu")
    if backend == "firmwell":
        hash_root = export_root / ("img_" + ("a" * 64))
        (hash_root / "minimal").mkdir(parents=True)
        (export_root / "firmware" / "minimal" / "fs").rename(
            hash_root / "minimal" / "fs")
    schema = (f"{backend}-report-v1")
    raw = {
        "schema": schema,
        "input": {"firmware_sha256": "a" * 64, "brand": "dlink"},
        "results": {"rehost": "success", "exported": True},
    }
    raw_path = run_dir / "raw" / (schema + ".json")
    raw_path.parent.mkdir(parents=True)
    raw_path.write_text(json.dumps(raw), encoding="utf-8")
    report = {
        "schema": "triage-report-v1",
        "kind": "firmware-triage",
        "backend": backend,
        "mode": "rehost",
        "status": "diagnostics_generated",
        "run_id": run_id,
        "firmware": {
            "sha256": "a" * 64,
            "original_unchanged": True,
            "copy_unchanged": True,
        },
        "execution": {"returncode": returncode},
    }
    (run_dir / "report.json").write_text(json.dumps(report), encoding="utf-8")
    return config_path, run_dir, export_root, raw


@pytest.mark.parametrize("backend,returncode", [
    ("greenhouse", 0),
    ("firmwell", 1),
])
def test_rehost_intake_materializes_export_and_generates_case(
        tmp_path, monkeypatch, backend, returncode):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    config_path, run_dir, _, _ = build_rehost_run(
        tmp_path, backend=backend, returncode=returncode)
    cfg = load_case_with_global_work_root(config_path, backend)
    output_root = tmp_path / "generated-case"

    result = run_rehost_intake(cfg, run_dir, output_root)

    rootfs = output_root / "work" / f"rootfs-{backend}"
    assert result["schema"] == "firmware-intake-v1"
    assert result["status"] == "intake_ready"
    assert result[backend]["official_returncode"] == returncode
    assert result["materialized_rootfs"]["origin"] == f"{backend}-rehost-export"
    assert result["materialized_rootfs"]["not_original_pristine_rootfs"] is True
    assert result["target"]["architecture"] == "mips32be"
    assert result["execution_policy"].startswith("rehost runtime files inventoried")
    runtime_paths = {item["path"]
                     for item in result["materialized_rootfs"]["rehost_runtime_paths"]}
    assert {"greenhouse", "qemu-mips-static"} <= runtime_paths
    generated = yaml.safe_load((output_root / "case.generated.yaml").read_text(
        encoding="utf-8"))
    assert generated["firmware"]["rootfs"] == str(rootfs)
    assert generated["triage"]["output_root"] == str(tmp_path / "triage-results")
    assert generated["firmware"]["diagnostics"]["imports"][-1]["backend"] == backend
    assert generated["firmware"]["diagnostics"]["imports"][-1]["format"] == \
        f"{backend}-report-v1"
    assert "api_key" not in generated["model"]
    saved = json.loads((output_root / "work" / "intake-manifest.json").read_text(
        encoding="utf-8"))
    assert saved == result


def test_rehost_auto_intake_creates_draft_profile_without_running_boot_trial(
        tmp_path, monkeypatch):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    config_path, run_dir, _, _ = build_rehost_run(
        tmp_path, backend="greenhouse", adapter="auto")
    cfg = load_case_with_global_work_root(config_path, "greenhouse")
    output_root = tmp_path / "generated-auto"

    from repair_tool.firmware import intake
    def fake_trials(rootfs, plan, *, profile_artifact, output, **kwargs):
        from repair_tool.firmware.profiles.auto_profile import (
            build_auto_profile, save_auto_profile,
        )
        profile = build_auto_profile(
            rootfs, plan, firmware_sha256="a" * 64,
            rehost_run_id="triage-test-run", brand="dlink")
        save_auto_profile(profile, Path(profile_artifact))
        profile["status"] = "verified"
        profile["verification"] = {
            "boot_trial": {"schema": "boot-trial-v1", "status": "booted"},
            "ready_observed": True,
        }
        save_auto_profile(profile, Path(profile_artifact))
        return {"schema": "boot-trial-selection-v1", "status": "booted",
                "attempt_count": 1, "attempts": []}

    monkeypatch.setattr(intake, "run_boot_trial_candidates", fake_trials)

    result = run_rehost_intake(cfg, run_dir, output_root)

    generated = yaml.safe_load(
        (output_root / "case.generated.yaml").read_text(encoding="utf-8"))
    assert result["status"] == "intake_ready"
    assert result["auto_profile"]["status"] == "verified"
    assert generated["firmware"]["adapter"] == "auto:" + str(
        output_root / "auto-profile.json")
    assert generated["firmware"]["target"] == "sbin/lighttpd"
    assert (output_root / "boot-plan.json").is_file()
    assert (output_root / "work" / "boot-trial.json").is_file()


@pytest.mark.skipif(os.name != "posix", reason="Linux symlink fixtures")
def test_rehost_intake_normalizes_absolute_export_symlink(tmp_path, monkeypatch):
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    config_path, run_dir, _, _ = build_rehost_run(tmp_path, backend="greenhouse")
    cfg = load_case_with_global_work_root(config_path, "greenhouse")
    source_link = (Path(cfg["triage"]["greenhouse"]["work_root"]) /
                   "triage-test-run" / "export" / "firmware" / "minimal" /
                   "fs" / "var")
    source_link.symlink_to("/tmp/run")
    output_root = tmp_path / "generated-case"

    result = run_rehost_intake(cfg, run_dir, output_root)

    rootfs = Path(result["materialized_rootfs"]["path"])
    # Resolved from the directory holding the link (the rootfs root), the
    # target stays inside the rootfs.  The old value "../tmp/run" escaped it.
    assert os.readlink(rootfs / "var") == "tmp/run"
    assert (rootfs / "var").resolve() == (rootfs / "tmp" / "run").resolve()


def test_rehost_intake_normalizes_nested_absolute_symlink(tmp_path, monkeypatch):
    """A link several directories deep must stay inside the rootfs.

    Vendor layouts put the FastCGI entry under
    ``etc_ro/lighttpd/www/web/HNAP1/prog.fcgi -> /bin/prog.cgi``.  Computing
    the relative target from the link file instead of its directory yields
    one ``..`` too many and the link leaves the rootfs, which silently broke
    the CGI-to-daemon binding during automatic onboarding.
    """
    monkeypatch.setenv("REPAIR_GLOBAL_CONFIG", "")
    config_path, run_dir, _, _ = build_rehost_run(tmp_path, backend="greenhouse")
    cfg = load_case_with_global_work_root(config_path, "greenhouse")
    fs = (Path(cfg["triage"]["greenhouse"]["work_root"]) /
          "triage-test-run" / "export" / "firmware" / "minimal" / "fs")
    (fs / "bin").mkdir(parents=True, exist_ok=True)
    (fs / "bin" / "prog.cgi").write_bytes(b"\x7fELF-prog")
    deep = fs / "etc_ro" / "lighttpd" / "www" / "web" / "HNAP1"
    deep.mkdir(parents=True, exist_ok=True)
    (deep / "prog.fcgi").symlink_to("/bin/prog.cgi")
    output_root = tmp_path / "generated-case"

    result = run_rehost_intake(cfg, run_dir, output_root)

    rootfs = Path(result["materialized_rootfs"]["path"])
    link = rootfs / "etc_ro/lighttpd/www/web/HNAP1/prog.fcgi"
    assert link.resolve() == (rootfs / "bin" / "prog.cgi").resolve()
    assert rootfs.resolve() in link.resolve().parents
