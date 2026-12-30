"""Tests for P0 prompt/seeding upgrades and P1 generic text_patcher workflows."""
from __future__ import annotations

import sys

import yaml
from pathlib import Path

from repair_tool.config import load_config
from repair_tool.firmware.localize_seed import _semantic_literal_seeds
from repair_tool.firmware.propose import proposal_prompt
from repair_tool.firmware.semantic_oracle import SEMANTIC_RESPONSE_VIOLATION
from repair_tool.firmware.text_patcher import (
    apply_text_edits,
    evaluate_text_policy,
    run_text_firmware_repair,
    verify_text_firmware_run,
)


def test_p0_prompt_guidance_and_semantic_literal_seeds() -> None:
    sem_fault = {
        "outcome": SEMANTIC_RESPONSE_VIOLATION,
        "plan": {
            "requests": [{
                "id": "trig",
                "method": "GET",
                "path": "/seama.cgi?REPORT=1",
                "violation_contains": ["<script>alert(1)</script>"],
            }],
        },
    }
    seeds = _semantic_literal_seeds(sem_fault)
    assert "<script>alert(1)</script>" in seeds
    assert "seama.cgi" in seeds and "REPORT" in seeds

    loc = {"target_sha256": "deadbeef0123456789abcdef", "model_code_sites": []}
    sem_prompt = proposal_prompt(loc, sem_fault, rounds_left=2)
    assert "%3c" in sem_prompt and "sobj_add_string" in sem_prompt

    cmd_prompt = proposal_prompt(
        loc, {"outcome": "command_injection_marker"}, rounds_left=2)
    assert "a0[0] = '\\0'" in cmd_prompt and "popen" in cmd_prompt


def test_p1_text_policy_edit_doctor_and_verify_roundtrip(tmp_path: Path, monkeypatch) -> None:
    rootfs = tmp_path / "rootfs"
    conf = rootfs / "etc" / "conf.d" / "boa" / "boa.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text("Port 80\nUser root\nGroup root\n", encoding="utf-8")

    case_path = tmp_path / "case.yaml"
    case_path.write_text(yaml.safe_dump({
        "model": {"name": "glm-5.4", "base_url": "https://example.invalid/v1", "api_key": "test-secret"},
        "output": {"directory": str(tmp_path / "results")},
        "firmware": {
            "mode": True,
            "target_kind": "text_file",
            "adapter": "text-policy",
            "rootfs": str(rootfs),
            "target": "etc/conf.d/boa/boa.conf",
            "text_policy": {
                "must_not_match": [r"(?mi)^\s*User\s+root\b", r"(?mi)^\s*Group\s+root\b"],
                "must_match": [r"(?mi)^\s*User\s+(?!root\b)\S+", r"(?mi)^\s*Group\s+(?!root\b)\S+"],
            },
        },
    }), encoding="utf-8")

    cfg = load_config(case_path)
    assert cfg["firmware"]["target_kind"] == "text_file"

    from repair_tool.firmware.case import firmware_doctor
    doc = firmware_doctor(cfg)
    assert doc["status"] == ("ready" if sys.platform.startswith("linux") else "not_ready")
    assert doc["api_key_present"] and doc["software_lineage"]["source_mode"] == "installed"
    assert doc["firmware"]["target_text_valid"] is True

    class _FakeModel:
        def __init__(self, _cfg, _root):
            self.calls = []

        def ask(self, stage, _payload, _dir, **_kw):
            self.calls.append({"stage": stage, "status": "completed"})
            return {
                "edits": [
                    {"old": "User root\nGroup root", "new": "User nobody\nGroup nogroup", "reason": "drop root"},
                ],
                "explanation": "Run Boa as nobody/nogroup instead of root",
            }

    rep = run_text_firmware_repair(cfg, model_factory=_FakeModel)
    assert rep["status"] == "validated_candidate"
    run_dir = Path(cfg["output"]["directory"]) / rep["run_id"]
    ver = verify_text_firmware_run(run_dir)
    assert ver["status"] == "verified"

    assert evaluate_text_policy(
        apply_text_edits("User root\nGroup root\n", [{"old": "User root", "new": "User nobody"}]),
        cfg["firmware"]["text_policy"],
    )["passed"] is False
