"""Focused lifecycle tests for the slim ``FirmwareWorkflow`` host and ``SiteProbeMixin``."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware.loop import FirmwareWorkflow
from repair_tool.firmware.site_probe import (
    build_patch_site_hit_proposal,
    parse_site_address,
    patch_site_hit_guest_path,
    patch_site_hit_marker,
)
from tests.test_firmware_doctor_capabilities import minimal_elf32


def test_site_probe_helpers_are_deterministic_and_arch_neutral():
    assert parse_site_address("0x00401000") == 0x401000
    assert parse_site_address(0x18F4) == 0x18F4
    assert parse_site_address("not-an-addr") is None

    marker = patch_site_hit_marker(0x18F4)
    assert marker == b"PATCH_SITE_HIT:000018f4\n"
    assert patch_site_hit_guest_path(0x18F4).endswith("PSH000018f4")


def test_site_probe_builds_mips_and_arm_proposals(tmp_path: Path):
    edit = {"site": 0x400000, "expected_hex": "00000000"}
    fixtures = (
        ("mips32be", minimal_elf32(machine=8, big_endian=True, e_flags=0x1000)),
        ("arm32le", minimal_elf32(machine=40, big_endian=False, e_flags=0x05000002)),
    )
    for arch, elf_bytes in fixtures:
        baseline = tmp_path / f"{arch}.elf"
        baseline.write_bytes(elf_bytes)
        proposal = build_patch_site_hit_proposal(
            {**edit, "_baseline_path": str(baseline)},
            architecture=arch,
        )
        assert proposal["edits"][0]["site"] == 0x400000
        src = proposal["edits"][0]["source"]
        assert "repair_entry" in src
        assert "REPAIR_SYSCALL3" in src


def test_firmware_workflow_is_slim_session_host_without_legacy_mixins():
    bases = {base.__name__ for base in FirmwareWorkflow.__mro__}
    assert "SiteProbeMixin" in bases
    for removed in (
        "CoverageMixin",
        "CoverageGatesMixin",
        "SourceBoundaryMixin",
        "LocalizeStageMixin",
        "LocalizeSeedMixin",
        "CapacityPlannerMixin",
        "SiteProbesMixin",
        "RepairProposalsMixin",
        "RepairStageMixin",
    ):
        assert removed not in bases
    assert not hasattr(FirmwareWorkflow, "run_firmware_source_boundary_probe")
    assert hasattr(FirmwareWorkflow, "deploy_verified_target")
    assert hasattr(FirmwareWorkflow, "restore_baseline_preserving_primary")
    assert hasattr(FirmwareWorkflow, "patch_site_hit_probe")


def test_deploy_verified_target_raises_on_sha_mismatch(tmp_path: Path):
    cand = tmp_path / "cand.elf"
    cand.write_bytes(b"ELF")
    bad_sha = "deadbeef" + "0" * 56
    expected_sha = "cafebabe" + "0" * 56
    flow = object.__new__(FirmwareWorkflow)
    flow.control = SimpleNamespace(
        replace_target=lambda *a, **k: {"replaced": True, "sha256": bad_sha},
        current_target=lambda: {"sha256": bad_sha},
    )
    flow.lock = SimpleNamespace(id="tx")
    flow.cfg = {"firmware": {"target": "sbin/httpd"}}
    flow.report = {}
    flow.event = lambda *a, **k: None
    with pytest.raises(RepairError):
        flow.deploy_verified_target(cand, expected_sha, phase="test")


def test_verification_session_falls_back_to_short_tempdir_when_sun_path_too_long(
    tmp_path: Path, monkeypatch
):
    from repair_tool.firmware import loop

    deep = tmp_path / ("a" * 40) / ("b" * 40) / ("c" * 40)
    deep.mkdir(parents=True)
    vid = "20261222-171551-deadbeef"
    link = deep / "verification-sessions" / vid
    assert len(str(link / "admin.sock")) > 103
    monkeypatch.setattr(loop, "_unix_socket_supported", lambda _r: True)
    monkeypatch.setattr(loop, "SessionSupervisor", lambda *a, **k: SimpleNamespace(stop=lambda: None))
    warnings: list[str] = []
    with loop._verification_session(deep, vid, {"rootfs": ".", "adapter": "fake"}, None, warnings) as (session, _):
        assert session != link
        assert len(str(session / "admin.sock")) < 103
        loc_file = deep / "verification" / vid / "session-location.json"
        assert loc_file.is_file()
        assert "sun_path" in loc_file.read_text(encoding="utf-8")
