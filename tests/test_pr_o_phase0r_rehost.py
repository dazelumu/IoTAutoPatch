"""Exercise Phase 0R offline, including clean retry and causal rollback."""
from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from stat import S_IMODE
from unittest.mock import Mock

import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware import phase0r_rehost as rehost
from repair_tool.firmware.cli_patch_pipeline import CliAgentConfig, run_v3_patch_pipeline
from repair_tool.firmware.phase0r_rehost import (
    MAX_REHOST_HOOK_BYTES, RehostHookEdit, RehostRepairResult, run_phase0r_rehost_repair,
    seal_prepared_baseline_image, validate_rehost_hook_edits,
)
from repair_tool.firmware.runtime_observations import ReadinessSpec
from repair_tool.firmware.runtimes.firmae_authoritative import FirmAECaseConfig, SandboxImageManager
from repair_tool.storage import sha
from test_pr4_endpoint_coverage import A, B, freeze
from test_pr6_cli_pipeline import ALIVE, _FakeSession, baseline_case
from test_pr8c2_phase0b_pipeline import _Agents, _BINARY, _assert_causal_pass

POST = "firmadyne/postFixInit.sh"
FIXES = "firmadyne/agent_fixes.sh"
TARGET = "usr/sbin/httpd"
HOOK = RehostHookEdit(FIXES, "#!/bin/sh\nmkdir -p /tmp/run\n")
READY = ReadinessSpec(port=8080, path="/health")
DIGEST = "a" * 64


def test_validate_clean_scripts_without_executing(tmp_path):
    marker = tmp_path / "never"
    post = RehostHookEdit(POST, f"#!/bin/sh\nPATH=/bin:/usr/bin\ntouch {marker}\n/bin/sh /{FIXES}\n")
    assert validate_rehost_hook_edits([post.to_dict(), HOOK], target_rel=TARGET) == (post, HOOK)
    assert not marker.exists()
    assert RehostHookEdit(POST, "#" * MAX_REHOST_HOOK_BYTES)


@pytest.mark.parametrize("path", ["/etc/passwd", "/sbin/httpd", "../" + POST, "/" + POST,
                                  "firmadyne/./postFixInit.sh", "firmadyne/../" + POST])
def test_reject_paths(path):
    with pytest.raises(ValueError):
        validate_rehost_hook_edits([dict(path=path, content="true")], target_rel=TARGET)


@pytest.mark.parametrize("edits", [[], [HOOK, HOOK.to_dict()], [{}], [dict(path=POST, content=None)]])
def test_reject_malformed_or_duplicate_edits(edits):
    with pytest.raises(ValueError):
        validate_rehost_hook_edits(edits, target_rel=TARGET)


@pytest.mark.parametrize("script", [
    "", "  ", "echo \x00", "é" * 8193, "\ud800", "if true; then", "cat " + TARGET,
    "# /" + TARGET, "echo x > /bin/tool", "echo y >> '/www/index.php'", "cp /tmp/a httpd",
    "mv x /sbin/daemon", "rm -f httpd", "sed -i 's/a/b/' /home/www/index.php",
    "dd if=/tmp/data of=httpd", "chmod 755 ./httpd", "chown root /usr/lib/test",
    "tee /htdocs/page", "rm /firmadyne/../bin/other", "echo x >/s''bin/file",
    "cd /sbin; rm tool", "folder=/www; echo x > $folder/page", "sed -i 's|a|b|' /webroot/page",
])
def test_reject_unsafe_scripts(script):
    with pytest.raises(ValueError):
        validate_rehost_hook_edits([dict(path=POST, content=script)], target_rel=TARGET)


@pytest.fixture
def config(tmp_path):
    source = tmp_path / "original.raw"
    source.write_bytes(b"original")
    return FirmAECaseConfig("arm", "raw_scratch", source, tmp_path)


def _seal(tmp_path, config, **kwargs):
    return seal_prepared_baseline_image(
        config.image_path, tmp_path / "sealed.raw", target_rel=TARGET, hooks=(HOOK,),
        config=config, sandbox_dir=tmp_path / "sandbox", mount_backend="libguestfs", **kwargs,
    )


def _editor(staged, hooks, target):
    assert staged.read_bytes() == b"original"
    assert target == TARGET
    staged.write_bytes(b"original:" + hooks[0].content.encode())
    return DIGEST, DIGEST


def test_seal_only_unchanged_target(tmp_path, config):
    dest = tmp_path / "sealed.raw"
    with pytest.raises(ValueError, match="Target"):
        _seal(tmp_path, config, image_editor=lambda *_: (DIGEST, "b" * 64))
    assert not dest.exists()
    assert _seal(tmp_path, config, image_editor=_editor) == (sha(config.image_path), sha(dest), DIGEST)
    assert dest.read_bytes() == b"original:" + HOOK.content.encode()
    assert S_IMODE(dest.stat().st_mode) == 0o400
    assert config.image_path.read_bytes() == b"original"
    with pytest.raises(FileExistsError):
        _seal(tmp_path, config, image_editor=_editor)


@pytest.fixture
def mounted(tmp_path, monkeypatch):
    root = tmp_path / "guest"
    (root / TARGET).parent.mkdir(parents=True)
    (root / TARGET).write_bytes(b"target")
    (root / "firmadyne").mkdir()
    mounts = []

    @contextmanager
    def mount(manager, image, *, read_only):
        assert image.name == "staged.raw"
        mounts.append(read_only)
        yield root

    monkeypatch.setattr(SandboxImageManager, "_mount", mount)
    return root, mounts


@pytest.mark.parametrize("existing", [None, "echo init", "#!/bin/sh\n/bin/sh /firmadyne/agent_fixes.sh\n"])
def test_mounted_seal_writes_only_hooks_and_verifies_read_only(tmp_path, config, mounted, existing):
    root, mounts = mounted
    if existing is not None:
        (root / POST).write_text(existing)
    assert _seal(tmp_path, config)[2] == sha(root / TARGET)
    assert mounts == [False, True]
    assert (root / FIXES).read_text() == HOOK.content
    post = (root / POST).read_text()
    assert post.count("/" + FIXES) == 1
    assert post.startswith(existing or "#!/bin/sh")
    assert all(S_IMODE((root / p).stat().st_mode) == 0o755 for p in (FIXES, POST))
    assert (root / TARGET).read_bytes() == b"target"


def test_reject_guest_symlink(tmp_path, config, mounted):
    root, _ = mounted
    (root / POST).symlink_to(root / TARGET)
    with pytest.raises(RepairError):
        _seal(tmp_path, config)
    assert (root / TARGET).read_bytes() == b"target"
    assert not (tmp_path / "sealed.raw").exists()


def test_auto_invocation_precedes_exit_and_ignores_comments(tmp_path, config, mounted):
    root, _ = mounted
    (root / POST).write_text("# /firmadyne/agent_fixes.sh\nexit 0\n")
    _seal(tmp_path, config)
    assert (root / POST).read_text().endswith("/bin/sh /firmadyne/agent_fixes.sh\nexit 0\n")


def test_explicit_post_is_not_rewritten(tmp_path, config, mounted):
    root, _ = mounted
    post = RehostHookEdit(POST, "echo init")
    seal_prepared_baseline_image(
        config.image_path, tmp_path / "sealed.raw", target_rel=TARGET, hooks=(HOOK, post),
        config=config, sandbox_dir=tmp_path / "sandbox", mount_backend="libguestfs",
    )
    assert (root / POST).read_bytes() == post.content.encode()


@pytest.mark.parametrize("corrupted", [TARGET, POST, FIXES])
def test_remount_detects_tampering(tmp_path, config, mounted, monkeypatch, corrupted):
    root, _ = mounted
    mount = SandboxImageManager._mount

    @contextmanager
    def tamper(manager, image, *, read_only):
        if read_only:
            (root / corrupted).write_text("changed")
        with mount(manager, image, read_only=read_only) as guest:
            yield guest

    monkeypatch.setattr(SandboxImageManager, "_mount", tamper)
    with pytest.raises(ValueError):
        _seal(tmp_path, config)
    assert not (tmp_path / "sealed.raw").exists()


def _trial(config, sandbox):
    assert config.image_source == "raw_base"
    assert config.image_path.name == "trial.raw"
    session = Mock(serial_log=sandbox.parent / "boot.log")
    session.serial_log.write_text("waiting for service")
    session.verify_live_target_digest.return_value = True
    session.check_service_alive.return_value = ALIVE

    def dirty(**kwargs):
        config.image_path.chmod(0o600)
        config.image_path.write_bytes(b"dirty")

    session.start.side_effect = dirty
    return session


def _run(tmp_path, config, factory, proposer=lambda _: [HOOK], rounds=2):
    result = run_phase0r_rehost_repair(
        config=config, target_rel=TARGET, readiness=READY, work_dir=tmp_path,
        propose_hooks_fn=proposer, session_factory=factory, initial_diagnostics={"error": "boot"},
        process_name="web", max_rounds=rounds, image_editor=_editor,
    )
    report = tmp_path / "phase0r_result.json"
    assert S_IMODE(report.stat().st_mode) == 0o444
    assert RehostRepairResult.from_dict(json.loads(report.read_bytes())) == result
    assert not list(tmp_path.rglob("trial.raw"))
    return result


def test_failed_readiness_then_clean_reseal(tmp_path, config):
    sessions = []
    feedback = []
    winner = RehostHookEdit(POST, "echo ready\n")

    def propose(diagnostics):
        feedback.append(diagnostics)
        return [winner if sessions else HOOK]

    def factory(trial, sandbox):
        session = _trial(trial, sandbox)
        if not sessions:
            session.wait_for_ready.side_effect = TimeoutError("not ready")
        sessions.append(session)
        return session

    result = _run(tmp_path, config, factory, propose)
    assert result.succeeded and result.attempted and result.rounds_used == 2
    assert result.applied_hooks == (POST,) and result.target_sha256 == DIGEST
    assert feedback[0] == {"error": "boot"}
    assert "not ready" in feedback[1]["error"] and "waiting" in feedback[1]["serial_tail"]
    for session in sessions:
        session.start.assert_called_once_with(wait_ready=False)
        session.wait_for_ready.assert_called_once_with(READY)
        session.stop.assert_called_once()
        session.close.assert_called_once()
    sessions[0].verify_live_target_digest.assert_not_called()
    sessions[1].verify_live_target_digest.assert_called_once_with(TARGET, DIGEST)
    sessions[1].check_service_alive.assert_called_once_with(readiness=READY, process_name="web")
    sealed = Path(result.sealed_image_path)
    assert sealed.read_bytes() == b"original:" + winner.content.encode()
    assert result.sealed_image_sha256 == sha(sealed)
    assert result.original_image_sha256 == sha(config.image_path)
    assert config.image_path.read_bytes() == b"original"


def test_live_mismatch_skips_liveness(tmp_path, config):
    session = Mock(serial_log=None)
    session.verify_live_target_digest.return_value = False
    result = _run(tmp_path, config, lambda *_: session, rounds=1)
    assert not result.succeeded and "digest" in result.reason
    session.check_service_alive.assert_not_called()
    session.close.assert_called_once()
    assert not (tmp_path / "sealed_baseline.raw").exists()


def test_failed_launch_still_cleans_up(tmp_path, config):
    session = Mock(serial_log=None)
    session.start.side_effect = RuntimeError("failed launch")
    result = _run(tmp_path, config, lambda *_: session, rounds=1)
    assert not result.succeeded and "failed launch" in result.reason
    session.wait_for_ready.assert_not_called()
    session.stop.assert_called_once()
    session.close.assert_called_once()


def test_different_target_during_final_seal_is_not_accepted(tmp_path, config):
    editor = Mock(side_effect=[(DIGEST, DIGEST), ("b" * 64, "b" * 64)])
    result = run_phase0r_rehost_repair(
        config=config, target_rel=TARGET, readiness=READY, work_dir=tmp_path,
        propose_hooks_fn=lambda _: [HOOK], session_factory=_trial, image_editor=editor,
    )
    assert not result.succeeded and result.sealed_image_path is None
    assert not (tmp_path / "sealed_baseline.raw").exists()


@pytest.mark.parametrize("live", [
    replace(ALIVE, probe_ok=False), replace(ALIVE, service_alive_after=False),
    replace(ALIVE, serial_crash_signals=("SIGSEGV",)),
    replace(ALIVE, available=False, http_alive=False, process_alive=None, service_alive_after=False),
])
def test_exhausts_rounds_on_liveness_failure(tmp_path, config, live):
    def factory(trial, sandbox):
        session = _trial(trial, sandbox)
        session.check_service_alive.return_value = live
        return session

    result = _run(tmp_path, config, factory)
    assert not result.succeeded and result.rounds_used == 2 and not result.applied_hooks
    assert result.sealed_image_path is result.sealed_image_sha256 is None
    assert not (tmp_path / "sealed_baseline.raw").exists()


@pytest.mark.parametrize("rounds", [0, 6, True, 1.5])
def test_round_bounds(tmp_path, config, rounds):
    with pytest.raises(ValueError, match="max_rounds"):
        _run(tmp_path, config, _trial, rounds=rounds)


def test_invalid_then_abstain(tmp_path, config):
    propose = Mock(side_effect=[[dict(path=FIXES, content="if")], None])
    result = _run(tmp_path, config, lambda *_: pytest.fail("unexpected boot"), propose, rounds=5)
    assert not result.succeeded and result.rounds_used == 2
    assert "syntax" in propose.call_args.args[0]["error"]


def test_pipeline_uses_single_sealed_baseline(tmp_path, baseline_case, monkeypatch):
    source = baseline_case.firmae_config.image_path
    original = sha(source)
    output = tmp_path / "pipeline"
    sealed = output / "phase0r/sealed_baseline.raw"
    paths = []
    agents = _Agents(_BINARY)
    propose = Mock(return_value=[HOOK.to_dict()])
    spec = replace(
        baseline_case, normal_probes=(), safety_probes=(), enable_phase0b_qa=True,
        enable_phase0r_rehost=True, phase0r_proposer=propose, strict_sealed_holdout=False,
        frozen_manifest=freeze(source, A, B),
    )

    # The fixture represents the whole disk by the extracted target bytes.
    def seal(*args, **kwargs):
        def editor(staged, hooks, target):
            assert hooks == (HOOK,) and target == spec.target_rel
            return sha(staged), sha(staged)
        kwargs["image_editor"] = editor
        return seal_prepared_baseline_image(*args, **kwargs)

    monkeypatch.setattr(rehost, "seal_prepared_baseline_image", seal)

    def factory(case, sandbox):
        config = case.firmae_config
        paths.append((config.image_path, sandbox))
        if config.image_path == source:
            failed = _FakeSession(source.read_bytes(), "", "")
            failed.serial_log = tmp_path / "serial"
            failed.serial_log.write_text("cold boot failed")
            failed.start = Mock(side_effect=TimeoutError("timeout"))
            failed.close = Mock(side_effect=failed.serial_log.unlink)
            return failed
        if config.image_path.name == "trial.raw":
            return _trial(config, sandbox)
        assert config.image_path == sealed and config.image_source == "raw_base"
        return agents.session_factory(case, sandbox)

    result = run_v3_patch_pipeline(
        spec, output, CliAgentConfig(max_rounds=2, enable_smoke_test=True),
        session_factory=factory, cli_runner=agents,
    )
    _assert_causal_pass(result, agents.guests[-1], "/trigger")
    assert result.phase0r.succeeded and result.phase0b.usable
    assert propose.call_args.args[0]["serial_tail"] == "cold boot failed"
    assert not (tmp_path / "serial").exists()
    assert [p.name for p, _ in paths[:2]] == ["base", "trial.raw"]
    assert all(p == sealed for p, _ in paths[2:])
    assert paths[2][1].name == "sandbox_sealed"
    assert all(any(stage in sandbox.parts for _, sandbox in paths[2:]) for stage in ("phase0b", "phase2"))
    assert result.phase0.baseline_sha256 == original == sha(source) == sha(sealed)
    assert not list(output.rglob("trial.raw"))
    for index in (1, 2):
        mcp = output / f"round_{index:02d}/phase1/mcp_config.json"
        args = json.loads(mcp.read_bytes())["mcpServers"]["iotpatch"]["args"]
        smoke = json.loads(args[args.index("--smoke-endpoint-config") + 1])
        assert smoke["firmae_config"]["image_path"] == str(sealed)
    assert json.loads((output / "pipeline_result.json").read_bytes())["phase0r"] == result.phase0r.to_dict()


def test_pipeline_stops_before_repair_on_abstention(tmp_path, baseline_case):
    guest = _FakeSession(baseline_case.firmae_config.image_path.read_bytes(), "", "")
    guest.start = Mock(side_effect=RuntimeError("boot failed"))
    proposer = Mock(return_value=None)
    spec = replace(baseline_case, enable_phase0r_rehost=True, phase0r_proposer=proposer)
    result = run_v3_patch_pipeline(spec, tmp_path, CliAgentConfig(), session_factory=lambda *_: guest)
    assert result.fail_tag == "FAIL_INFRA" and not result.rounds
    assert not result.phase0r.succeeded and result.phase0r.attempted
    assert json.loads((tmp_path / "pipeline_result.json").read_bytes())["phase0r"] == result.phase0r.to_dict()


def test_disabled_preserves_boot_exception(tmp_path, baseline_case):
    guest = _FakeSession(baseline_case.firmae_config.image_path.read_bytes(), "", "")
    guest.start = Mock(side_effect=TimeoutError("boot failed"))
    with pytest.raises(TimeoutError, match="boot failed"):
        run_v3_patch_pipeline(baseline_case, tmp_path, CliAgentConfig(), session_factory=lambda *_: guest)
    assert not (tmp_path / "phase0r").exists()


def test_healthy_baseline_never_requests_hooks(tmp_path, baseline_case):
    guest = _FakeSession(baseline_case.firmae_config.image_path.read_bytes(), "", "")
    proposer = Mock(side_effect=AssertionError("unexpected proposal"))
    spec = replace(baseline_case, enable_phase0r_rehost=True, phase0r_proposer=proposer)
    guest.deliver_http = Mock(return_value=guest.deliver_http("GET", "/ok"))
    result = run_v3_patch_pipeline(spec, tmp_path, CliAgentConfig(), session_factory=lambda *_: guest)
    assert result.phase0r is None
    assert "phase0r" not in json.loads((tmp_path / "pipeline_result.json").read_bytes())
    proposer.assert_not_called()
