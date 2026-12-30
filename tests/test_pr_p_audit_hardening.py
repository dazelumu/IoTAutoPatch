"""PR-P regression tests for firmware verification evidence and binary checks."""
from __future__ import annotations

import json
import struct
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from repair_tool.arch import mips32_cfg as cfg
from repair_tool.arch.mips32 import (
    REG_GP, REG_T9, encode_beq, encode_j, encode_jal, encode_jalr, encode_jr, encode_lw, encode_or,
)
from repair_tool.firmware import cli_patch_pipeline as pipeline
from repair_tool.firmware import custom_elf_patch, ep_runner, phase0r_rehost as rehost
from repair_tool.firmware.elf_structural_audit import audit_elf_pair
from repair_tool.firmware.runtime_observations import (
    ProtocolObservation, ReadinessSpec, ServiceLivenessObservation, readiness_probe_healthy,
)
from repair_tool.firmware.runtimes import firmae_transport as transport
from repair_tool.firmware.runtimes.firmae_live import FirmAELiveSession
from repair_tool.storage import sha
from test_pr6_cli_pipeline import _FakeSession, baseline_case
from test_pr8b_ep_suite_and_runner import _BOUNDARY, _INVALID, _LIVE, _VALID, _Session, _freeze, _obs
from test_pr_l_verification_v2 import _elf
from test_pr_m_protocol_and_tcp_exchange import _expect_bytes, _server
from test_pr_o_phase0r_rehost import FIXES, HOOK, POST, READY, TARGET, _trial, config, mounted


@pytest.mark.parametrize("protocol", ["http", "https", "tcp", "udp"])
def test_probe_timeout_and_legacy_liveness(protocol):
    spec = ReadinessSpec(protocol)
    obs = _obs(scheme=protocol)
    assert readiness_probe_healthy(spec, obs)
    assert not readiness_probe_healthy(spec, replace(obs, timed_out=True))
    legacy = ServiceLivenessObservation(True, True, True, (), True, protocol)
    assert legacy.probe_healthy() is (protocol in ("http", "https"))
    assert not replace(legacy, probe_ok=False).probe_healthy()
    assert replace(legacy, http_alive=False, probe_ok=True).probe_healthy()


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_http_readiness_preserves_non_utf8(scheme):
    session = object.__new__(FirmAELiveSession)
    session.images = None
    spec = ReadinessSpec(scheme, 8080, "/health", expect_substrings=("ready",))
    raw = b"\xffready\x80"
    obs = _obs(raw, scheme=scheme)
    session.deliver_protocol = Mock(return_value=obs)
    legacy = _obs(raw).to_http_observation()
    session.deliver_http = Mock(return_value=legacy)
    assert session.wait_for_ready(spec).raw_bytes() == raw
    session.deliver_protocol.assert_called_once_with(
        scheme=scheme, port=8080, method="GET", path="/health", timeout_seconds=5.0)
    session.deliver_http.assert_not_called()
    assert session.wait_for_http_ready() is legacy
    assert session.deliver_http.call_count == 1


@pytest.mark.parametrize("reply, denied", [(b"Login incorrect", True), (b"Welcome", False)])
def test_tcp_denial_uses_consumed_bytes_at_last_send(monkeypatch, reply, denied):
    monkeypatch.setattr(transport, "netns_prefix", lambda ns: [])
    prefix = b"\xffHello:Access denied>"

    def serve(conn):
        conn.sendall(prefix)
        _expect_bytes(conn, b"one")
        _expect_bytes(conn, b"two")
        conn.sendall(reply)

    steps = [{"op": "recv_until", "delim": ":"}, {"op": "send", "data": "one"},
             {"op": "recv_until", "delim": ">"}, {"op": "send", "data": "two"},
             {"op": "recv_some"}]
    with _server(serve) as port:
        obs = transport.deliver_tcp_exchange_in_netns("test", "127.0.0.1", port, steps)
    assert obs.raw_bytes() == prefix + reply
    assert obs.headers["X-Post-Send-Offset"] == str(len(prefix))
    assert obs.headers["X-Handshake-Status"] == "complete"
    assert ep_runner._denied(ProtocolObservation.from_dict(obs.to_dict()), assertions=(
        ep_runner.Expectation("body_contains", "Login incorrect", 0),)) is denied


def test_receive_only_exchange_has_zero_offset(monkeypatch):
    monkeypatch.setattr(transport, "netns_prefix", lambda ns: [])
    with _server(lambda conn: conn.sendall(b"hello")) as port:
        obs = transport.deliver_tcp_exchange_in_netns("test", "127.0.0.1", port, [{"op": "recv_some"}])
    assert obs.headers["X-Post-Send-Offset"] == "0"
    assert obs.headers["X-Handshake-Status"] == "complete"
    assert obs.raw_bytes() == b"hello"


@pytest.mark.parametrize("protocol", ["tcp", "udp"])
@pytest.mark.parametrize("phrase", [
    b"LOGIN \tincorrect", b"Invalid login", b"invalid password", b"invalid user",
    b"Invalid credentials", b"Authentication failure", b"Rejected",
])
def test_raw_denial_patterns(protocol, phrase):
    assertion = (ep_runner.Expectation("body_contains", phrase.decode(), 0),)
    assert not ep_runner._denied(_obs(phrase, scheme=protocol))
    assert ep_runner._denied(_obs(phrase, scheme=protocol), assertions=assertion)
    assert not ep_runner._denied(_obs(phrase + b"ok", scheme=protocol,
                                      **{"X-Post-Send-Offset": str(len(phrase))}), assertions=assertion)


@pytest.mark.parametrize("completed,cause,expected", [
    (0, "connect_error", "connect_error"), (1, "reset", "handshake_incomplete"),
    (1, "timeout", "handshake_incomplete"), (2, "reset", "reset"),
])
def test_failed_final_send_is_not_a_reproduced_fault(monkeypatch, completed, cause, expected):
    monkeypatch.setattr(transport, "netns_prefix", lambda ns: [])
    result = dict(completed=completed, cause=cause)
    monkeypatch.setattr(transport.subprocess, "run", Mock(return_value=SimpleNamespace(
        stdout=json.dumps(result))))
    steps = [{"op": "recv_some"}, {"op": "send", "data": "ping"}, {"op": "recv_some"}]
    obs = transport.deliver_tcp_exchange_in_netns("test", "127.0.0.1", 1234, steps)
    assert obs.receive == expected
    assert obs.headers["X-Post-Send-Offset"] == "0"
    assert obs.headers["X-Handshake-Status"] == ("complete" if completed == 2 else "incomplete")
    run = SimpleNamespace(execution=ep_runner.CaseExecution((obs,), ()), liveness=_LIVE)
    assert ep_runner._reproduced(run, "buffer_overflow") is (completed == 2)


@pytest.fixture
def calibrated(tmp_path):
    class Guest(_Session):
        def check_service_alive(self, *, serial_offset):
            signals = {"/normal": ("SIGBUS",), "/edge": ("SIGILL",)}.get(self.events[-1], ())
            return replace(_LIVE, serial_crash_signals=signals, service_alive_after=not signals)

    variant = """
@case("invalid_variant", holdout=True)
def variant(client):
    client.http("GET", "/edge")
"""
    frozen = _freeze(tmp_path, _VALID + _BOUNDARY, _INVALID + variant)
    record = ep_runner.calibrate_baseline(
        frozen, Guest(), baseline_sha256="a" * 64, vuln_class="access_control")
    assert record.usable, record.issues
    assert set(record.reproduced_case_ids) == {"rejection", "variant"}
    return ep_runner.CalibratedBaselineRecord.from_dict(json.loads(json.dumps(record.to_dict())))


@pytest.mark.parametrize("dev_only", [True, False])
def test_holdout_noise_cannot_mask_dev_signals(calibrated, dev_only):
    class Guest(_Session):
        def check_service_alive(self, *, serial_offset):
            return replace(_LIVE, serial_crash_signals=("SIGBUS", "SIGILL"), service_alive_after=False)

    assert calibrated.baseline_normal_serial_signals == ("SIGBUS", "SIGILL")
    ids = calibrated.frozen_suite.inventory.dev_case_ids if dev_only else None
    _, normal, safety, _ = ep_runner.collect_candidate_trials(calibrated, Guest(deny=True), case_ids=ids)
    for trial in (normal[0], safety[0]):
        assert trial.liveness.serial_crash_signals == ("SIGILL",)
        assert not trial.liveness.service_alive_after
    if not dev_only:
        assert normal[1].case_id == "edge" and normal[1].liveness == _LIVE


@pytest.mark.parametrize("ids", [(), ("variant",)])
def test_causal_replay_never_falls_back_to_holdout(calibrated, ids):
    guest = _Session()
    with pytest.raises(ValueError, match="Dev"):
        ep_runner.replay_causal_cases(replace(calibrated, reproduced_case_ids=ids), guest, candidate=True)
    assert not guest.events


def test_causal_replay_requires_dev_control(calibrated, monkeypatch):
    guest = _Session(deny=True)
    baseline = replace(calibrated, reproduced_case_ids=("variant", "rejection"))
    assert ep_runner.replay_causal_cases(baseline, guest, candidate=True) == (True, True)
    assert guest.events == ["/normal", "/restricted"]
    original = ep_runner._run_suite

    def missing_control(*args, **kwargs):
        runs = original(*args, **kwargs)
        return {case: run for case, run in runs.items() if case.role != "valid_typical"}

    monkeypatch.setattr(ep_runner, "_run_suite", missing_control)
    assert ep_runner.replay_causal_cases(baseline, guest, candidate=True) == (True, False)


def test_redeploy_rejects_absent_required_control(calibrated, baseline_case, tmp_path, monkeypatch):
    guest = Mock()
    guest.rollback_and_reboot.return_value = dict(live_verified=True, sha256="a" * 64)
    guest.replace_target_and_reboot.return_value = dict(live_verified=True, sha256="b" * 64)
    monkeypatch.setattr("repair_tool.firmware.phase2_verification.replay_causal_cases",
                        Mock(side_effect=[(True, True), (True, None)]))
    record = pipeline.verify_causal_redeploy(
        guest, baseline_case, SimpleNamespace(baseline_sha256="a" * 64), tmp_path / "candidate",
        "b" * 64, calibrated_baseline=calibrated)
    assert record.redeploy_fault_blocked and not record.redeploy_checks_passed


@pytest.mark.parametrize("mismatch", ["original", "sealed", "target", "missing"])
def test_phase0r_rejects_unbound_handoff(tmp_path, baseline_case, monkeypatch, mismatch):
    source = baseline_case.firmae_config.image_path
    target_sha = sha(source)
    sealed = tmp_path / "prepared.raw"
    sealed.write_bytes(b"prepared")
    sealed_sha = sha(sealed)
    guest = _FakeSession(source.read_bytes(), "", "")

    def failed_boot(**kwargs):
        if mismatch == "original":
            source.write_bytes(b"changed during initial boot")
        raise TimeoutError("boot failed")

    def repair(**kwargs):
        if mismatch == "sealed":
            sealed.write_bytes(b"changed after sealing")
        if mismatch == "missing":
            sealed.unlink()
        return rehost.RehostRepairResult(
            True, True, 1, sha(source), str(sealed), sealed_sha,
            "0" * 64 if mismatch == "target" else target_sha, (POST,), "sealed")

    guest.start = Mock(side_effect=failed_boot)
    factory = Mock(return_value=guest)
    monkeypatch.setattr(pipeline, "run_phase0r_rehost_repair", repair)
    spec = replace(baseline_case, enable_phase0r_rehost=True, phase0r_proposer=Mock())
    result = pipeline.run_end_to_end_pipeline(
        spec, tmp_path / "pipeline", pipeline.CliAgentConfig(), session_factory=factory)
    assert result.phase0r.succeeded and result.fail_tag == "FAIL_INFRA"
    assert not result.rounds and factory.call_count == 1


@pytest.mark.parametrize("explicit", [False, True])
def test_phase0r_records_both_written_hooks(tmp_path, config, mounted, explicit):
    root, _ = mounted
    edits = [HOOK]
    if explicit:
        edits.insert(0, rehost.RehostHookEdit(POST, "/bin/sh /firmadyne/agent_fixes.sh\n"))
    result = rehost.run_phase0r_rehost_repair(
        config=config, target_rel=TARGET, readiness=READY, work_dir=tmp_path / "rehost",
        propose_hooks_fn=lambda _: edits, session_factory=_trial, mount_backend="libguestfs")
    assert result.succeeded, result.reason
    assert result.applied_hooks == (FIXES, POST)
    assert FIXES in (root / POST).read_text()


@pytest.mark.parametrize("size", [16, 52, 63])
def test_short_elf64_is_a_validation_error(size):
    data = _elf(64)[:size]
    with pytest.raises(ValueError, match="ELF64"):
        audit_elf_pair(data, data, declared_edits=(), record={})


@pytest.mark.parametrize("bits,field", [(32, 4), (32, 16), (64, 8), (64, 32)])
def test_pt_phdr_must_describe_exact_table(bits, field):
    data = bytearray(_elf(bits, kinds=(6, 1, 1)))
    header_size, fmt = (52, "<I") if bits == 32 else (64, "<Q")
    struct.pack_into(fmt, data, header_size + field, 1)
    with pytest.raises(ValueError, match="PT_PHDR"):
        audit_elf_pair(data, data, declared_edits=(), record={})


@pytest.mark.parametrize("kind,machine,bits", [
    ("arm_bl", 40, 32), ("arm_b", 40, 32), ("thumb_bl", 40, 32), ("thumb_b", 40, 32),
    ("thumb_blx", 40, 32), ("aarch64_bl", 183, 64), ("aarch64_b", 183, 64),
    ("x86_64_call", 62, 64), ("x86_64_jmp", 62, 64),
])
def test_branch_rejects_unsupported_big_endian(kind, machine, bits):
    image = SimpleNamespace(machine=machine, bits=bits, endian=">")
    with pytest.raises(ValueError, match="little-endian"):
        custom_elf_patch._branch(image, kind, 0x1000, 0x1100)


def test_mips_conditional_shortcut_requires_t9_before_branch():
    move = encode_or(REG_T9, 2, 0)
    words = {4: encode_beq(4, 0, 2), 8: 0, 12: move, 16: encode_jalr(REG_T9)}
    assert not cfg.is_linear_call(words.get, 0, 2, 16)
    words.update({4: move, 8: encode_beq(4, 0, 1), 12: 0})
    assert cfg.is_linear_call(words.get, 0, 2, 16)


@pytest.mark.parametrize("previous", [
    encode_beq(4, 0, 3), encode_j(0, 16), encode_jal(0, 16), encode_jr(31), encode_jalr(8),
    1 << 26 | 17 << 16 | 3, 20 << 26 | 3, 17 << 26 | 8 << 21 | 3,
])
def test_mips_got_load_in_delay_slot_has_no_assumed_successor(previous):
    words = {0: previous, 4: encode_lw(REG_T9, REG_GP, 0), 8: encode_jalr(REG_T9), 12: 0}
    assert cfg.find_reached_jalr_sites(words.get, 4, REG_T9, 0, 16) == []
    assert cfg.find_reached_jalr_sites(words.get, 4, REG_T9, 4, 16) == [(8, False)]
