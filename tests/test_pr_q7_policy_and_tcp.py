from __future__ import annotations

import base64
from dataclasses import replace

import pytest

from repair_tool.firmware import ep_runner
from repair_tool.firmware.access_policy import baseline_access
from repair_tool.firmware.ep_runner import CaseExecution, Expectation
from repair_tool.firmware.ep_suite import CaseSpec
from repair_tool.firmware.runtime_observations import (
    HttpObservation, MarkerObservation, NvramSnapshot, ProtocolObservation,
    ServiceLivenessObservation, nvram_semantic_delta,
)


def _obs(transport="tcp", raw=b"", *, status=None, target="", headers=None,
         first=0, readahead=0, has_send=True, peer_closed=False, receive="complete",
         transport_ok=True, timed_out=False):
    has_send = has_send and transport in ("tcp", "udp")
    return ProtocolObservation(
        transport, "TCP_EXCHANGE" if transport == "tcp" else "GET", target, 80, status,
        base64.b64encode(raw).decode(), len(raw), raw.decode("utf-8", "replace"), headers or {},
        receive, transport_ok, timed_out, 1.0, first if has_send else None,
        readahead if has_send else None, peer_closed, int(has_send), has_send,
    )


def _live(alive=True):
    return ServiceLivenessObservation(True, True, True, (), alive, "http", True, True)


def _run(observations, indices, *, before=None, after=None, live=None):
    snapshot = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})
    return ep_runner._CaseRun(
        CaseExecution(tuple(observations), ()), snapshot, snapshot,
        nvram_semantic_delta(snapshot, snapshot), live or _live(), after, True, "", (),
        marker_before=before, protected_observation_indices=tuple(indices),
        policy_selection_reason="fixture selector",
    )


def test_tcp_metadata_round_trip_and_read_ahead_is_excluded():
    obs = _obs(raw=b"Access denied>bannerAccess denied", first=14, readahead=20,
               headers={"X-Post-Send-Offset": "14"})
    restored = ProtocolObservation.from_dict(obs.to_dict())
    assert restored == obs
    assert restored.to_http_observation().first_send_readahead_offset == 20
    assert not ep_runner._denied(restored)
    assertion = (Expectation("body_contains", "Access denied", 0),)
    assert ep_runner._denied(restored, assertions=assertion)
    stale_banner = _obs(raw=b"Access denied>bannerWelcome", first=14, readahead=20,
                        headers={"X-Post-Send-Offset": "14"})
    assert not ep_runner._denied(stale_banner, assertions=assertion)


def _legacy_data():
    data = _obs(raw=b"hi>denied").to_dict()
    for key in ("has_send", "send_count", "peer_closed", "first_send_offset",
                "first_send_readahead_offset", "post_send_offset", "post_send_readahead_offset",
                "sent_lines"):
        del data[key]
    return data


@pytest.mark.parametrize("header", ["bad", "99", "-1", " 3", "3.0", "+3"])
def test_tcp_bad_legacy_offsets_fail_closed(header):
    data = _legacy_data()
    data["headers"] = {"X-Post-Send-Offset": "3"}
    assert ep_runner._denied(ProtocolObservation.from_dict(data), assertions=(Expectation("body_contains", "denied", 0),))
    data["headers"]["X-Post-Send-Offset"] = header
    with pytest.raises(ValueError, match="X-Post-Send-Offset"):
        ProtocolObservation.from_dict(data)


def test_receive_only_tcp_cannot_prove_denial_even_on_eof():
    obs = _obs(has_send=False, receive="eof_empty", transport_ok=False,
               headers={"X-Post-Send-Offset": "0"})
    assert not ep_runner._denied(obs)
    with pytest.raises(ValueError, match="EOF"):
        replace(obs, peer_closed=True)


def test_unasserted_orderly_eof_is_not_a_denial():
    sent = _obs(raw=b"", peer_closed=True, receive="eof_empty", transport_ok=False)
    closed_label = replace(sent, peer_closed=False, receive="closed")
    assert not ep_runner._access_candidate_decision(_run((sent,), (0,)), marker_backed=False)[0]
    assert not ep_runner._access_candidate_decision(_run((closed_label,), (0,)), marker_backed=False)[0]


def test_selector_uses_every_explicit_policy_step_and_rejects_ambiguity():
    spec = CaseSpec("policy", "invalid_repro")
    observations = (_obs("http", status=200), _obs("http", status=403))
    expected = (Expectation("policy_denied", observation_index=0),
                Expectation("policy_denied", observation_index=1))
    assert ep_runner._policy_observation_indices(spec, observations, expected)[0] == (0, 1)
    indexed = replace(spec, policy_observation_index=1)
    assert ep_runner._policy_observation_indices(indexed, observations, ())[0] == (1,)
    assert ep_runner._policy_observation_indices(spec, observations, ())[0] == ()
    assert "expect_policy_denied" in ep_runner._policy_observation_indices(spec, observations, ())[1]


def test_selector_validates_case_index_even_with_explicit_policy_steps():
    observations = (_obs("http", status=403), _obs("http", status=200))
    expected = (Expectation("policy_denied", observation_index=0),)
    spec = CaseSpec("policy", "invalid_repro", policy_observation_index=0)
    assert ep_runner._policy_observation_indices(spec, observations, expected)[0] == (0,)
    for index in (len(observations), 10, 1):
        indexed = replace(spec, policy_observation_index=index)
        selected, reason = ep_runner._policy_observation_indices(indexed, observations, expected)
        assert not selected and "policy_observation_index" in reason
    with pytest.raises(ValueError, match="policy_observation_index"):
        replace(spec, policy_observation_index=-1)
    invalid = (Expectation("policy_denied", observation_index=len(observations)),)
    assert not ep_runner._policy_observation_indices(spec, observations, invalid)[0]


def test_selector_skips_banner_probe_and_logout_cleanup():
    spec = CaseSpec("policy", "invalid_repro")
    probe = _obs(raw=b"login:", has_send=False, first=None, readahead=None,
                 headers={"X-Post-Send-Offset": "0"})
    protected = _obs("http", status=200, target="/protected")
    logout = _obs("http", status=200, target="/logout")
    assert ep_runner._policy_observation_indices(spec, (probe, protected, logout), ())[0] == (1,)


def test_http_policy_decision_uses_protected_exchange_not_trailing_health_probe():
    spec = CaseSpec("http-policy", "invalid_repro", policy_observation_index=0)
    denied = _obs("http", status=403, target="/protected")
    healthy = _obs("http", status=200, target="/health")
    candidate = _run((denied, healthy), (0,))
    assert ep_runner._access_candidate_decision(candidate, marker_backed=False)[0]
    baseline = _run((_obs("http", status=200), _obs("http", status=403)), (0,))
    assert ep_runner._access_baseline_decision(baseline, spec)[0]


def test_raw_baseline_requires_reply_bytes_after_first_send():
    stale_banner = _obs(raw=b"welcome", first=7, readahead=7)
    reply = _obs(raw=b"welcomereply", first=7, readahead=7)
    spec = CaseSpec("raw-policy", "invalid_repro", policy_observation_index=0)
    assert not ep_runner._access_baseline_decision(_run((stale_banner,), (0,)), spec)[0]
    assert ep_runner._access_baseline_decision(_run((reply,), (0,)), spec)[0]


def test_access_reproduction_ignores_trailing_incomplete_exchange():
    protected = _obs("http", status=200, target="/protected")
    trailing = _obs("tcp", raw=b"banner", has_send=False, first=None, readahead=None,
                    receive="handshake_incomplete", transport_ok=False)
    run = _run((protected, trailing), (0,))
    spec = CaseSpec("http-policy", "invalid_repro", policy_observation_index=0)
    assert ep_runner._reproduced(run, "access_control", spec)


def test_safety_status_codes_are_checked_only_on_protected_step(monkeypatch):
    protected = _obs("http", status=403, target="/protected")
    health = _obs("http", status=200, target="/health")
    spec = CaseSpec("status-policy", "invalid_repro", policy_observation_index=0,
                    expected_status_codes=(403,))
    snapshot = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})

    class Session:
        def snapshot_nvram(self):
            return snapshot

        def serial_offset(self):
            return 0

        def check_service_alive(self, *, serial_offset):
            return _live()

    monkeypatch.setattr(ep_runner, "execute_case_isolated",
                        lambda *args, **kwargs: CaseExecution((protected, health), ()))
    run = ep_runner._run_case(
        object(), spec, Session(), 1.0, None, policy_required=True)
    assert run.postcondition_ok


def test_marker_backed_tcp_rejection_uses_complete_fresh_markers_and_health():
    before = MarkerObservation(True, True, False, {"/var/privileged": {"present": False, "size": None}})
    after = MarkerObservation(True, True, False, {"/var/privileged": {"present": False, "size": None}})
    tcp = _obs(raw=b"", peer_closed=True, receive="eof_empty", transport_ok=False)
    run = _run((tcp,), (0,), before=before, after=after)
    assert ep_runner._access_candidate_decision(run, marker_backed=True)[0]
    incomplete = replace(run, marker=MarkerObservation(False, False, False, {}))
    assert not ep_runner._access_candidate_decision(incomplete, marker_backed=True)[0]
    unhealthy = replace(run, liveness=_live(False))
    assert not ep_runner._access_candidate_decision(unhealthy, marker_backed=True)[0]


def test_marker_backed_baseline_requires_complete_absent_to_present_transition():
    spec = CaseSpec("marker", "invalid_repro", marker_paths=("/a", "/b"), policy_observation_index=0)
    obs = _obs(raw=b"created", transport_ok=True)
    before = MarkerObservation(True, True, False, {
        "/a": {"present": False, "size": None}, "/b": {"present": False, "size": None},
    })
    after = MarkerObservation(True, True, True, {
        "/a": {"present": True, "size": 7}, "/b": {"present": False, "size": None},
    })
    run = replace(_run((obs,), (0,), before=before, after=after), filesystem_marker_paths=("/a", "/b"))
    assert ep_runner._access_baseline_decision(run, spec)[0]
    stale = replace(run, marker_before=after, marker=after)
    assert not ep_runner._access_baseline_decision(stale, spec)[0]
    incomplete = replace(run, marker_before=MarkerObservation(
        True, True, False, {"/a": {"present": False, "size": None}}))
    assert not ep_runner._access_baseline_decision(incomplete, spec)[0]


def test_safety_trial_business_observation_round_trip_is_auditable():
    from repair_tool.firmware.v3_verifier import ExpectedTestInventory, SafetyTrialRecord, evaluate_check1_safety_and_state

    snapshot = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})
    protected = _obs("http", status=403, target="/protected").to_http_observation()
    trailing = _obs("http", status=200, target="/health").to_http_observation()
    trial = SafetyTrialRecord(
        "policy", None, trailing, None, _live(), snapshot, snapshot, True,
        expected_policy_denied=True, policy_satisfied=True,
        business_observation=protected, protected_observation_indices=(0,),
        observations=(protected, trailing),
        policy_decision_reason="protected HTTP denial", marker_backed_access_control=False,
    )
    restored = SafetyTrialRecord.from_dict(trial.to_dict())
    inventory = ExpectedTestInventory(("policy",), ("normal",), "fixture", False, evidence_mode="ep")
    assert restored == trial
    assert evaluate_check1_safety_and_state(inventory, (restored,), vuln_class="access_control").passed


def _markers(paths, present=()):
    return MarkerObservation(True, True, bool(present), {
        path: {"present": path in present, "size": None} for path in paths
    })


class _Session:
    def __init__(self, *responses, live=None, before=(), after=()):
        self.responses = iter(responses)
        self.live = live or _live()
        self.states = iter((before, after))

    def check_service_alive(self, *, serial_offset):
        return self.live

    def check_markers(self, paths):
        return _markers(paths, next(self.states))

    def deliver_protocol(self, *, path, **kwargs):
        if path == "/normal":
            return _obs("http", b"normal", status=200)
        return next(self.responses)


def _suite(tmp_path, body, options="", *, parent=None):
    from repair_tool.firmware.ep_suite import freeze_suite

    source = tmp_path / "cases.py"
    if parent:
        source.write_text(source.read_text() + body)
    else:
        source.write_text(
            'from repair_tool.firmware.ep_suite import case\n'
            '@case("valid_typical")\ndef normal(c):\n    c.http("GET", "/normal")\n    c.expect_body_contains("normal")\n'
            f'@case("invalid_repro"{options})\ndef protected(c):\n    ' + body.replace("\n", "\n    ") + "\n")
    return freeze_suite(source, tmp_path / ("extra" if parent else "base"),
                        require_full_roles=False, extension_of=parent)


def _baseline(frozen, factory, *, paths=(), kind="access_control"):
    return ep_runner.calibrate_baseline(
        frozen, session_factory=factory, baseline_sha256="a" * 64, vuln_class=kind,
        require_persistent_nvram_check=False, default_marker_paths=paths)


def _check(inventory, trial, kind="access_control"):
    from repair_tool.firmware.v3_verifier import SafetyTrialRecord, evaluate_check1_safety_and_state

    restored = SafetyTrialRecord.from_dict(trial.to_dict())
    return evaluate_check1_safety_and_state(inventory, [restored], vuln_class=kind).passed


def test_indexed_denial_requires_the_original_trace_and_every_index_in_range():
    from repair_tool.firmware.v3_verifier import ExpectedTestInventory, SafetyTrialRecord

    inventory = ExpectedTestInventory(("case",), ("normal",), "fixture", False, evidence_mode="ep")
    snapshot = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})
    denied = _obs("http", status=403).to_http_observation()
    trial = SafetyTrialRecord("case", None, denied, None, _live(), snapshot, snapshot, True,
                              expected_policy_denied=True, policy_satisfied=True)
    assert _check(inventory, trial)  # Legacy single reply without indices.
    for indices in ((10,), (0,), (0, 1)):
        indexed = replace(trial, protected_observation_indices=indices)
        assert not _check(inventory, indexed)
        assert _check(inventory, replace(indexed, observations=(denied,))) == (indices == (0,))


def _safety_trial(obs, marker=None, **kwargs):
    from repair_tool.firmware.v3_verifier import ExpectedTestInventory, SafetyTrialRecord

    inventory = ExpectedTestInventory(("case",), ("normal",), "fixture", False, evidence_mode="ep")
    snapshot = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})
    trial = SafetyTrialRecord("case", None, obs.to_http_observation(), marker, _live(), snapshot, snapshot,
                              True, **kwargs)
    return inventory, trial


def test_bof_check1_validates_indices_without_a_denial_requirement():
    from repair_tool.firmware.v3_verifier import SafetyTrialRecord, evaluate_check1_safety_and_state

    inventory, trial = _safety_trial(_obs(raw=b"ok"), protected_observation_indices=(0,))
    indexed = replace(trial, observations=(trial.http,))
    assert _check(inventory, indexed, "buffer_overflow")
    for malformed in (trial, replace(indexed, protected_observation_indices=(0, 1))):
        restored = SafetyTrialRecord.from_dict(malformed.to_dict())
        result = evaluate_check1_safety_and_state(inventory, [restored], vuln_class="buffer_overflow")
        assert result.fail_tag == "FAIL_SAFETY"
        assert any("protected observation indices" in reason for reason in result.reasons)


def test_bof_check1_accepts_complete_tcp_reply_followed_by_fin(monkeypatch):
    obs = _worker_exchange(monkeypatch, [b"ok", b""], [
        {"op": "send", "data": "probe"}, {"op": "recv_some"}])
    assert obs.peer_closed and obs.receive == "complete" and obs.transport_ok
    assert not ep_runner._reproduced(_run((obs,), ()), "buffer_overflow")
    inventory, trial = _safety_trial(obs)
    assert _check(inventory, trial, "buffer_overflow")
    reply = trial.http
    for failed in (replace(reply, transport_ok=False), replace(reply, timed_out=True),
                   replace(reply, receive="eof"), replace(reply, receive="reset")):
        assert not _check(inventory, replace(trial, http=failed), "buffer_overflow")


def test_legacy_response_is_a_successful_buffer_overflow_exchange():
    from repair_tool.firmware.v3_verifier import ExpectedTestInventory, SafetyTrialRecord

    inventory = ExpectedTestInventory(("case",), ("normal",), "fixture", False)
    snapshot = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})
    obs = _obs("http", status=200, receive="response").to_http_observation()
    trial = SafetyTrialRecord("case", None, obs, None, _live(), snapshot, snapshot, True)
    assert _check(inventory, trial, "buffer_overflow")
    for cause in ("eof", "eof_empty", "reset", "upstream_error", "timeout", "handshake_incomplete",
                  "connect_error", "delimiter_not_found"):
        failed = replace(obs, receive=cause)
        assert not _check(inventory, replace(trial, observations=(failed, obs)), "buffer_overflow")


@pytest.mark.parametrize("kind", ["command_injection", "unrestricted_command"])
def test_udp_timeout_requires_clean_marker_and_health_without_a_reply(kind):
    from repair_tool.firmware.v3_verifier import ExpectedTestInventory, SafetyTrialRecord

    inventory = ExpectedTestInventory(("case",), ("normal",), "fixture", False, evidence_mode="ep")
    snapshot = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})
    obs = _obs("udp", receive="timeout", timed_out=True, transport_ok=False).to_http_observation()
    paths = ("/tmp/m",)
    trial = SafetyTrialRecord("case", None, obs, _markers(paths), _live(), snapshot, snapshot, True)
    assert _check(inventory, trial, kind)
    assert not _check(inventory, replace(trial, marker=_markers(paths, paths)), kind)
    assert not _check(inventory, replace(trial, liveness=_live(False)), kind)
    assert not _check(inventory, trial, "buffer_overflow")
    assert not _check(inventory, trial, "access_control")


_TCP_POLICY = 'c.tcp(80, b"request")\nc.expect_policy_denied()'
_HTTP_POLICY = 'c.http("GET", "/protected")\nc.expect_policy_denied()\nc.http("GET", "/health")'


@pytest.mark.parametrize("index,explicit,issue", [
    (0, True, None), (1, True, "conflicts"), (2, True, "is outside"), (2, False, "is outside"),
])
def test_bof_replay_and_calibration_validate_policy_selection(tmp_path, index, explicit, issue):
    body = _HTTP_POLICY if explicit else _HTTP_POLICY.replace("c.expect_policy_denied()\n", "")
    suite = _suite(tmp_path, body, f", policy_observation_index={index}")

    def session():
        return _Session(_obs("http", status=200), _obs("http", receive="reset", transport_ok=False))

    reproduced, _ = ep_runner.execute_single_case_reproduction(
        suite, "protected", session(), vuln_class="buffer_overflow")
    base = _baseline(suite, session, kind="buffer_overflow")
    assert reproduced is (issue is None)
    assert base.usable is reproduced
    assert base.reproduced_case_ids == (("protected",) if reproduced else ())
    if issue:
        assert sum(f"protected: policy_observation_index {issue}" in error for error in base.issues) == 1


def test_bof_replay_rechecks_explicit_index_against_trace():
    obs = _obs("http", receive="reset", transport_ok=False)
    run = _run((obs,), (0,))
    invalid = Expectation("policy_denied", observation_index=1)
    run = replace(run, execution=CaseExecution((obs,), (invalid,)))
    assert not ep_runner._reproduced(run, "buffer_overflow")


@pytest.fixture
def tcp_baseline(tmp_path):
    suite = _suite(tmp_path, _TCP_POLICY + '\nc.expect_body_regex("^Access denied$")')
    base = _baseline(suite, lambda: _Session(_obs(raw=b"reply")))
    assert base.usable, base.issues
    return base


@pytest.mark.parametrize("receive,ok,timeout,closed", [
    ("timeout", False, True, False), ("timeout", True, False, True),
    ("handshake_incomplete", False, False, False), ("reset", False, False, True),
    ("connect_error", False, False, False), ("complete", False, False, False),
    ("delimiter_not_found", False, False, False), ("complete", True, True, True),
])
def test_partial_denials_fail_collection_check1_and_causal_replay(tcp_baseline, receive, ok, timeout, closed):
    obs = _obs(raw=b"Access denied", receive=receive, transport_ok=ok, timed_out=timeout, peer_closed=closed)
    inv, _, trials, details = ep_runner.collect_candidate_trials(tcp_baseline, _Session(obs))
    assert not details["protected"]["postcondition_ok"]
    assert trials[0].policy_satisfied is False
    assert not _check(inv, replace(trials[0], policy_satisfied=True))
    assert ep_runner.replay_causal_cases(tcp_baseline, _Session(obs), candidate=True) == (False, True)


@pytest.mark.parametrize("raw,receive", [(b"", "eof_empty"), (b"Access denied", "delimiter_not_found")])
def test_explicit_orderly_eof_uses_controller_decision(tmp_path, raw, receive):
    assertion = 'c.expect_body_contains("Access denied")' if raw else 'c.expect_body_regex("^$")'
    suite = _suite(tmp_path, _TCP_POLICY + "\n" + assertion)
    tcp_baseline = _baseline(suite, lambda: _Session(_obs(raw=b"reply")))
    obs = _obs(raw=raw, peer_closed=True, transport_ok=False, receive=receive)
    inv, _, trials, details = ep_runner.collect_candidate_trials(tcp_baseline, _Session(obs))
    assert details["protected"]["postcondition_ok"] and trials[0].policy_satisfied
    assert _check(inv, trials[0])
    assert ep_runner.replay_causal_cases(tcp_baseline, _Session(obs), candidate=True) == (True, True)


@pytest.mark.parametrize("text", [
    b"Welcome", b"uid=0(root)", b"# ", b"root@host:~$ ", b"action output",
    b"access denied\r\nWelcome", b"denied>uid=0", b"Welcome denied", b"denied\nsaved",
])
def test_contradictory_output_cannot_be_denial(tcp_baseline, text):
    obs = _obs(raw=text, peer_closed=True)
    inv, _, trials, _ = ep_runner.collect_candidate_trials(tcp_baseline, _Session(obs))
    assert not trials[0].policy_satisfied
    assert not _check(inv, replace(trials[0], policy_satisfied=True))


def _worker_exchange(monkeypatch, chunks, steps):
    """Run the actual bounded exchange worker with a deterministic byte stream."""
    import io
    import json
    import socket
    import sys
    from contextlib import redirect_stdout
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from repair_tool.firmware.runtimes import firmae_transport

    sock = MagicMock()
    sock.__enter__.return_value = sock
    sock.recv.side_effect = chunks

    def run(command, *, input, **kwargs):
        output = io.StringIO()
        with monkeypatch.context() as patch, redirect_stdout(output):
            patch.setattr(socket, "socket", lambda *args: sock)
            patch.setattr(sys, "stdin", io.StringIO(input))
            exec(command[-1], {})
        json.loads(output.getvalue())
        return SimpleNamespace(stdout=output.getvalue())

    monkeypatch.setattr(firmae_transport, "netns_prefix", lambda ns: [])
    monkeypatch.setattr(firmae_transport.subprocess, "run", run)
    return firmae_transport.deliver_tcp_exchange_in_netns("unit", "127.0.0.1", 80, steps)


@pytest.mark.parametrize("banner", [b"ready>", b"ready>buffered"])
def test_response_marker_absence_requires_a_reply_after_the_last_send(monkeypatch, banner):
    obs = _worker_exchange(monkeypatch, [banner], [
        {"op": "recv_until", "delim": ">"}, {"op": "send", "data": "probe"}])
    spec = CaseSpec("case", "invalid_repro", response_marker_substrings=("Welcome",))
    marker = ep_runner._markers(None, spec, obs)
    assert obs.receive == "complete" and not obs.peer_closed
    assert not marker.complete and not marker.any_present
    inventory, trial = _safety_trial(obs, marker)
    assert not _check(inventory, trial, "command_injection")
    present = ep_runner._markers(None, replace(spec, response_marker_substrings=("ready",)), obs)
    assert present.any_present and not present.complete
    assert ep_runner._markers(None, spec, replace(obs, peer_closed=True)).complete
    assert ep_runner._markers(None, spec, _obs(raw=b"ready>ok", first=6, readahead=6)).complete
    assert not ep_runner._markers(None, spec, _obs("udp", b"hello", first=5, readahead=5)).complete


def test_final_delimiter_read_ahead_is_retained_for_denial_and_markers(monkeypatch):
    obs = _worker_exchange(monkeypatch, [b"denied>Welcome"], [
        {"op": "send", "data": "probe"}, {"op": "recv_until", "delim": ">"}])
    assert obs.raw_bytes() == b"denied>" and obs.response_text == "denied>"
    assert obs.headers == {"X-Steps-Completed": "2", "X-Steps-Total": "2",
                           "X-Post-Send-Offset": "0", "X-Handshake-Status": "complete"}
    assert not ep_runner._denied(obs)
    assert base64.b64decode(obs.unconsumed_tail_b64, validate=True) == b"Welcome"
    restored = ProtocolObservation.from_dict(obs.to_dict())
    http = HttpObservation.from_dict(restored.to_http_observation().to_dict())
    assert ProtocolObservation.from_http_observation(http) == obs
    assert not ep_runner._denied(http, assertions=(Expectation("body_contains", "denied", 0),))
    inventory, trial = _safety_trial(restored, expected_policy_denied=True, policy_satisfied=True)
    assert not _check(inventory, trial)
    spec = CaseSpec("case", "invalid_repro", response_marker_substrings=("Welcome", ">Wel"))
    marker = ep_runner._markers(None, spec, restored)
    assert marker.complete and all(item["present"] for item in marker.markers.values())
    assert ep_runner._denied(replace(obs, unconsumed_tail_b64=""), assertions=(Expectation("body_contains", "denied", 0),))


def test_buffered_step_limits_keep_the_unconsumed_tail_out_of_the_body(monkeypatch):
    obs = _worker_exchange(monkeypatch, [b"a:bcd!unused"], [
        {"op": "recv_until", "delim": ":"}, {"op": "recv_some", "max_bytes": 2},
        {"op": "recv_until", "delim": "!", "max_bytes": 2}])
    assert obs.receive == "complete" and obs.raw_bytes() == b"a:bcd!"
    assert base64.b64decode(obs.unconsumed_tail_b64, validate=True) == b"unused"
    assert obs.headers == {"X-Steps-Completed": "3", "X-Steps-Total": "3",
                           "X-Post-Send-Offset": "0", "X-Handshake-Status": "complete"}


def test_tcp_tail_is_optional_and_shares_the_exchange_byte_limit():
    from repair_tool.firmware.runtimes.firmae_transport import MAX_TCP_EXCHANGE_TOTAL_BYTES

    obs = _obs(raw=b">")
    limit = base64.b64encode(b"x" * (MAX_TCP_EXCHANGE_TOTAL_BYTES - 1)).decode()
    oversized = base64.b64encode(b"x" * MAX_TCP_EXCHANGE_TOTAL_BYTES).decode()
    for record in (obs, obs.to_http_observation()):
        legacy = record.to_dict()
        del legacy["unconsumed_tail_b64"]
        assert type(record).from_dict(legacy) == record
        assert replace(record, unconsumed_tail_b64=limit).unconsumed_tail_b64 == limit
        for invalid in (None, "not base64", oversized):
            with pytest.raises((TypeError, ValueError)):
                replace(record, unconsumed_tail_b64=invalid)


@pytest.mark.parametrize("middle,final", [
    (b"", b"touch /tmp/m\r\n"), (b"", b""), (b"Welcome\r\n", b"touch /tmp/m\r\n"),
    (b"uid=0(root)\r\n", b""), (b"", b"touch /tmp/m\r\nWelcome\r\n"),
    (b"", b"uid=0(root)\r\nLogin incorrect\r\nlogin: "), (b"", b"touch /tmp/m extra\r\n"),
])
def test_tcp_marker_proof_independent_of_pty_wording(monkeypatch, middle, final):
    steps = [
        {"op": "recv_until", "delim": "login:"},
        {"op": "send", "data": "user\r\n"}, {"op": "recv_until", "delim": "Password:"},
        {"op": "send", "data": "pass\r\n"}, {"op": "recv_until", "delim": "login:"},
        {"op": "send", "data": "id\r\n"}, {"op": "recv_until", "delim": "\r\n"},
        {"op": "send", "data": "touch /tmp/m\r\n"},
    ]
    chunks = [b"login: ", b"user\r\n\r\nPassword: ",
              b"pass\r\n\r\n" + middle + b"Login incorrect\r\nlogin: ", b"id\r\n"]
    if final:
        steps.append({"op": "recv_some"})
        chunks.extend([final, TimeoutError()])
    obs = _worker_exchange(monkeypatch, chunks, steps)
    assert obs.receive == "complete" and not obs.peer_closed
    paths = ("/tmp/m",)
    clean = _markers(paths)
    run = _run((obs,), (0,), before=clean, after=clean)
    assert ep_runner._access_candidate_decision(run, marker_backed=True)[0]
    assert not ep_runner._access_candidate_decision(run, marker_backed=False)[0]
    restored = HttpObservation.from_dict(obs.to_http_observation().to_dict())
    assert ProtocolObservation.from_http_observation(restored) == obs
    assert ep_runner._denied(restored, marker_backed=True)
    assert not ep_runner._access_candidate_decision(
        replace(run, liveness=_live(False)), marker_backed=True)[0]
    assert not ep_runner._access_candidate_decision(
        replace(run, marker=_markers(paths, paths)), marker_backed=True)[0]


def test_silent_open_reply_needs_completed_tcp_send_and_marker_proof():
    obs = _obs()
    assert ep_runner._denied(obs, marker_backed=True)
    assert not ep_runner._denied(obs)
    for invalid in (_obs("udp", has_send=False), _obs(has_send=False), _obs("http", status=500),
                    _obs(receive="timeout", timed_out=True, transport_ok=False)):
        assert not ep_runner._denied(invalid, marker_backed=True)


@pytest.mark.parametrize("buffered", [b"login: ", b"Welcome"])
def test_buffered_reply_after_first_send_is_checked_on_silent_retry(monkeypatch, buffered):
    prefix = b"login: Login incorrect\r\n"
    obs = _worker_exchange(monkeypatch, [b"login: ", b"Login incorrect\r\n" + buffered], [
        {"op": "recv_until", "delim": "login:"}, {"op": "send", "data": "pass\r\n"},
        {"op": "recv_until", "delim": "\r\n"}, {"op": "send", "data": "next\r\n"}])
    assert obs.raw_bytes() == prefix + buffered
    assert obs.headers == {"X-Steps-Completed": "4", "X-Steps-Total": "4",
                           "X-Post-Send-Offset": str(len(prefix)), "X-Handshake-Status": "complete"}
    assert obs.sent_lines == ()
    assert ep_runner._denied(obs, marker_backed=True)
    assert not ep_runner._denied(obs)


def test_client_echo_cannot_prove_an_asserted_denial():
    obs = replace(_obs(raw=b"probe\r\nLogin incorrect\r\n"), sent_lines=("probe",))
    assertion = (Expectation("body_regex", "^Login incorrect", 0),)
    assert ep_runner._denied(obs, assertions=assertion)
    for text in (b"Probe\r\n", b"probe extra\r\n", b"probe\r\nprobe\r\n"):
        extra = replace(_obs(raw=text + b"Login incorrect\r\n"), sent_lines=obs.sent_lines)
        assert not ep_runner._denied(extra, assertions=(Expectation("body_regex", r"(?m)^probe\r?$", 0),))
    for record in (obs, obs.to_http_observation()):
        data = record.to_dict()
        assert data.pop("sent_lines") == ["probe"]
        assert type(record).from_dict(data).sent_lines == ()


@pytest.mark.parametrize("reply", [b"probe\r\n", b"probe\r\nlogin: ", b"login: probe\r\n"])
def test_echo_only_retry_is_not_baseline_action_evidence(reply):
    def observation(output):
        return replace(_obs(raw=b"login: " + output, first=7, readahead=7), sent_lines=("probe",))

    echo = observation(reply)
    assert ep_runner._denied(echo, marker_backed=True)
    assert not baseline_access((echo,), marker_transition=False)
    assert baseline_access((echo,), marker_transition=True)
    assert baseline_access((observation(reply + b"\r\nWelcome"),), marker_transition=False)


def test_echo_only_reply_cannot_hide_unconsumed_read_ahead(monkeypatch):
    obs = _worker_exchange(monkeypatch, [b"hi>denied>Welcome", b"last\r\n", b""], [
        {"op": "recv_until", "delim": ">"}, {"op": "send", "data": "first\r\n"},
        {"op": "recv_until", "delim": ">"}, {"op": "send", "data": "last\r\n"},
        {"op": "recv_some"}])
    assert obs.peer_closed and obs.sent_lines == ("last",)
    assert not ep_runner._denied(obs)
    assert not ep_runner._denied(obs, assertions=(Expectation("body_contains", "denied", 0),))


def test_pre_send_eof_cannot_be_reused(monkeypatch):
    obs = _worker_exchange(monkeypatch, [b"hello", b""], [
        {"op": "recv_some"}, {"op": "send", "data": "request"}])
    assert not obs.peer_closed and not ep_runner._denied(obs)


@pytest.mark.parametrize("response,expected", [(b"", True), (b"denied", True), (b"Welcome", False)])
def test_early_server_close_after_a_completed_send(monkeypatch, response, expected):
    obs = _worker_exchange(monkeypatch, [response, b""], [
        {"op": "send", "data": "request"}, {"op": "recv_until", "delim": ">"},
        {"op": "send", "data": "later"}])
    assert obs.peer_closed and obs.send_count == 1
    monkeypatch.undo()  # The assertion regex runs in its own subprocess.
    assert ep_runner._denied(obs, assertions=(Expectation("body_regex", "^(denied)?$", 0),)) is expected


@pytest.mark.parametrize("chunks", [[b"hi>", b"denied>", b"Welcome", b""],
                                    [b"hi>denied>", b"Welcome", b""],
                                    [b"hi>", b"denied>Welcome", b""],
                                    [b"hi>denied>Welcome", b""]])
def test_intermediate_denial_never_hides_final_reply(monkeypatch, chunks):
    from repair_tool.firmware import v3_verifier

    obs = _worker_exchange(monkeypatch, chunks, [
        {"op": "recv_until", "delim": ">"}, {"op": "send", "data": "first"},
        {"op": "recv_until", "delim": ">"}, {"op": "send", "data": "last"},
        {"op": "recv_some"}, {"op": "send", "data": ""}])
    assert obs.raw_bytes() == b"hi>denied>Welcome"
    assert obs.send_count == 2 and obs.post_send_offset == 10
    assert not ep_runner._denied(obs)
    assert not ep_runner._denied(obs, assertions=(Expectation("body_contains", "denied", 0),))
    assert not v3_verifier._denied(HttpObservation.from_dict(obs.to_http_observation().to_dict()))
    legacy = replace(obs, post_send_offset=None, post_send_readahead_offset=None)
    assert not ep_runner._denied(legacy)


@pytest.mark.parametrize("changes", [
    {"first_send_offset": True}, {"first_send_readahead_offset": -1},
    {"first_send_offset": 5, "first_send_readahead_offset": 4},
    {"post_send_offset": 11}, {"post_send_offset": False},
    {"post_send_offset": 1}, {"post_send_readahead_offset": 2, "post_send_offset": 3},
    {"headers": {"X-Post-Send-Offset": "1"}}, {"headers": {"x-post-send-offset": "bad"}},
    {"headers": {"X-Post-Send-Offset": "99"}}, {"send_count": 0}, {"send_count": True},
    {"send_count": 2}, {"send_count": 17, "post_send_offset": 3}, {"has_send": 1}, {"has_send": False}, {"peer_closed": 1},
    {"first_send_offset": None}, {"first_send_readahead_offset": 99},
    {"post_send_offset": 3, "headers": {"X-Post-Send-Offset": "4"}},
    {"sent_lines": "probe"}, {"sent_lines": ["a\nb"]}, {"sent_lines": ["x" * 4097]},
    {"sent_lines": ["x"] * 65},
])
def test_both_record_types_validate_all_send_metadata(changes):
    obs = _obs(raw=b"hi>denied", first=3, readahead=3)
    for record in (obs, obs.to_http_observation()):
        with pytest.raises((TypeError, ValueError)):
            type(record).from_dict({**record.to_dict(), **changes})


def test_legacy_single_shot_cannot_invent_a_completed_send_for_eof():
    data = _legacy_data()
    data.update(method="TCP", peer_closed=True)
    with pytest.raises(ValueError, match="EOF"):
        ProtocolObservation.from_dict(data)


def test_raw_text_and_lossless_bytes_must_agree():
    obs = replace(_obs(raw=b"denied"), response_text="Welcome")
    assert not ep_runner._denied(obs)


def test_udp_cannot_claim_tcp_eof():
    obs = _obs("udp", b"denied")
    assert ep_runner._denied(obs, assertions=(Expectation("body_contains", "denied", 0),))
    with pytest.raises(ValueError, match="TCP"):
        replace(obs, peer_closed=True)
    with pytest.raises(ValueError, match="TCP"):
        replace(obs.to_http_observation(), peer_closed=True)


def test_legacy_response_markers_require_a_usable_reply_at_every_step():
    spec = CaseSpec("policy", "invalid_repro", response_marker_substrings=("flag",))
    legacy = _obs("http", b"flag", status=200, receive="response")
    clean = _obs(raw=b"ok", receive="response")
    marker = ep_runner._markers(None, spec, (legacy, clean))
    assert marker.complete and marker.any_present
    absent = ep_runner._markers(None, spec, clean)
    assert absent.complete and not absent.any_present
    for failed in (
        replace(clean, transport_ok=False), replace(clean, timed_out=True),
        replace(clean, headers={"X-Handshake-Status": "incomplete"}),
        replace(clean, receive="eof_empty", peer_closed=True),
        _obs(receive="response"), _obs(receive="eof_empty", transport_ok=False, peer_closed=True),
        _obs("http", status=503, receive="upstream_error", transport_ok=False),
        *(replace(clean, receive=cause) for cause in ("reset", "connect_error", "handshake_incomplete")),
    ):
        partial = ep_runner._markers(None, spec, (legacy, failed))
        assert not partial.complete and partial.any_present


@pytest.mark.parametrize("marker_backed", [False, True])
def test_marker_in_any_response_blocks_strict_http_denial(tmp_path, marker_backed):
    paths = ("/state",) if marker_backed else ()
    suite = _suite(tmp_path, _HTTP_POLICY, ', response_marker_substrings=("private",)')
    ok = _obs("http", b"ok", status=200)
    base = _baseline(suite, lambda: _Session(ok, ok, after=paths), paths=paths)
    assert base.usable, base.issues
    for text in (b"private", b"absent"):
        protected = _obs("http", text, status=403)
        inv, _, trials, _ = ep_runner.collect_candidate_trials(
            base, _Session(protected, ok), default_marker_paths=paths)
        assert trials[0].marker.any_present == (text == b"private")
        assert trials[0].policy_satisfied == (text == b"absent")
        assert _check(inv, trials[0]) == (text == b"absent")
        if marker_backed:
            assert not _check(inv, replace(trials[0], marker_before=None))


@pytest.mark.parametrize("status", [None, 200, 302, 403])
def test_check1_rechecks_serialized_http_status_even_if_flag_claims_success(tmp_path, status):
    ok = _obs("http", status=200)
    base = _baseline(_suite(tmp_path, _HTTP_POLICY), lambda: _Session(ok, ok))
    protected = _obs("http", status=status, receive="complete" if status else "eof_empty",
                     transport_ok=status is not None)
    inv, _, trials, _ = ep_runner.collect_candidate_trials(base, _Session(protected, ok))
    trial = replace(trials[0], policy_satisfied=True)
    assert _check(inv, trial) == (status == 403)
    assert not _check(inv, replace(trial, observations=()))
    legacy = replace(trial, observations=(), protected_observation_indices=())
    assert _check(inv, legacy) == (status == 403)


def test_all_explicit_protected_exchanges_are_rechecked(tmp_path):
    ok = _obs("http", status=200)
    denied = _obs("http", status=403)
    suite = _suite(tmp_path, _HTTP_POLICY + "\nc.expect_policy_denied()", ", policy_observation_index=1")
    base = _baseline(suite, lambda: _Session(ok, ok))
    inv, _, trials, _ = ep_runner.collect_candidate_trials(base, _Session(denied, ok))
    assert trials[0].protected_observation_indices == (0, 1)
    assert not _check(inv, replace(trials[0], policy_satisfied=True))


def test_marker_backed_policy_expectation_uses_normalized_liveness_and_default_paths(tmp_path):
    paths = ("/state",)
    signal = replace(_live(False), serial_crash_signals=("SIGILL",))
    base = _baseline(_suite(tmp_path, _TCP_POLICY),
                     lambda: _Session(_obs(raw=b"login:"), live=signal, after=paths), paths=paths)
    assert base.usable and base.marker_backed_access_control_marker_paths == {"protected": paths}
    prompt = _obs(raw=b"login:login:", first=6, readahead=6)
    for live, passed in [(signal, True), (_live(False), False)]:
        inv, _, trials, details = ep_runner.collect_candidate_trials(
            base, _Session(prompt, live=live), default_marker_paths=paths)
        assert details["protected"]["postcondition_ok"] is passed
        assert trials[0].policy_satisfied is passed and _check(inv, trials[0]) is passed
    with pytest.raises(ValueError, match="provenance"):
        ep_runner.collect_candidate_trials(base, _Session(prompt))


@pytest.mark.parametrize("options", ["", ", policy_observation_index=10"])
def test_ambiguous_or_out_of_range_cannot_reproduce_trailing_success(tmp_path, options):
    suite = _suite(tmp_path, 'c.http("GET", "/one")\nc.http("GET", "/two")', options)
    ok = _obs("http", status=200)
    assert not ep_runner.execute_single_case_reproduction(
        suite, "protected", _Session(ok, ok), vuln_class="access_control")[0]
    paths = ("/state",)
    base = _baseline(suite, lambda: _Session(ok, ok, after=paths), paths=paths)
    assert not base.usable and not base.marker_backed_access_control_case_ids
    assert not base.reproduced_case_ids
    assert any("ambiguous" in issue or "outside" in issue for issue in base.issues)


def test_unbound_policy_rpc_and_invalid_assertion_indices_are_rejected(tmp_path):
    suite = _suite(tmp_path, 'c.expect_policy_denied()\nc.http("GET", "/one")')
    spec = suite.inventory.cases[-1]
    denied = _obs("http", status=403)
    trace = ep_runner.execute_case_isolated(suite, spec, _Session(denied))
    assert trace.error and "preceding exchange" in trace.error and not trace.observations
    for index in (None, -1, 1):
        expected = (Expectation("policy_denied", observation_index=index),)
        assert not ep_runner._policy_observation_indices(spec, (denied,), expected)[0]
        assert not ep_runner._check_expectations((denied,), None, expected)[0]


@pytest.mark.parametrize("text", [b"login:", b" Password: \n", b"username:\npassword:"])
def test_pre_send_banner_is_not_baseline_action_evidence(text):
    assert not ep_runner._access_baseline_decision(_run((_obs(raw=text, first=len(text), readahead=len(text)),), (0,)))[0]


@pytest.mark.parametrize("bad_pass", [1, 2])
def test_both_passes_require_all_paths_initially_absent(tmp_path, bad_pass):
    suite = _suite(tmp_path, _TCP_POLICY, ', marker_paths=("/declared",)')
    guests = iter(_Session(_obs(raw=b"reply"), before=("/declared",) if i == bad_pass else (),
                           after=("/declared", "/default")) for i in (1, 2))
    base = _baseline(suite, lambda: next(guests), paths=("/default",))
    assert not base.usable and not base.reproduced_case_ids
    assert not base.marker_backed_access_control_marker_paths


@pytest.mark.parametrize("kind", ["access_control", "command_injection", "buffer_overflow"])
@pytest.mark.parametrize("failure", ["final", "middle", "reset"])
def test_safety_checks_cover_every_exchange(tmp_path, kind, failure):
    body = 'c.http("GET", "/one")\nc.http("GET", "/two")\nc.http("GET", "/three")'
    suite = _suite(tmp_path, body, ', marker_paths=("/state",), policy_observation_index=0')
    ok = _obs("http", status=200)
    bad = (replace(ok, transport_ok=False, receive="reset") if failure == "reset"
           else replace(ok, status_code=500))
    last = replace(ok, transport_ok=False, receive="reset") if kind == "buffer_overflow" else ok
    base = _baseline(suite, lambda: _Session(ok, ok, last, after=("/state",)), kind=kind)
    assert base.usable, base.issues
    first = replace(ok, status_code=403) if kind == "access_control" else ok
    responses = (first, bad, ok) if failure == "middle" else (first, ok, bad)
    inv, _, trials, _ = ep_runner.collect_candidate_trials(base, _Session(*responses))
    if kind != "access_control":
        assert trials[0].business_observation is None and not trials[0].protected_observation_indices
    assert _check(inv, trials[0], kind) == (kind == "command_injection" and failure != "reset")


def test_extension_preserves_protected_steps_and_marker_provenance(tmp_path):
    from repair_tool.firmware import phase2_verification

    parent = _suite(tmp_path, _HTTP_POLICY)
    ok = _obs("http", b"ok", status=200)
    paths = ("/state",)
    baseline = _baseline(parent, lambda: _Session(ok, ok, after=paths), paths=paths)
    child = _suite(tmp_path, '\n@case("valid_typical")\ndef extra(c):\n    c.http("GET", "/normal")\n    c.expect_body_contains("normal")\n',
                   parent=parent)
    extension = ep_runner.calibrate_appended_dev_cases(
        baseline, child, ("extra",), session_factory=_Session, dest_dir=tmp_path / "extended")
    assert phase2_verification._extension_ids(baseline, extension, False) == ("extra",)
    no_markers = dict(marker_backed_access_control_case_ids=(), marker_backed_access_control_marker_paths={})
    for changes in (
        no_markers,
        dict(**no_markers, protected_observation_indices={}, protected_observation_transports={}),
        dict(**no_markers, protected_observation_indices={}, protected_observation_transports={}, legacy_policy=True),
        dict(marker_backed_access_control_marker_paths={"protected": ("/other",)}),
        dict(protected_observation_indices={"protected": (1,)}),
        dict(protected_observation_transports={"protected": ("tcp",)}),
        *(dict(protected_observation_indices={"protected": (0,), key: (0,)},
               protected_observation_transports={"protected": ("http",), key: ("http",)})
          for key in ("extra", "unknown", "normal")),
    ):
        with pytest.raises(ValueError):
            phase2_verification._extension_ids(baseline, replace(extension, **changes), False)


def test_only_legacy_baseline_without_frozen_indices_can_fall_back(tmp_path):
    suite = _suite(tmp_path, 'c.http("GET", "/one")\nc.http("GET", "/two")')
    ok = _obs("http", status=200)
    failed = _baseline(suite, lambda: _Session(ok, ok))
    data = failed.to_dict()
    data.update(usable=True, issues=[], reproduced_case_ids=["protected"])
    for key in ("legacy_policy", "protected_observation_indices", "protected_observation_transports",
                "marker_backed_access_control_case_ids", "marker_backed_access_control_marker_paths",
                "access_control_marker_paths"):
        del data[key]
    legacy = ep_runner.CalibratedBaselineRecord.from_dict(data)
    denied = _obs("http", status=403)
    inv, _, safety, _ = ep_runner.collect_candidate_trials(legacy, _Session(ok, denied))
    assert _check(inv, safety[0])
    with pytest.raises(ValueError, match="provenance"):
        ep_runner.collect_candidate_trials(replace(legacy, legacy_policy=False), _Session(ok, denied))


def test_legacy_banner_only_tcp_response_marker_is_incomplete(monkeypatch):
    spec = CaseSpec("case", "invalid_repro", response_marker_substrings=("flag",))
    obs = _worker_exchange(monkeypatch, [b"ready>"], [
        {"op": "recv_until", "delim": ">"}, {"op": "send", "data": "probe"}])
    legacy_dict = {
        k: obs.to_dict()[k] for k in (
            "transport", "method", "target", "port", "status_code", "response_bytes_b64",
            "response_bytes_len", "response_text", "headers", "receive", "transport_ok",
            "timed_out", "duration_ms",
        )
    }
    legacy = ProtocolObservation.from_dict(legacy_dict)
    assert legacy.send_count == 0 and legacy.headers.get("X-Post-Send-Offset") == "6"
    marker = ep_runner._markers(None, spec, legacy)
    assert marker is not None and not marker.complete and not marker.any_present
    inventory, trial = _safety_trial(legacy, marker)
    assert not _check(inventory, trial, "command_injection")

    replied = _worker_exchange(monkeypatch, [b"ready>", b"ok", TimeoutError()], [
        {"op": "recv_until", "delim": ">"}, {"op": "send", "data": "probe"}, {"op": "recv_some"}])
    replied_legacy = ProtocolObservation.from_dict({k: replied.to_dict()[k] for k in legacy_dict})
    ok_marker = ep_runner._markers(None, spec, replied_legacy)
    assert ok_marker is not None and ok_marker.complete and not ok_marker.any_present
    inv_ok, trial_ok = _safety_trial(replied_legacy, ok_marker)
    assert _check(inv_ok, trial_ok, "command_injection")


@pytest.mark.parametrize("explicit_marker", [False, True])
def test_access_control_non_reproducing_invalid_variant_does_not_fail_calibration(tmp_path, explicit_marker):
    from repair_tool.firmware.ep_suite import freeze_suite

    variant_opt = ', marker_paths=("/state",)' if explicit_marker else ""
    source = tmp_path / "cases.py"
    source.write_text(
        'from repair_tool.firmware.ep_suite import case\n'
        '@case("valid_typical")\n'
        'def normal(c):\n'
        '    c.http("GET", "/normal")\n    c.expect_body_contains("normal")\n'
        '@case("invalid_repro")\n'
        'def protected(c):\n'
        '    c.http("GET", "/protected")\n'
        '    c.expect_policy_denied()\n'
        f'@case("invalid_variant"{variant_opt})\n'
        'def denied_variant(c):\n'
        '    c.http("GET", "/protected")\n'
        '    c.expect_policy_denied()\n'
    )
    suite = freeze_suite(source, tmp_path / "base", require_full_roles=False)
    ok = _obs("http", b"ok", status=200)
    denied = _obs("http", b"denied", status=403)
    paths = ("/state",)

    class _MixedSession(_Session):
        def __init__(self, responses, present_on_calls):
            super().__init__(*responses, after=paths)
            self._calls = 0
            self._present_on_calls = present_on_calls

        def check_markers(self, marker_paths):
            self._calls += 1
            if self._calls in self._present_on_calls:
                return _markers(marker_paths, present=marker_paths)
            return _markers(marker_paths)

    boot_idx = 0

    def _factory():
        nonlocal boot_idx
        boot_idx += 1
        if boot_idx % 2 == 1:
            return _MixedSession((ok, ok), present_on_calls={2})
        return _MixedSession((denied,), present_on_calls=set())

    baseline = _baseline(suite, _factory, paths=paths)
    assert baseline.usable, baseline.issues
    baseline.validate_policy()
    assert baseline.marker_backed_access_control_case_ids == ("protected",)
    assert baseline.reproduced_case_ids == ("protected",)

    # End-to-end candidate verification succeeds with strict non-marker denial on denied_variant,
    # while stale/unavailable/wrong/present markers or omitted default_marker_paths all fail closed.
    from repair_tool.firmware.v3_verifier import evaluate_check1_safety_and_state
    cand_sess = _MixedSession((denied, denied), present_on_calls=set())
    inv, _, safety, _ = ep_runner.collect_candidate_trials(baseline, cand_sess, default_marker_paths=paths)
    res = evaluate_check1_safety_and_state(inv, safety, vuln_class="access_control")
    assert res.passed, res.reasons

    class _FaultyMarkerSession(_Session):
        def __init__(self, mode):
            super().__init__(denied, denied, after=paths)
            self._calls = 0
            self._mode = mode

        def check_markers(self, marker_paths):
            self._calls += 1
            if self._calls == 3 and self._mode == "unavailable":
                return MarkerObservation(False, False, False, {})
            if self._calls == 4 and self._mode == "wrong":
                return _markers(("/else",))
            present = (self._calls == 3 and self._mode == "stale") or (self._calls == 4 and self._mode == "present")
            return _markers(marker_paths, present=marker_paths if present else ())

    for mode in ("stale", "unavailable", "wrong", "present"):
        inv_m, _, safety_m, _ = ep_runner.collect_candidate_trials(
            baseline, _FaultyMarkerSession(mode), default_marker_paths=paths)
        assert not evaluate_check1_safety_and_state(inv_m, safety_m, vuln_class="access_control").passed, mode

    if not explicit_marker:
        with pytest.raises(ValueError, match="Marker path provenance drift"):
            ep_runner.collect_candidate_trials(
                baseline, _MixedSession((denied, denied), present_on_calls=set()), default_marker_paths=())

    # A stale pre-existing marker on invalid_variant MUST still fail calibration.
    stale_idx = 0

    def _stale_factory():
        nonlocal stale_idx
        stale_idx += 1
        if stale_idx % 2 == 1:
            return _MixedSession((ok, ok), present_on_calls={2})
        return _MixedSession((denied,), present_on_calls={1})

    stale = ep_runner.calibrate_baseline(
        suite, session_factory=_stale_factory, baseline_sha256="a" * 64, vuln_class="access_control",
        require_persistent_nvram_check=False, default_marker_paths=paths, dest_dir=tmp_path / "stale")
    assert not stale.usable
    assert any("denied_variant:" in item and "clean pre/post" in item for item in stale.issues)

    # A policy-bearing valid Dev extension with markers MUST still fail calibration if no transition occurs.
    ext_source = tmp_path / "ext_cases.py"
    ext_source.write_text(
        source.read_text()
        + '@case("valid_sibling", marker_paths=("/state",), policy_observation_index=0)\n'
        + 'def extra_policy_valid(c):\n'
        + '    c.http("GET", "/protected")\n'
    )
    ext_suite = freeze_suite(ext_source, tmp_path / "ext", require_full_roles=False, extension_of=suite)
    ext_baseline = ep_runner.calibrate_appended_dev_cases(
        baseline, ext_suite, ("extra_policy_valid",),
        session_factory=lambda: _MixedSession((denied,), present_on_calls=set()),
        default_marker_paths=paths, dest_dir=tmp_path / "ext_base")
    assert not ext_baseline.usable
    assert any("extra_policy_valid:" in item and "absent-to-present" in item for item in ext_baseline.issues)


def test_failure_code_preserves_allowlisted_expectation_kinds():
    for reason, expected in (
        ("Unsatisfied status_in expectation", "unsatisfied_status_in"),
        ("Unsatisfied body_contains expectation", "unsatisfied_body_contains"),
        ("Unsatisfied body_regex expectation", "unsatisfied_body_regex"),
        ("Unsatisfied nvram_changed expectation", "unsatisfied_nvram_changed"),
        ("Unsatisfied policy_denied expectation", "unsatisfied_policy_denied"),
    ):
        run = replace(_run((_obs("http", status=200),), ()), postcondition_ok=False, reason=reason)
        assert ep_runner._failure_code(run) == expected
