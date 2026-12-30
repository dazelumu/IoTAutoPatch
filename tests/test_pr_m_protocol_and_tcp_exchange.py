"""Protocol-neutral readiness, liveness and loopback TCP exchanges."""
import base64
import hashlib
import json
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from repair_tool.firmware import cli_patch_pipeline, ep_runner, iotpatch_mcp
from repair_tool.firmware.runtime_observations import (
    HttpObservation, ProtocolObservation, ReadinessSpec, ServiceLivenessObservation,
    readiness_probe_healthy,
)
from repair_tool.firmware.runtimes import firmae_transport
from repair_tool.firmware.runtimes.firmae_live import FirmAELiveSession, _POSTFIX_DONE


def _http(scheme="http", body="ready", **changes):
    obs = HttpObservation("GET", "/status", 8080, 200, len(body.encode()), body, {},
                          "complete", True, False, 2.5, scheme)
    return replace(obs, **changes)


def _reply(protocol="tcp", body="ready now", **changes):
    return ProtocolObservation.from_http_observation(
        _http(protocol, body, http_status=None, **changes))


def test_readiness_round_trip():
    assert ReadinessSpec() == ReadinessSpec("http", 80, "/", "", (), 120.0)
    spec = ReadinessSpec.from_bytes(protocol="udp", port=65535, probe_bytes=b"\x00\xff",
                                    expect_substrings=("ready", "now"), timeout_seconds=0.2)
    restored = ReadinessSpec.from_dict(json.loads(json.dumps(spec.to_dict())))
    assert restored == spec
    assert restored.probe_bytes() == b"\x00\xff"
    with pytest.raises(FrozenInstanceError):
        restored.port = 123


@pytest.mark.parametrize("options", [
    {"protocol": "icmp"}, {"port": 0}, {"port": 65536}, {"port": True}, {"path": None},
    {"probe_bytes_b64": "**"}, {"probe_bytes_b64": b""}, {"expect_substrings": ("",)},
    {"expect_substrings": "ready"}, {"expect_substrings": (1,)}, {"timeout_seconds": 0},
    {"timeout_seconds": -1}, {"timeout_seconds": float("nan")},
    {"timeout_seconds": float("inf")}, {"timeout_seconds": True},
])
def test_invalid_readiness(options):
    with pytest.raises((TypeError, ValueError)):
        ReadinessSpec(**options)


@pytest.mark.parametrize("http", [True, False])
def test_legacy_liveness(http):
    legacy = dict(available=True, http_alive=http, process_alive=None,
                  serial_crash_signals=[], service_alive_after=http)
    live = ServiceLivenessObservation.from_dict(legacy)
    assert live.probe_protocol == "http" and live.probe_ok is None
    assert live.probe_healthy() is http
    explicit = replace(live, probe_ok=not http)
    assert explicit.probe_healthy() is not http
    assert ServiceLivenessObservation.from_dict(explicit.to_dict()) == explicit


def test_invalid_liveness():
    live = ServiceLivenessObservation(False, False, None, (), False)
    with pytest.raises(ValueError):
        replace(live, probe_ok=True)
    with pytest.raises(ValueError):
        replace(live, probe_protocol="other")
    with pytest.raises(TypeError):
        replace(live, probe_ok=1)


@pytest.fixture
def session(monkeypatch):
    guest = object.__new__(FirmAELiveSession)
    guest.images = None
    monkeypatch.setattr(guest, "deliver_http", Mock(side_effect=AssertionError("unexpected HTTP")))
    monkeypatch.setattr(guest, "deliver_protocol", Mock(side_effect=AssertionError("unexpected raw probe")))
    monkeypatch.setattr(guest, "serial_crash_signals", Mock(return_value=[]))
    return guest


@pytest.mark.parametrize("protocol", ["http", "https"])
def test_http_readiness_requires_every_substring(protocol):
    spec = ReadinessSpec(protocol, expect_substrings=("ready", "now"))
    ready = ProtocolObservation.from_http_observation(_http(protocol, "ready now"))
    partial = ProtocolObservation.from_http_observation(_http(protocol, "ready"))
    assert readiness_probe_healthy(spec, ready)
    assert not readiness_probe_healthy(spec, partial)
    assert readiness_probe_healthy(replace(spec, expect_substrings=()), partial)


@pytest.mark.parametrize("protocol", ["http", "https"])
def test_http_ready_and_alive(session, protocol):
    spec = ReadinessSpec(protocol, 8080, "/status", expect_substrings=("ready",))
    raw = b"ready\xff"
    ready = ProtocolObservation.from_http_observation(
        _http(protocol, raw.decode(errors="replace"), body_bytes=len(raw)), raw_bytes=raw)
    partial = replace(ready, receive="partial")
    failed = replace(ready, status_code=503)
    boot = ProtocolObservation.from_http_observation(_http(protocol, "boot"))
    session.deliver_protocol.side_effect = [partial, failed, boot, ready, ready]
    assert session.wait_for_ready(spec, poll_interval=0).raw_bytes() == raw
    session.deliver_protocol.assert_called_with(
        scheme=protocol, port=8080, method="GET", path="/status", timeout_seconds=5.0)
    live = session.check_service_alive(readiness=spec)
    assert live.probe_protocol == protocol
    assert live.http_alive and live.probe_ok and live.service_alive_after
    assert not readiness_probe_healthy(spec, _reply())
    for obs in (partial, failed):
        assert not readiness_probe_healthy(spec, obs)


def test_legacy_http_ready_identity_and_defaults(session):
    ready = _http()
    session.deliver_http.side_effect = [ready, ready]
    session.deliver_protocol.side_effect = [ProtocolObservation.from_http_observation(ready)]
    assert session.wait_for_http_ready() is ready
    assert session.wait_for_ready() == ProtocolObservation.from_http_observation(ready)
    session.deliver_protocol.assert_called_once_with(
        scheme="http", port=80, method="GET", path="/", timeout_seconds=5.0)
    live = session.check_service_alive(probe_path="/status", port=8080)
    assert live.probe_protocol == "http" and live.probe_ok and live.http_alive


@pytest.mark.parametrize("protocol", ["tcp", "udp"])
def test_raw_readiness_and_liveness(session, protocol):
    spec = ReadinessSpec.from_bytes(protocol=protocol, port=8080, probe_bytes=b"PING\x00",
                                    expect_substrings=("ready", "now"))
    ready = _reply(protocol)
    session.deliver_protocol.side_effect = [
        _reply(protocol, ""), _reply(protocol, "ready"), replace(ready, transport_ok=False),
        ready, ready, _reply(protocol, ""), ready,
    ]
    assert session.wait_for_ready(spec, poll_interval=0) is ready
    assert session.deliver_protocol.call_count == 4
    session.deliver_protocol.assert_called_with(scheme=protocol, port=8080, body=b"PING\x00",
                                                 timeout_seconds=5.0)
    live = session.check_service_alive(readiness=spec)
    assert live.probe_protocol == protocol and live.probe_ok and live.service_alive_after
    assert not live.http_alive
    quiet = session.check_service_alive(readiness=spec)
    assert not quiet.probe_healthy() and not quiet.service_alive_after
    session.serial_crash_signals.return_value = [{"signal_name": "SIGBUS"}]
    crashed = session.check_service_alive(readiness=spec, serial_offset=12)
    session.serial_crash_signals.assert_called_with(12)
    assert crashed.probe_healthy() and not crashed.service_alive_after


def test_check_alive_filters_unknown_keywords():
    expected = ServiceLivenessObservation(True, True, None, (), True)

    def legacy_check(*, serial_offset):
        assert serial_offset == 4
        return expected

    session = SimpleNamespace(check_service_alive=legacy_check)
    assert ep_runner._check_alive(session, 4, probe_path=None, port=None, process_name=None,
                                  liveness_readiness=ReadinessSpec()) is expected


def test_tcp_postfix_barrier_and_process_gate(session, monkeypatch):
    spec = ReadinessSpec(protocol="tcp", port=8080)
    session.images = SimpleNamespace(has_postfix_done=True)
    monkeypatch.setattr(session, "_peer", Mock())
    telemetry = Mock()
    monkeypatch.setattr(FirmAELiveSession, "telemetry", telemetry, raising=False)
    telemetry.check_markers.side_effect = [
        SimpleNamespace(available=False),
        SimpleNamespace(available=True, markers={_POSTFIX_DONE: {"present": True}}),
    ]

    def answer(**options):
        assert telemetry.check_markers.call_count == 2
        return _reply()

    session.deliver_protocol.side_effect = answer
    session.wait_for_ready(spec, poll_interval=0)
    telemetry.check_process_alive.return_value = False
    live = session.check_service_alive(readiness=spec, process_name="worker")
    assert live.probe_healthy() and not live.service_alive_after


def test_pipeline_and_smoke_use_same_readiness(tmp_path, monkeypatch):
    case = cli_patch_pipeline.PipelineCaseSpec(
        "readiness", "access_control", "/", "sample", "a" * 64, Mock(), "fixture", (), (),
        "fixture", enable_phase0b_qa=True, ready_protocol="udp", ready_port=8080,
        ready_probe_bytes=b"\xff\x00", ready_expect_substrings=("ready",), ready_timeout=42)
    spec = case.readiness_spec()
    assert spec == ReadinessSpec.from_bytes("udp", 8080, probe_bytes=b"\xff\x00",
                                             expect_substrings=("ready",), timeout_seconds=42)
    guest = Mock()
    cli_patch_pipeline._start_baseline(guest, case)
    assert guest.start.call_args.kwargs["readiness"] == spec
    assert cli_patch_pipeline._trial_options(case, None)["liveness_readiness"] == spec
    config = dict(firmae_config=dict(image_path="image", kernel_dir="kernel"),
                  target_rel=case.target_rel, ready_port=case.ready_port,
                  readiness_spec=spec.to_dict())
    monkeypatch.setattr(iotpatch_mcp, "FirmAECaseConfig", Mock())
    monkeypatch.setattr(iotpatch_mcp, "FirmAELiveSession", Mock(return_value=guest))
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"fixture")
    guest.replace_target_and_reboot.return_value = dict(
        live_verified=True, sha256=iotpatch_mcp.sha(candidate))
    guest.deliver_http.return_value = _http()
    guest.check_service_alive.return_value = ServiceLivenessObservation(
        True, False, None, (), True, "udp", True)
    iotpatch_mcp._smoke(json.loads(json.dumps(config)), candidate, [{}], tmp_path)
    assert guest.replace_target_and_reboot.call_args.kwargs["readiness"] == spec
    assert guest.check_service_alive.call_args.kwargs["readiness"] == spec


def test_tcp_baseline_signal_filter():
    live = ServiceLivenessObservation(True, False, True, ("SIGBUS",), False, "tcp", True)
    options = dict(vuln_class="access_control", baseline_normal_signals=("SIGBUS",))
    filtered = ep_runner.apply_baseline_liveness(live, **options)
    assert filtered.service_alive_after and not filtered.serial_crash_signals
    assert not filtered.http_alive and filtered.probe_healthy()
    for unhealthy in (replace(live, probe_ok=False), replace(live, process_alive=False)):
        assert ep_runner.apply_baseline_liveness(unhealthy, **options) == unhealthy


def test_calibrate_tcp_only(tmp_path, monkeypatch, session):
    readiness = ReadinessSpec(protocol="tcp", port=8080, expect_substrings=("ready",))
    session.deliver_protocol.side_effect = None
    session.deliver_protocol.return_value = _reply()
    cases = (ep_runner.CaseSpec("normal", "valid_typical"),
             ep_runner.CaseSpec("negative", "invalid_repro"))
    frozen = ep_runner.FrozenSuiteRecord(
        str(tmp_path / "suite.py"), "a" * 64,
        dict(cases=cases, inapplicable_roles={}, dev_case_ids=("normal", "negative"),
             holdout_case_ids=()), "test")
    def execution(_suite, spec, *_args, **_kwargs):
        expected = "ready" if spec.role == "valid_typical" else "denied"
        return ep_runner.CaseExecution((_reply(),), (ep_runner.Expectation("body_contains", expected, 0),))

    monkeypatch.setattr(ep_runner, "execute_case_isolated", execution)
    monkeypatch.setattr(session, "snapshot_nvram", lambda: ep_runner._UNAVAILABLE)
    monkeypatch.setattr(session, "serial_offset", lambda: 0)
    record = ep_runner.calibrate_baseline(
        frozen, session, baseline_sha256="b" * 64, vuln_class="access_control",
        require_persistent_nvram_check=False, dest_dir=tmp_path, liveness_readiness=readiness)
    assert record.usable, record.issues
    assert session.deliver_protocol.call_count == 4
    ep_runner.collect_candidate_trials(record, session, liveness_readiness=readiness)
    assert session.deliver_protocol.call_count == 6
    _, live = ep_runner.execute_single_case_reproduction(
        frozen, "normal", session, vuln_class="access_control", liveness_readiness=readiness)
    assert live.probe_healthy() and not live.http_alive
    session.deliver_http.side_effect = [_http()]
    _, legacy = ep_runner.execute_single_case_reproduction(
        frozen, "normal", session, vuln_class="access_control")
    assert legacy.http_alive


@pytest.fixture
def loopback(session, monkeypatch):
    monkeypatch.setattr(firmae_transport, "netns_prefix", lambda ns: [])
    monkeypatch.setattr(session, "_peer", lambda: ("test", "127.0.0.1"))
    return session


@contextmanager
def _server(handle):
    """Accept just one connection and propagate server thread assertions."""
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(3)

        def serve():
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(3)
                handle(conn)

        task = pool.submit(serve)
        yield listener.getsockname()[1]
        task.result()


def _expect_bytes(conn, expected):
    data = bytearray()
    while len(data) < len(expected):
        chunk = conn.recv(len(expected) - len(data))
        assert chunk, "Client closed the connection early"
        data.extend(chunk)
    assert data == expected


@pytest.mark.parametrize("coalesced", [False, True])
def test_tcp_multi_turn(loopback, coalesced):
    def serve(conn):
        if coalesced:
            conn.sendall(b"hello\r\nready>\xff")
        else:
            conn.sendall(b"hello\r")
            time.sleep(0.02)
            conn.sendall(b"\n")
        _expect_bytes(conn, "你好\n".encode())
        if not coalesced:
            conn.sendall(b"ready>\xff")
        _expect_bytes(conn, b"\x00\xfe")
        conn.sendall(b"done")
        time.sleep(0.02)
        conn.sendall(b"!")
        # The client must finish draining on idle without waiting for EOF.
        assert conn.recv(1) == b""

    steps = [{"op": "recv_until", "delim": "\r\n"},
             {"op": "send", "data": "你好\n"},
             {"op": "recv_until", "delim_b64": "Pg=="},
             {"op": "send", "data_b64": "AP4="},
             {"op": "recv_some", "idle_seconds": 0.15}]
    with _server(serve) as port:
        obs = loopback.deliver_tcp_exchange(port, steps, timeout_seconds=2)
    assert (obs.transport, obs.method, obs.target, obs.port, obs.status_code) == (
        "tcp", "TCP_EXCHANGE", "", port, None)
    assert obs.receive == "complete" and obs.transport_ok and not obs.timed_out
    assert obs.headers == {"X-Steps-Completed": "5", "X-Steps-Total": "5",
                           "X-Handshake-Status": "complete",
                           "X-Post-Send-Offset": str(len(b"hello\r\nready>"))}
    assert obs.raw_bytes() == b"hello\r\nready>\xffdone!"
    assert obs.response_text == "hello\r\nready>\ufffddone!"
    assert obs.duration_ms > 0


def test_tcp_buffered_step_limits(loopback):
    steps = [{"op": "recv_until", "delim": ":"}, {"op": "recv_some", "max_bytes": 2},
             {"op": "recv_until", "delim": "!", "max_bytes": 2}]
    with _server(lambda conn: conn.sendall(b"a:bcd!unused")) as port:
        obs = loopback.deliver_tcp_exchange(port, steps)
    assert obs.raw_bytes() == b"a:bcd!" and obs.receive == "complete"


@pytest.mark.parametrize("failure", ["eof", "timeout", "limit", "partial"])
def test_tcp_incomplete_handshake(loopback, failure):
    def serve(conn):
        _expect_bytes(conn, b"hello")
        if failure == "timeout":
            assert conn.recv(1) == b""
        elif failure in ("partial", "limit"):
            conn.sendall(b"abc")

    steps = [{"op": "send", "data": "hello"},
             {"op": "recv_until", "delim": "!", "timeout_seconds": 0.1,
              "max_bytes": 3 if failure == "limit" else 4},
             {"op": "send", "data": "next"}]
    with _server(serve) as port:
        obs = loopback.deliver_tcp_exchange(port, steps, timeout_seconds=2)
    if failure in ("eof", "partial"):
        assert obs.peer_closed
        assert obs.receive == ("eof_empty" if failure == "eof" else "delimiter_not_found")
        assert obs.headers["X-Handshake-Status"] == "complete"
    else:
        assert not obs.peer_closed
        assert obs.receive == "handshake_incomplete"
        assert obs.headers["X-Handshake-Status"] == "incomplete"
    assert obs.headers["X-Steps-Completed"] == "1"
    assert not obs.transport_ok and not obs.timed_out
    assert obs.raw_bytes() == (b"abc" if failure in ("partial", "limit") else b"")
    if failure == "timeout":
        assert obs.duration_ms < 1500


@pytest.mark.parametrize("reset", [False, True])
def test_tcp_post_send_disconnect(loopback, reset):
    def serve(conn):
        _expect_bytes(conn, b"hello")
        if reset:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

    with _server(serve) as port:
        obs = loopback.deliver_tcp_exchange(port, [{"op": "send", "data": "hello"},
                                                   {"op": "recv_some"}])
    assert obs.receive == ("reset" if reset else "eof_empty")
    assert obs.headers["X-Handshake-Status"] == "complete"
    assert obs.headers["X-Steps-Completed"] == "1"
    assert not obs.transport_ok and not obs.timed_out


@pytest.mark.parametrize("step", [{"op": "recv_some", "idle_seconds": 0.01},
                                  {"op": "recv_until", "delim": "!", "timeout_seconds": 4}])
def test_tcp_deadline(loopback, step):
    def serve(conn):
        conn.sendall(b"ready:")
        assert conn.recv(1) == b""

    with _server(serve) as port:
        obs = loopback.deliver_tcp_exchange(port, [{"op": "recv_until", "delim": ":"}, step],
                                            timeout_seconds=0.4)
    assert obs.receive == "timeout" and obs.timed_out and not obs.transport_ok
    assert obs.headers["X-Handshake-Status"] == "complete"
    assert obs.raw_bytes() == b"ready:"
    assert 300 <= obs.duration_ms < 1500


def test_tcp_first_byte_ignores_idle_timeout(loopback):
    def serve(conn):
        time.sleep(0.06)
        conn.sendall(b"late")

    with _server(serve) as port:
        obs = loopback.deliver_tcp_exchange(port, [{"op": "recv_some", "idle_seconds": 0.01}])
    assert obs.transport_ok and obs.raw_bytes() == b"late"


def test_tcp_total_cap(loopback):
    def serve(conn):
        # The delimiter is inside the final step's allowance but outside the total cap.
        conn.sendall(b"x" * 262144 + b"!")

    steps = [{"op": "recv_some", "max_bytes": 65535}] * 4 + [{"op": "recv_until", "delim": "!"}]
    with _server(serve) as port:
        obs = loopback.deliver_tcp_exchange(port, steps)
    assert obs.receive == "delimiter_not_found"
    assert obs.headers["X-Steps-Completed"] == "4"
    assert obs.raw_bytes() == b"x" * 262144


def test_tcp_max_steps_and_send_size(loopback):
    def serve(conn):
        _expect_bytes(conn, b"x" * 65536)
        conn.sendall(b"!" * 14 + b"y" * 4097)

    steps = ([{"op": "send", "data": "x" * 65536}]
             + [{"op": "recv_until", "delim": "!"}] * 14
             + [{"op": "recv_some"}])
    with _server(serve) as port:
        obs = loopback.deliver_tcp_exchange(port, steps)
    assert obs.transport_ok and obs.headers["X-Steps-Completed"] == "16"
    assert obs.raw_bytes() == b"!" * 14 + b"y" * 4096


@pytest.mark.parametrize("send", [False, True])
def test_tcp_connect_error(loopback, send):
    steps = [{"op": "send", "data": "test"}] if send else [{"op": "recv_some"}]
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        obs = loopback.deliver_tcp_exchange(unused.getsockname()[1], steps)
    assert obs.receive == "connect_error" and not obs.transport_ok
    assert obs.headers["X-Handshake-Status"] == ("incomplete" if send else "complete")
    assert obs.headers["X-Steps-Completed"] == "0"


@pytest.mark.parametrize("steps", [
    None, [], "send", [{}], [1], [{"op": "recv_some"}] * 17, [{"op": "other"}],
    [{"op": "send"}], [{"op": "send", "data": b"bytes"}], [{"op": "send", "data_b64": "*"}],
    [{"op": "send", "data": "a", "data_b64": "YQ=="}], [{"op": "send", "data": "é" * 32769}],
    [{"op": "send", "data_b64": base64.b64encode(b"x" * 65537).decode()}],
    [{"op": "send", "data": "a", "max_bytes": 1}], [{"op": "recv_until"}],
    [{"op": "recv_until", "delim": ""}], [{"op": "recv_until", "delim_b64": ""}],
    [{"op": "recv_until", "delim_b64": "??"}], [{"op": "recv_until", "delim": "!", "extra": 1}],
    [{"op": "recv_until", "delim": "!", "timeout_seconds": float("inf")}],
    [{"op": "recv_until", "delim": "!", "timeout_seconds": 0}],
    [{"op": "recv_until", "delim": "!", "max_bytes": 65537}],
    [{"op": "recv_some", "max_bytes": 65537}], [{"op": "recv_some", "max_bytes": True}],
    [{"op": "recv_some", "max_bytes": 0}], [{"op": "recv_some", "idle_seconds": 0.009}],
    [{"op": "recv_some", "idle_seconds": 5.01}], [{"op": "recv_some", "idle_seconds": float("nan")}],
    [{"op": "recv_some", "timeout_seconds": 1}],
])
def test_tcp_invalid_steps_before_spawn(monkeypatch, steps):
    monkeypatch.setattr(firmae_transport, "netns_prefix", lambda ns: pytest.fail("unexpected worker"))
    with pytest.raises(ValueError):
        firmae_transport.deliver_tcp_exchange_in_netns("test", "127.0.0.1", 80, steps)


@pytest.mark.parametrize("port, timeout", [
    (0, 1), (65536, 1), (True, 1), (80, 0), (80, True), (80, "1"), (80, float("nan")),
    (80, float("inf")), (80, -1),
])
def test_tcp_invalid_options_before_spawn(monkeypatch, port, timeout):
    monkeypatch.setattr(firmae_transport, "netns_prefix", lambda ns: pytest.fail("unexpected worker"))
    with pytest.raises(ValueError):
        firmae_transport.deliver_tcp_exchange_in_netns(
            "test", "127.0.0.1", port, [{"op": "recv_some"}], timeout_seconds=timeout)


@pytest.mark.parametrize("receive, expected", [
    ("handshake_incomplete", False), ("reset", True), ("eof_empty", True),
])
def test_tcp_reproduction_classification(receive, expected):
    obs = _reply(body="", method="TCP_EXCHANGE", receive=receive, transport_ok=False)
    live = ServiceLivenessObservation(True, False, True, (), True, "tcp", True)
    run = SimpleNamespace(execution=ep_runner.CaseExecution((obs,), ()), liveness=live)
    assert ep_runner._reproduced(run, "buffer_overflow") is expected


def test_tcp_exchange_rpc_contract():
    session = Mock()
    args = dict(port=1234, timeout=10)
    for invalid in (None, [], [{}] * 17, [1], ({},)):
        with pytest.raises(ValueError):
            ep_runner._exchange(session, "tcp_exchange", dict(args, steps=invalid), 1)
    session.deliver_tcp_exchange.assert_not_called()
    args["steps"] = [{"op": "recv_some"}]
    session.deliver_tcp_exchange.return_value = _reply()
    assert ep_runner._exchange(session, "tcp_exchange", args, 1) == _reply()
    session.deliver_tcp_exchange.assert_called_once_with(1234, args["steps"], timeout_seconds=1)
    for invalid in (_reply("udp"), _http("tcp")):
        session.deliver_tcp_exchange.return_value = invalid
        with pytest.raises(ValueError, match="observation"):
            ep_runner._exchange(session, "tcp_exchange", args, 1)


def test_tcp_exchange_isolated_case(tmp_path, loopback):
    def serve(conn):
        conn.sendall(b"ready:")
        _expect_bytes(conn, b"ping")
        conn.sendall(b"pong\x00")

    with _server(serve) as port:
        source = f"""
@case("valid_typical")
def normal(client):
    response = client.tcp_exchange({port}, [
        {{"op": "recv_until", "delim": ":"}},
        {{"op": "send", "data": "ping"}},
        {{"op": "recv_some"}},
    ], timeout=2)
    assert response.transport_ok and response.transport == "tcp"
    assert response.raw_bytes == b"ready:pong\\x00"
    assert response.headers["X-Steps-Completed"] == "3"
    client.expect_body_contains("pong")
"""
        path = tmp_path / "suite.py"
        path.write_bytes(source.encode())
        spec = ep_runner.CaseSpec("normal", "valid_typical")
        frozen = ep_runner.FrozenSuiteRecord(
            str(path), hashlib.sha256(source.encode()).hexdigest(),
            dict(cases=(spec,), inapplicable_roles={}, dev_case_ids=("normal",), holdout_case_ids=()),
            "test")
        result = ep_runner.execute_case_isolated(frozen, spec, loopback, case_timeout_seconds=5)
        assert not result.error, result.error
    assert len(result.observations) == 1
    assert result.final_observation.method == "TCP_EXCHANGE"
    assert result.final_observation.raw_bytes() == b"ready:pong\x00"
    assert result.expectations == (ep_runner.Expectation("body_contains", "pong", 0),)
