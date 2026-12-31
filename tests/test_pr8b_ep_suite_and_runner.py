"""Exercise static discovery, isolated case RPC and end-to-end PR-A adjudication."""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from repair_tool.firmware.ep_runner import (
    CalibratedBaselineRecord, Expectation, _regex_matches, calibrate_baseline, collect_candidate_trials,
    evaluate_non_vacuity, execute_case_isolated, filter_trials_by_ids, normalize_response_text,
    normalized_observation_digest,
)
from repair_tool.firmware.ep_suite import (
    CaseSpec, FrozenSuiteRecord, case, discover_suite_file, discover_suite_source,
    freeze_suite, split_dev_holdout, validate_inventory,
)
from repair_tool.firmware.runtime_observations import (
    HttpObservation, MarkerObservation, NvramEntry, NvramSnapshot, ProtocolObservation,
    ServiceLivenessObservation, Transport,
)
from repair_tool.firmware.runtimes.firmae_live import FirmAELiveSession
from repair_tool.firmware.v3_verifier import (
    evaluate_check1_safety_and_state, evaluate_check2_functional_equivalence,
)

_IMPORT = "from repair_tool.firmware.ep_suite import case, TargetClient\n"
_INVALID = """
@case("invalid_repro")
def rejection(client):
    client.http("GET", "/restricted")
    client.expect_policy_denied()
"""
_VALID = """
@case(role="valid_typical", case_id="normal")
def business(client: TargetClient):
    client.http("GET", "/normal")
    client.expect_body_regex("business|ok")
"""
_BOUNDARY = """
@case("valid_boundary", holdout=True, expected_status_codes=[200])
def edge(client):
    client.http("GET", "/edge")
    client.expect_body_contains("ok")
"""
_WRITES = """
@case("valid_typical")
def write(client):
    client.http("POST", "/save")
    client.expect_nvram_changed("lan_ip")
"""
_EXCEPTIONS = """
INAPPLICABLE_ROLES: dict[str, str] = {
    "valid_boundary": "Categorical policy",
    "valid_sibling": "Single operation",
    "invalid_variant": "Single denial rule",
}
"""
_SHA = "a" * 64
_EMPTY = NvramSnapshot(True, True, "ext4", "persistent_disk", False, {}, {})
_LIVE = ServiceLivenessObservation(True, True, True, (), True)


def _freeze(directory: Path, valid: str = _VALID, invalid: str = _INVALID) -> FrozenSuiteRecord:
    directory.mkdir(exist_ok=True)
    source = directory / "cases.py"
    source.write_text(_IMPORT + invalid + valid, encoding="utf-8")
    return freeze_suite(source, directory / "frozen", require_full_roles=False)


def test_static_discovery_and_immutable_freeze(tmp_path: Path) -> None:
    """Discovery leaves top-level code inert and freezes the exact original bytes."""
    data = (_IMPORT + "raise RuntimeError()\n" + _VALID + _INVALID + _EXCEPTIONS).replace("\n", "\r\n")
    path = tmp_path / "suite.py"
    path.write_bytes(data.encode())
    inventory = discover_suite_file(path)
    assert inventory == discover_suite_source(data)
    assert inventory.dev_case_ids == ("normal", "rejection")
    assert validate_inventory(inventory) == (True, ())
    frozen = freeze_suite(path, tmp_path)
    assert frozen.suite_sha256 == hashlib.sha256(data.encode()).hexdigest()
    assert Path(frozen.suite_path).read_bytes() == data.encode()
    assert not Path(frozen.suite_path).stat().st_mode & 0o222
    manifest = json.loads((tmp_path / "frozen_suite.json").read_text())
    assert FrozenSuiteRecord.from_dict(manifest) == frozen
    with pytest.raises(FileExistsError):
        freeze_suite(path, tmp_path)
    Path(frozen.suite_path).chmod(0o600)
    Path(frozen.suite_path).write_text("raise RuntimeError()")
    with pytest.raises(ValueError, match="digest"):
        execute_case_isolated(frozen, inventory.cases[0], object())


def test_inventory_coverage_and_decorator() -> None:
    """Only optional roles with explicit nonblank reasons can be waived."""
    @case("valid_typical")
    def example(client: object) -> None:
        assert client

    assert getattr(example, "__ep_case_spec__") == CaseSpec("example", "valid_typical")
    inv = discover_suite_source(_VALID + _INVALID)
    assert not validate_inventory(inv)[0]
    assert validate_inventory(inv, require_full_roles=False)[0]
    for role in ("valid_typical", "invalid_repro", "other"):
        bad = replace(inv, inapplicable_roles={role: "no"})
        assert not validate_inventory(bad, require_full_roles=False)[0]
    for partial in (_VALID, _INVALID):
        assert not validate_inventory(discover_suite_source(partial), require_full_roles=False)[0]
    assert not validate_inventory(discover_suite_source(
        _VALID + _INVALID + _EXCEPTIONS.replace("Categorical policy", "  ")))[0]


@pytest.mark.parametrize("source", [
    "def f(", _VALID + _VALID.replace("business", "another"),
    _VALID.replace("valid_typical", "unknown"), _VALID.replace('"normal"', "compute()"),
    _VALID.replace('case_id="normal"', "unknown=True"), _VALID.split("    client.http")[0] + "    pass",
    'def nested():\n    @case("valid_typical")\n    def f(c): return True',
    '@case("valid_typical")\nasync def f(c): return True',
    _VALID + "INAPPLICABLE_ROLES = dict()",
    _VALID.replace('case_id="normal"', 'holdout=True'),
    _INVALID.replace('"invalid_repro"', '"invalid_repro", holdout=True'),
])
def test_invalid_source(source: str) -> None:
    """Reject ambiguous, dynamic or non-executable declarations before launch."""
    with pytest.raises(ValueError):
        discover_suite_source(source)


def test_deterministic_partition() -> None:
    """Select secondary cases or repeated primary examples unless explicitly split."""
    a, b = CaseSpec("a", "valid_typical"), CaseSpec("b", "invalid_repro")
    c, d, e = CaseSpec("c", "valid_boundary"), CaseSpec("d", "invalid_variant"), CaseSpec("e", "valid_sibling")
    assert split_dev_holdout([c, a, b, d, e]) == (("a", "b"), ("c", "d", "e"))
    assert split_dev_holdout([a, b, replace(a, case_id="c"), replace(b, case_id="d")]) == (
        ("a", "b"), ("c", "d"))
    assert split_dev_holdout([a, b, replace(c, holdout=True), d]) == (("a", "b", "d"), ("c",))


def _obs(data: bytes = b"ok", status: int = 200, scheme: Transport = "http",
         **headers: str) -> ProtocolObservation:
    legacy = HttpObservation("GET", "/", 80, None if scheme in ("udp", "tcp") else status,
                             len(data), data.decode(errors="replace"), headers, "complete",
                             True, False, 1.0, scheme)
    return ProtocolObservation.from_http_observation(legacy, raw_bytes=data)


class _Session:
    host = "guest"

    def __init__(self, *, deny: bool = False, digest: str = "b", edge: bytes = b"ok",
                 replies: tuple[bytes, ...] = (b"business",)) -> None:
        self.deny = deny
        self.digest = digest
        self.edge = edge
        self.replies = replies
        self.count = 0
        self.state = _EMPTY
        self.events: list[str] = []

    def reset(self) -> None:
        self.state = _EMPTY
        self.events.append("reset")

    def snapshot_nvram(self) -> NvramSnapshot:
        return self.state

    def check_service_alive(self, *, serial_offset: int) -> ServiceLivenessObservation:
        return _LIVE

    def deliver_protocol(self, *, scheme: Transport, path: str, **kwargs: Any) -> ProtocolObservation:
        self.events.append(path or scheme)
        if scheme in ("udp", "tcp"):
            return _obs(kwargs["body"], scheme=scheme)
        if path == "/restricted":
            return _obs(status=403 if self.deny else 200)
        if path == "/save":
            self.state = replace(_EMPTY, keys={"lan_ip": NvramEntry(1, "sha256", self.digest * 64)})
            return _obs()
        if path == "/edge":
            return _obs(self.edge)
        if path == "/normal":
            reply = self.replies[self.count % len(self.replies)]
            self.count += 1
            return _obs(reply)
        if path == "/fail":
            return _obs(status=500)
        if path == "/closed":
            return replace(_obs(b""), status_code=None, transport_ok=False, receive="eof_empty")
        raise AssertionError(path)


def test_multistep_cookie_csrf_and_legacy_fallback(tmp_path: Path) -> None:
    """Check case-local cookies, raw responses, explicit headers and the HTTP fallback."""
    frozen = _freeze(tmp_path, """
@case("valid_typical")
def flow(c):
    import json, sys
    assert sys.flags.isolated and c.host == "guest"
    print("suite output")
    response = c.http("GET", "/form")
    assert response.headers["X-Field"] == "csrf"
    c.cookies.clear()
    assert c.cookies == {"sid": "abc"}
    c.http("POST", "/submit", body=json.loads(response.text)["csrf"])
    c.http("GET", "/override", headers={"cookie": "manual"})
    c.http("GET", "/skip", save_cookies=False)
    c.expect_status_in([200, 204])
    c.expect_body_contains("saved")
    c.expect_body_regex("^saved$")
""")
    calls: list[dict[str, Any]] = []

    class Legacy:
        def deliver_http(self, method: str, path: str, **kw: Any) -> HttpObservation:
            calls.append(kw)
            if path == "/form":
                return _obs(b'{"csrf":"token123"}', **{
                    "set-cookie": "sid=abc; Path=/; HttpOnly", "X-Field": "csrf"}).to_http_observation()
            return _obs(b"saved").to_http_observation()

    result = execute_case_isolated(frozen, frozen.inventory.cases[1], Legacy(), host="guest")
    assert not result.error and len(result.observations) == 4
    assert calls[1]["body"] == "token123" and calls[1]["headers"] == {"Cookie": "sid=abc"}
    assert calls[2]["headers"] == {"cookie": "manual"} and not calls[3]["headers"]
    assert len(result.expectations) == 3
    assert evaluate_non_vacuity(result.observations, None, result.expectations) == (True, "")


def test_raw_exchange_and_digest(tmp_path: Path) -> None:
    """Preserve non-UTF8 responses and distinguish binary data with identical decoded views."""
    frozen = _freeze(tmp_path, r"""
@case("valid_typical")
def raw(c):
    assert c.udp(1234, b"\xff\x00").raw_bytes == b"\xff\x00"
    assert c.tcp(4321, b"\xfe\x00").raw_bytes == b"\xfe\x00"
""")
    result = execute_case_isolated(frozen, frozen.inventory.cases[1], _Session())
    assert not result.error
    a, b = result.observations
    assert a.transport == "udp" and b.transport == "tcp"
    assert a.raw_bytes() == b"\xff\x00" and b.raw_bytes() == b"\xfe\x00"
    assert normalized_observation_digest(a) != normalized_observation_digest(replace(b, transport="udp"))


def test_live_transport_delegation() -> None:
    """Forward requests to the session's fixed peer with transport-specific defaults."""
    session = object.__new__(FirmAELiveSession)
    with patch.object(session, "_peer", return_value=("ns", "peer")), patch(
            "repair_tool.firmware.runtimes.firmae_live.deliver_tcp_in_netns") as tcp, patch(
            "repair_tool.firmware.runtimes.firmae_live.deliver_protocol_in_netns") as protocol:
        session.deliver_tcp(1234, b"data")
        tcp.assert_called_once_with("ns", "peer", 1234, b"data", timeout_seconds=5.0)
        session.deliver_protocol(scheme="https", port=443, method="GET", path="/")
        protocol.assert_called_once_with("ns", "peer", scheme="https", port=443, method="GET",
                                         path="/", headers=None, body=None, timeout_seconds=10.0)


@pytest.mark.parametrize("statement", ['return {"passed": True}', "assert True"])
def test_worker_cannot_claim_success(tmp_path: Path, statement: str) -> None:
    """A test return or assertion contributes no controller evidence."""
    frozen = _freeze(tmp_path, _VALID.replace("/normal", "/fail") + "    " + statement + "\n")
    trace = execute_case_isolated(frozen, frozen.inventory.cases[1], _Session())
    assert not trace.error and len(trace.observations) == 1
    assert not evaluate_non_vacuity(trace.observations, None, trace.expectations)[0]
    assert not evaluate_non_vacuity((), None, ())[0]


@pytest.mark.parametrize("statement, expired", [("while True: pass", True), ("raise RuntimeError", False)])
def test_worker_failure(tmp_path: Path, statement: str, expired: bool) -> None:
    """A crash or timeout after a successful request still invalidates the execution."""
    frozen = _freeze(tmp_path, _VALID + "    " + statement + "\n")
    start = time.monotonic()
    result = execute_case_isolated(frozen, frozen.inventory.cases[1], _Session(), case_timeout_seconds=0.5)
    assert result.error and result.timed_out == expired
    assert time.monotonic() - start < 3


@pytest.mark.parametrize("value", [
    "Tue, 10 Jan 2023 18:00:00 GMT", "2023-01-10T18:00:00.123Z", "timestamp=1673373600",
    'csrf_token="xyz0"', '{"session_id":"xyz0"}', "nonce=xyz0&mode=abc", "sid=abc0",
    '<input type="hidden" value="xyz0" name="csrf_token">',
])
def test_curated_normalization(value: str) -> None:
    """Match only the volatile value while retaining adjacent business data."""
    assert normalize_response_text(value) == normalize_response_text(value.replace("0", "1"))
    for field in ("value", "order_id", "item_token", "count"):
        text = f'{{"{field}": 1234567890}}'
        assert normalize_response_text(text) == text


@pytest.mark.parametrize("key", ["sessionKey", "session_key", "session-key"])
def test_json_challenge_and_session_key(key: str) -> None:
    """Only exact metadata names qualify, even when business values look identical."""
    uuid = "abc12345-1234-4567-89ab-123456789abc"
    business = f'"order_id":"{uuid}", "challengeCount":3, "item_sessionKey":"abc123"'
    text = f'{{"challenge":"{uuid}", "{key}":"abc123", {business}}}'
    assert normalize_response_text(text) == f'{{"challenge":"<token>", "{key}":"<token>", {business}}}'


@pytest.mark.parametrize("target", [
    "/cgi-bin/get/New_GUI/get_sessionKey.asp", "/csrf", "/nonce", "/TOKEN", "/session_id",
])
def test_bare_token_endpoint_digest(target: str) -> None:
    """Ignore rotating bare keys and surrounding whitespace on successful token requests."""
    for scheme in ("http", "https"):
        a = replace(_obs(b"1974567633", scheme=scheme), target=target)
        b = replace(_obs(b" 0987654321\n", scheme=scheme), target=target)
        assert normalized_observation_digest(a) == normalized_observation_digest(b)


@pytest.mark.parametrize("target, status, body", [
    ("/settings", 200, b"<html>Order 1234</html>"),
    ("/settings", 200, b"1234"),
    ("/settings?token=abc", 200, b"1234"),
    ("/tokenize", 200, b"1234"),
    ("/mytoken", 200, b"1234"),
    ("/token", 403, b"1234"),
    ("/token", 200, b"<html>1234</html>"),
    ("/token", 200, b'{"order":1234}'),
    ("/token", 200, b"Order 1234"),
])
def test_digest_retains_business_and_error_bodies(target: str, status: int, body: bytes) -> None:
    a = replace(_obs(body, status), target=target)
    b = replace(_obs(body.replace(b"1234", b"5678"), status), target=target)
    assert normalized_observation_digest(a) != normalized_observation_digest(b)


def test_curated_html_query_id() -> None:
    """Mask complete hex IDs in quoted HTML URLs while preserving business fields."""
    form = '<form method="POST" action="handler.cgi?id=5c36181f">'
    expected = '<form method="POST" action="handler.cgi?id=<token>">'
    assert normalize_response_text(form) == expected
    assert normalize_response_text(form.replace("5c36181f", "1fd978af")) == expected
    assert normalize_response_text('<a href="/page?a=1&id=deadbeef">') == '<a href="/page?a=1&id=<token>">'
    for text in ('{"id": "5c36181f"}', '{"order_id": 1234567890}', '{"value": 42}',
                 '/page?id=deadbeef', '<a data-href="/page?id=deadbeef">', '<a href="/page?id=deadbeef-x">'):
        assert normalize_response_text(text) == text


def test_diagnostic_values_only() -> None:
    """Keep units, prefixes and unrelated numeric fields intact."""
    assert normalize_response_text("time=0.281 ms time < 1 ms time=12us") == (
        "time=<rtt> ms time < <rtt> ms time=<rtt>us")
    assert normalize_response_text("min/avg/max = 0.210/0.250/0.290 ms") == "min/avg/max = <rtt_stats> ms"
    assert normalize_response_text("uptime: 0 days 00:02:15 uptime=12345") == (
        "uptime: <uptime> uptime=<uptime>")
    business = 'runtime=12ms start_time=5 ms time=42 billable-uptime=45 {"value": 42}'
    assert normalize_response_text(business) == business


@pytest.mark.parametrize("pattern, text, expected", [
    ("^$", "", True),
    (r"\A\Z", "", True),
    ("^$", "x", False),
    (".*", "", False),
    ("^.*$", "", False),
    (r"(?s)\A(?!.*uid=).*", "", False),
    (r"saved \d+", "OK: saved 42 settings", True),
    (r"(?=saved)", "saved", False),
])
def test_regex_matches(pattern: str, text: str, expected: bool) -> None:
    assert _regex_matches(pattern, text) is expected


def test_expectation_binding_and_legacy_fallback() -> None:
    """An earlier assertion cannot excuse a later auth wall or match the wrong response."""
    legacy = Expectation.from_dict({"kind": "status_in", "value": [302]})
    assert legacy.observation_index is None
    steps = [_obs(b"Welcome"), _obs(b"redirect", 302, Location="/login"), _obs(b"Done")]
    first = Expectation("body_contains", "Welcome", 0)
    assert evaluate_non_vacuity(steps, None, [first, replace(legacy, observation_index=1)]) == (
        False, "Response matched generic auth-wall or error fallback without business postcondition")
    assert not evaluate_non_vacuity(steps, None, [replace(first, value="Done")])[0]
    assert evaluate_non_vacuity(steps, None, [Expectation("body_regex", "^Welcome$", 0),
                                               replace(legacy, value=(200,))])[0]
    assert evaluate_non_vacuity(steps, None, [Expectation("body_contains", "Done")])[0]
    for index in (-1, len(steps)):
        assert not evaluate_non_vacuity(steps, None, [Expectation("body_contains", "Done", index)])[0]
    # A later authenticated admin-password settings page with its own passing body assertion
    # is not a status-only auth wall.
    admin_steps = [
        _obs(b"ConfigSystemAdmin applied"),
        _obs(b'<form action="/setSystemAdmin"><input type="password" name="NewPassword">ConfigSystemAdmin</form>'),
    ]
    assert evaluate_non_vacuity(
        admin_steps, None,
        [
            Expectation("status_in", (200,), 0),
            Expectation("body_contains", "ConfigSystemAdmin", 0),
            Expectation("status_in", (200,), 1),
            Expectation("body_contains", "ConfigSystemAdmin", 1),
        ],
    ) == (True, "")
    # Without a body assertion on the later password page, it is still rejected as status-only auth-wall.
    assert evaluate_non_vacuity(
        admin_steps, None,
        [
            Expectation("status_in", (200,), 0),
            Expectation("body_contains", "ConfigSystemAdmin", 0),
            Expectation("status_in", (200,), 1),
        ],
    ) == (False, "Response matched generic auth-wall or error fallback without business postcondition")


def test_action_before_logout(tmp_path: Path) -> None:
    """Compare the asserted action while retaining login and cleanup in calibration evidence."""
    frozen = _freeze(tmp_path, """
@case("valid_typical", expected_status_codes=[200])
def flow(client):
    client.http("POST", "/login")
    client.http("POST", "/apply")
    client.expect_status_in([200])
    client.expect_body_regex("^Saved$")
    client.http("GET", "/logout")
""")

    class Guest(_Session):
        def deliver_protocol(self, *, scheme: Transport, path: str, **kwargs: Any) -> ProtocolObservation:
            if path == "/login":
                return _obs(b"Login", **{"Set-Cookie": "sid=abc"})
            if path == "/apply":
                assert kwargs["headers"]["Cookie"] == "sid=abc"
                return _obs(self.replies[0])
            if path == "/logout":
                return _obs(b"", 302, Location="/login")
            return super().deliver_protocol(scheme=scheme, path=path, **kwargs)

    baseline = calibrate_baseline(frozen, Guest(replies=(b"Saved",)), baseline_sha256=_SHA,
                                  vuln_class="access_control")
    assert baseline.usable, baseline.issues
    case = baseline.valid_baselines["flow"]
    assert [e.observation_index for e in case.expectations] == [1, 1]
    assert case.observation == _obs(b"Saved")
    assert len(case.normalized_digests) == 3
    assert case.normalized_digest == case.normalized_digests[1]
    assert case.normalized_digest == normalized_observation_digest(_obs(b"Saved"))
    for body in (b"Saved", b"Saved incorrectly", b"Failed"):
        inv, normal, safety, _ = collect_candidate_trials(baseline, Guest(deny=True, replies=(body,)))
        trial, = normal
        assert trial.patched_http.body_text == body.decode() and trial.patched_http.http_status == 200
        assert trial.candidate_postcondition_ok == (body == b"Saved")
        assert evaluate_check2_functional_equivalence(inv, normal).passed == (body == b"Saved")
        assert evaluate_check1_safety_and_state(inv, safety, vuln_class="access_control").passed


def test_replay_legacy_baseline(tmp_path: Path) -> None:
    """Legacy final-response assertions still match newly indexed candidate assertions."""
    frozen = _freeze(tmp_path, _VALID + '    client.expect_status_in([200])\n')
    saved = calibrate_baseline(frozen, _Session(), baseline_sha256=_SHA,
                               vuln_class="access_control").to_dict()
    record = saved["valid_baselines"]["normal"]
    del record["expectations"][0]["observation_index"]
    for run in record["runs"]:
        del run["marker_before"], run["execution"]["expectations"][0]["observation_index"]
    baseline = CalibratedBaselineRecord.from_dict(saved)
    inv, normal, _, _ = collect_candidate_trials(baseline, _Session(deny=True))
    assert evaluate_check2_functional_equivalence(inv, normal).passed


@pytest.mark.parametrize("reply", [
    _obs(status=401), _obs(status=403), _obs(status=404), _obs(status=302, Location="/login"),
    _obs(b"<INPUT name='pwd' type = 'password'>"),
])
def test_auth_wall_requires_business_evidence(reply: ProtocolObservation) -> None:
    """A matching status alone cannot establish business behavior."""
    status = Expectation("status_in", (reply.status_code or 200,))
    assert evaluate_non_vacuity([reply], None, [status]) == (
        False, "Response matched generic auth-wall or error fallback without business postcondition")
    assert not evaluate_non_vacuity([reply], None, [Expectation("nvram_changed", "lan_ip")])[0]
    assert not evaluate_non_vacuity([reply], None, [Expectation("body_contains", "absent")])[0]
    assert not evaluate_non_vacuity([reply], None, [Expectation("body_regex", "^absent")])[0]
    assert not evaluate_non_vacuity([reply], None, [Expectation("status_in", (201,))])[0]


@pytest.mark.parametrize("replies, usable, postcondition", [
    ((b"2025-05-01T10:00:01Z csrf_token=alpha", b"2025-05-02T10:00:02Z csrf_token=beta"), True, True),
    ((b"time=0.281 ms min/avg/max/mdev = 0.21/0.25/0.29/0.04 ms uptime: 0 days 00:02:15",
      b"time=1.2 ms min/avg/max/mdev = 1.0/1.2/1.5/0.1 ms uptime: 2 days 10:15:42"), True, True),
    ((b'{"value": 42}', b'{"value": 43}'), True, True),
    ((b'<input type="password">',), False, False),
])
def test_two_pass_calibration(tmp_path: Path, replies: tuple[bytes, ...],
                              usable: bool, postcondition: bool) -> None:
    """Allow dynamic replies only when both runs satisfy the business contract."""
    frozen = _freeze(tmp_path, _VALID.replace("business|ok", "csrf_token=|uptime:|value"))
    baseline = calibrate_baseline(frozen, _Session(replies=replies), baseline_sha256=_SHA,
                                  vuln_class="access_control", reset_state_fn=_Session.reset)
    valid = baseline.valid_baselines["normal"]
    assert baseline.usable == valid.stable == usable
    assert valid.postcondition_ok == postcondition
    assert baseline.reproduced_case_ids == ("rejection",)
    path = Path(frozen.suite_path).with_name("baseline_evidence.json")
    assert CalibratedBaselineRecord.from_dict(json.loads(path.read_text())) == baseline
    if not usable:
        with pytest.raises(ValueError, match="unusable"):
            collect_candidate_trials(baseline, _Session())


@pytest.mark.parametrize("kind, signal, http, process, healthy", [
    ("access_control", "SIGSEGV", True, True, True),
    ("access_control", "SIGSEGV", True, None, True),
    ("access_control", "Kernel panic", True, True, False),
    ("access_control", "Unhandled kernel", True, True, False),
    ("access_control", "do_page_fault", True, True, False),
    ("access_control", "SIGSEGV", False, True, False),
    ("access_control", "SIGSEGV", True, False, False),
    ("buffer_overflow", "SIGSEGV", True, True, False),
])
def test_calibration_liveness(tmp_path: Path, kind: str, signal: str, http: bool,
                              process: bool | None, healthy: bool) -> None:
    """Only discount user-space signals backed by healthy independent probes."""
    class Guest(_Session):
        def check_service_alive(self, *, serial_offset: int) -> ServiceLivenessObservation:
            return ServiceLivenessObservation(True, http, process, (signal,), False)

    baseline = calibrate_baseline(_freeze(tmp_path), Guest(), baseline_sha256=_SHA, vuln_class=kind)
    assert baseline.usable == healthy
    if healthy:
        assert baseline.baseline_normal_serial_signals == (signal,)
        _, normal, _, _ = collect_candidate_trials(baseline, Guest(deny=True))
        assert normal[0].liveness.service_alive_after and not normal[0].liveness.serial_crash_signals
    else:
        assert "normal: Service unhealthy" in baseline.issues


def test_state_equivalence_policy_and_holdout(tmp_path: Path) -> None:
    """Check both PR-A verdicts, state semantics, clean ordering and independent holdout."""
    frozen = _freeze(tmp_path, _WRITES + _BOUNDARY)
    base = _Session()
    baseline = calibrate_baseline(frozen, base, baseline_sha256=_SHA, vuln_class="access_control",
                                  reset_state_fn=_Session.reset)
    expected = ["/save", "reset", "/edge", "reset", "/restricted"]
    assert base.events == expected + ["reset"] + expected
    assert baseline.usable and baseline.reproduced_case_ids == ("rejection",)
    assert baseline.valid_baselines["write"].runs[0].delta.has_changes

    for candidate, safety_tag, normal_tag in (
        (_Session(deny=True), None, None),
        (_Session(deny=True, digest="c"), None, "FAIL_FUNCTIONAL"),
        (_Session(deny=True, edge=b"no"), None, "FAIL_FUNCTIONAL"),
        (_Session(), "FAIL_SAFETY", None),
    ):
        inv, normal, safety, details = collect_candidate_trials(baseline, candidate, reset_state_fn=_Session.reset)
        assert candidate.events == expected and tuple(details) == ("write", "edge", "rejection")
        assert safety[0].expected_policy_denied and safety[0].policy_satisfied == candidate.deny
        assert evaluate_check1_safety_and_state(inv, safety, vuln_class="access_control").fail_tag == safety_tag
        assert evaluate_check2_functional_equivalence(inv, normal).fail_tag == normal_tag
        if candidate.edge == b"no":
            dev, safe, valid = filter_trials_by_ids(inv, safety, normal, frozen.inventory.dev_case_ids)
            assert dev.normal_case_ids == ("write",)
            assert evaluate_check1_safety_and_state(dev, safe, vuln_class="access_control").passed
            assert evaluate_check2_functional_equivalence(dev, valid).passed


def test_factory_detects_state_instability(tmp_path: Path) -> None:
    """Compare resulting entry digests even when each run writes the same key."""
    sessions = iter([_Session(digest="b"), _Session(digest="c")])
    baseline = calibrate_baseline(_freeze(tmp_path, _WRITES), session_factory=lambda: next(sessions),
                                  baseline_sha256=_SHA, vuln_class="access_control")
    assert not baseline.usable and not baseline.valid_baselines["write"].stable
    assert any("digest" in issue for issue in baseline.issues)


@pytest.mark.parametrize("kind", ["buffer_overflow", "command_injection", "unrestricted_command"])
def test_exact_reproduction_ids(tmp_path: Path, kind: str) -> None:
    """Keep the Dev reproduction and its markers isolated from held-out variants."""
    class Markers(_Session):
        def check_markers(self, paths: tuple[str, ...]) -> MarkerObservation:
            present = "/closed" in self.events
            return MarkerObservation(True, True, present, {paths[0]: {"present": present, "size": None}})

    invalid = """
@case("invalid_variant", marker_paths=("flag",), response_marker_substrings=("missing",))
def variant(c):
    c.http("GET", "/edge")
@case("invalid_repro", marker_paths=("flag",))
def repro(c):
    c.http("GET", "/closed")
@case("invalid_variant", marker_paths=("flag",), response_marker_substrings=("ok",))
def response(c):
    c.http("GET", "/restricted")
"""
    sessions = [Markers() for _ in range(4)]
    guests = iter(sessions)
    baseline = calibrate_baseline(_freeze(tmp_path, invalid=invalid), session_factory=lambda: next(guests),
                                  baseline_sha256=_SHA, vuln_class=kind)
    assert [s.events for s in sessions] == [["/normal", "/closed"], ["/edge", "/restricted"]] * 2
    expected = ("repro",) if kind == "buffer_overflow" else ("repro", "response")
    assert baseline.usable and baseline.reproduced_case_ids == expected


@pytest.mark.parametrize("target, assertions, usable", [
    ("/v3_ci_017.htm", 'c.expect_status_in([200])\n    c.expect_body_contains("FP017CI")', False),
    ("/dir/v3_ci_017.htm?read=1", "c.expect_status_in([200])", False),
    ("/default.htm", 'c.expect_body_regex("FP017CI")', False),
    ("/v3_ci_017.htm", "c.expect_status_in([404])", True),
    ("/Home_Demo.html", "c.expect_status_in([200])", True),
    ("/js/comm.js?name=/v3_ci_017.htm", "c.expect_status_in([200])", True),
    ("/old_v3_ci_017.htm", "c.expect_status_in([200])", True),
])
def test_invalid_marker_expectations(tmp_path: Path, target: str, assertions: str, usable: bool) -> None:
    """Check the asserted exchange even when the case ends with a separate health probe."""
    class Guest(_Session):
        def check_markers(self, paths: tuple[str, ...]) -> MarkerObservation:
            present = "/restricted" in self.events
            return MarkerObservation(True, True, present,
                                     {p: {"present": present, "size": None} for p in paths})

        def deliver_protocol(self, *, scheme: Transport, path: str, **kwargs: Any) -> ProtocolObservation:
            if path == target:
                return replace(_obs(b"FP017CI"), target=path)
            return super().deliver_protocol(scheme=scheme, path=path, **kwargs)

    invalid = f"""
@case("invalid_repro", marker_paths=("/www/v3_ci_017.htm",))
def repro(c):
    c.http("GET", "/restricted")
    c.http("GET", {target!r})
    {assertions}
    c.http("GET", "/edge")
"""
    baseline = calibrate_baseline(_freeze(tmp_path, invalid=invalid), session_factory=Guest,
                                  baseline_sha256=_SHA, vuln_class="command_injection",
                                  default_marker_paths=("/htdocs/default.htm",))
    assert baseline.reproduced_case_ids == ("repro",)
    assert baseline.usable is usable
    issue = ("repro: invalid-case expectation asserts exploit marker presence on baseline; "
             "expectations in invalid cases are enforced post-repair")
    assert baseline.issues == (() if usable else (issue,))


def test_legacy_udp_and_tcp(tmp_path: Path) -> None:
    """Dispatch byte payloads through legacy methods when no unified adapter exists."""
    class Legacy:
        def deliver_udp(self, port: int, payload: bytes, *, timeout_seconds: float) -> HttpObservation:
            assert (port, payload, timeout_seconds) == (9000, b"hey", 5.0)
            return _obs(b"hi", scheme="udp").to_http_observation()

        def deliver_tcp(self, port: int, payload: bytes, *, timeout_seconds: float) -> HttpObservation:
            assert (port, payload, timeout_seconds) == (9001, b"hi", 2.0)
            return _obs(b"ok", scheme="tcp").to_http_observation()

    frozen = _freeze(tmp_path, """
@case("valid_typical")
def flow(c):
    msg = c.udp(9000, b"hey")
    c.tcp(9001, msg.raw_bytes, timeout=2)
""")
    result = execute_case_isolated(frozen, frozen.inventory.cases[1], Legacy())
    assert not result.error
    assert [o.raw_bytes() for o in result.observations] == [b"hi", b"ok"]


def test_policy_and_explicit_safety_expectations(tmp_path: Path) -> None:
    """A generic denial must still satisfy a narrower status declaration."""
    frozen = _freeze(tmp_path, invalid=_INVALID + "    client.expect_status_in([401])\n")
    base = calibrate_baseline(frozen, _Session(), baseline_sha256=_SHA, vuln_class="access_control")
    inv, _, safety, _ = collect_candidate_trials(base, _Session(deny=True))
    assert safety[0].http.http_status == 403 and safety[0].policy_satisfied is False
    assert evaluate_check1_safety_and_state(inv, safety, vuln_class="access_control").fail_tag == "FAIL_SAFETY"


def test_multistep_business_state_and_intermediate_drift(tmp_path: Path) -> None:
    """Keep both intermediate responses available for audit when the asserted write is stable."""
    frozen = _freeze(tmp_path, _WRITES.replace('    client.http("POST"', '''    client.http("GET", "/normal")
    client.http("POST"'''))
    for i, replies in enumerate(((b'<input type="password">',), (b'{"value": 42}', b'{"value": 43}'))):
        base = calibrate_baseline(frozen, _Session(replies=replies), baseline_sha256=_SHA,
                                  vuln_class="access_control", reset_state_fn=_Session.reset,
                                  dest_dir=tmp_path / str(i))
        assert base.valid_baselines["write"].postcondition_ok
        assert base.usable
        a, b = base.valid_baselines["write"].runs
        assert (a.normalized_digests == b.normalized_digests) == (i == 0)
