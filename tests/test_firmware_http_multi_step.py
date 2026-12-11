from __future__ import annotations

import json
import base64
import sys
import types
from pathlib import Path

import pytest

if sys.platform.startswith("win"):
    _fcntl = types.ModuleType("fcntl")
    _fcntl.flock = lambda *args, **kwargs: None
    _fcntl.LOCK_EX = 2
    _fcntl.LOCK_NB = 4
    sys.modules.setdefault("fcntl", _fcntl)

from repair_tool.config import RepairError
from repair_tool.firmware.http_multi_step import (
    execute_steps,
    observe_marker,
    validate_marker,
    validate_steps,
)


HTTP_PROTOCOL = "http-ascii-auth-form-multi-step-port80"


from repair_tool.firmware.plan import validate_plan  # noqa: E402
from repair_tool.firmware.protocol import protocol_driver  # noqa: E402
from repair_tool.firmware.reproduce import reproduce_and_report  # noqa: E402
from repair_tool.firmware.tests import (  # noqa: E402
    required_trigger_scenarios,
    run_one_test,
)
from repair_tool.firmware.verify import replay_plan, run_fixed_checks  # noqa: E402


class MarkerControl:
    def __init__(self, session: Path, *, vulnerable: bool = True,
                 streaming_auth: bool = False):
        self.session = session
        self.vulnerable = vulnerable
        self.streaming_auth = streaming_auth
        self.rootfs = session / "rootfs"
        self.rootfs.mkdir(parents=True)
        self.target = {"pid": 931, "sha256": "a" * 64}
        self.requests: list[dict] = []
        self.timeouts: list[float] = []

    def current_target(self):
        return dict(self.target)

    def target_exits(self):
        return []

    def _response(self, body: bytes, cookie: str | None = None) -> dict:
        headers = ["HTTP/1.0 200 OK"]
        if cookie:
            headers.append(f"Set-Cookie: {cookie}")
        raw = ("\r\n".join(headers)
               + f"\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body
        return {"receive": "eof", "response_hex": raw.hex(),
                "bytes": 81, "sha256": "b" * 64,
                "http_complete": True, "protocol": HTTP_PROTOCOL}

    def deliver(self, request, timeout=6.0, *, protocol=None):
        assert protocol == HTTP_PROTOCOL
        self.requests.append(request)
        self.timeouts.append(timeout)
        path = request["path"]
        if path == "/":
            body = (b'<input type="hidden" name="html_response_page" value="index.asp">'
                    b'<input type="hidden" name="graph_id" value="7">'
                    b'<input type="hidden" name="alert_id" value="0">')
            return self._response(body, cookie="uid=0123; Path=/")
        if path == "/login.cgi":
            form = request["form"]
            assert form["html_response_page"] == "index.asp"
            assert form["graph_id"] == "7"
            assert form["alert_id"] == "0"
            assert request["cookies"] == {"uid": "0123"}
            return self._response(b"ok")
        if path == "/lan.asp":
            assert request["cookies"] == {"uid": "0123"}
            if self.streaming_auth:
                raw = b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n" \
                      b'login_who="admin"'
                return {"receive": "timeout", "response_hex": raw.hex(),
                        "bytes": len(raw), "sha256": "c" * 64,
                        "http_complete": False, "protocol": HTTP_PROTOCOL}
            return self._response(b'login_who="admin"')
        assert path == "/apc_client_pin.cgi"
        if self.vulnerable and request["form"]["wps_pin"] == "';>/Q ;#":
            (self.rootfs / "Q").write_bytes(b"")
        return self._response(b"saved")


def marker_plan() -> dict:
    return validate_plan({
        "analysis": "bounded WPS PIN reaches an OS command",
        "protocol": HTTP_PROTOCOL,
        "outcome": "command_injection_marker",
        "marker": "/Q",
        "requests": [
            {"id": "home", "method": "GET", "path": "/",
             "capture_cookies": True,
             "capture_fields": ["html_response_page", "graph_id", "alert_id"],
             "statuses": [200]},
            {"id": "login", "method": "POST", "path": "/login.cgi",
             "form": {
                 "login_name": "YWRtaW4=", "login_n": "YWRtaW4=",
                 "login_pass": "", "log_pass": "", "graph_code": "",
                 "login": "Log In",
                 "html_response_page": {"capture": "html_response_page"},
                 "graph_id": {"capture": "graph_id"},
                 "alert_id": {"capture": "alert_id"},
             }, "statuses": [200]},
            {"id": "auth", "method": "GET", "path": "/lan.asp",
             "contains": 'login_who="admin"', "expect": "response",
             "statuses": [200], "accept_timeout": True},
            {"id": "control", "method": "POST",
             "path": "/apc_client_pin.cgi",
             "form": {"wps_pin": "12345670"},
             "expect": "marker_absent", "statuses": [200]},
            {"id": "trigger", "method": "POST",
             "path": "/apc_client_pin.cgi",
             "form": {"wps_pin": "';>/Q ;#"},
             "expect": "marker_created", "statuses": [200]},
            {"id": "post_control", "method": "POST",
             "path": "/apc_client_pin.cgi",
             "form": {"wps_pin": "12345670"},
             "expect": "response", "statuses": [200]},
        ],
        "confirmations": ["trigger"],
    })


def test_marker_plan_reproduces_and_cleans_side_effect(tmp_path):
    control = MarkerControl(tmp_path / "session")
    reproduction = reproduce_and_report(
        control, marker_plan(), tmp_path / "reproduce", exit_timeout=0)

    assert reproduction["confirmed"] is True
    assert reproduction["confirmed_ids"] == ["trigger"]
    assert not (control.rootfs / "Q").exists()
    summary = json.loads((tmp_path / "reproduce" / "fault-summary.json").read_text())
    assert summary["outcome"] == "command_injection_marker"
    assert "cookies" not in summary["request"]
    assert reproduction["requests"][0]["request"] == {
        "method": "GET", "path": "/", "capture_cookies": True,
        "capture_fields": ["alert_id", "graph_id", "html_response_page"],
    }
    assert all("cookies" not in item["request"]
               for item in reproduction["requests"])


def test_marker_scenario_uses_configured_request_timeout(tmp_path, monkeypatch):
    import repair_tool.firmware.rehost as firmware_rehost

    monkeypatch.setattr(firmware_rehost, "observe_exits",
                        lambda *args, **kwargs: [])
    control = MarkerControl(tmp_path / "session")
    reproduction = reproduce_and_report(
        control, marker_plan(), tmp_path / "reproduce", exit_timeout=12.5)

    assert reproduction["confirmed"] is True
    assert control.timeouts == [12.5] * len(control.requests)


def test_declared_timeout_is_accepted_only_with_required_content(tmp_path):
    streaming_control = MarkerControl(tmp_path / "session", streaming_auth=True)
    reproduction = reproduce_and_report(
        streaming_control, marker_plan(), tmp_path / "reproduce", exit_timeout=0)
    assert reproduction["confirmed"] is True

    plan = marker_plan()
    plan["requests"][2]["contains"] = "not-in-this-response"
    with pytest.raises(RepairError, match="control requests terminated"):
        reproduce_and_report(
            MarkerControl(tmp_path / "rejected", streaming_auth=True), plan,
            tmp_path / "rejected-reproduce", exit_timeout=0)


def test_marker_candidate_replay_requires_marker_absence(tmp_path):
    control = MarkerControl(tmp_path / "session", vulnerable=False)
    (control.rootfs / "Q").write_bytes(b"")
    replay = replay_plan(control, marker_plan(), tmp_path / "replay",
                         exit_timeout=0)

    assert replay["identity_confirmed"] is True
    assert replay["violations"] == []
    assert not (control.rootfs / "Q").exists()


def test_multi_step_fixed_check_completes_authenticated_scenario(tmp_path):
    control = MarkerControl(tmp_path / "session")
    steps = marker_plan()["requests"][:3]
    checks = [{"protocol": HTTP_PROTOCOL, "steps": steps,
               "statuses": [200], "contains": 'login_who="admin"'}]

    assert run_fixed_checks(control, checks, tmp_path / "checks",
                            exit_timeout=0)["passed"] is True


def test_generated_marker_test_differs_between_baseline_and_candidate(tmp_path):
    plan = marker_plan()
    test = {
        "id": "wps-marker", "kind": "vulnerability", "expect": "marker",
        "protocol": plan["protocol"], "steps": plan["requests"],
        "marker": plan["marker"],
        "response": {"statuses": [200], "contains": ""},
    }
    baseline = run_one_test(
        MarkerControl(tmp_path / "baseline"), test,
        phase="baseline", exit_timeout=0)
    candidate = run_one_test(
        MarkerControl(tmp_path / "candidate", vulnerable=False), test,
        phase="candidate", exit_timeout=0)

    assert baseline["passed"] is True
    assert candidate["passed"] is True


def test_cve_2024_intake_example_selects_form_protocol() -> None:
    from repair_tool.config import load_intake_config

    root = Path(__file__).resolve().parents[1]
    path = (root / "cases" / "dlink" / "dir825b-2.03" /
            "cve-2024-57595" / "config" / "intake.example.yaml")
    cfg = load_intake_config(path)

    assert cfg["firmware"]["protocol"] == HTTP_PROTOCOL
    assert cfg["firmware"]["checks"][0]["protocol"] == HTTP_PROTOCOL


def test_marker_path_safety_rejects_escape_and_non_files(tmp_path):
    with pytest.raises(RepairError):
        validate_marker("/../Q")
    with pytest.raises(RepairError):
        validate_marker("Q")

    session = tmp_path / "session"
    (session / "rootfs" / "dir").mkdir(parents=True)
    with pytest.raises(RepairError, match="not a symlink or directory"):
        observe_marker(session, "/dir")


class StatefulCrashControl:
    def __init__(self, session: Path, *, vulnerable: bool = True):
        self.session = session
        self.rootfs = session / "rootfs"
        self.rootfs.mkdir(parents=True)
        self.vulnerable = vulnerable
        self.target = {"pid": 1042, "sha256": "d" * 64}
        self.exits: list[dict] = []
        self.pending_exit: list[dict] = []
        self.dead = False
        self.countdown = ""

    def current_target(self):
        if self.dead:
            return {"state": "exited"}
        return dict(self.target)

    def target_exits(self):
        return list(self.exits)

    def _response(self, body: bytes) -> dict:
        raw = (b"HTTP/1.0 200 OK\r\n"
               + f"Content-Length: {len(body)}\r\n\r\n".encode()
               + body)
        return {"receive": "eof", "response_hex": raw.hex(),
                "bytes": len(raw), "sha256": "e" * 64,
                "http_complete": True, "protocol": HTTP_PROTOCOL}

    def deliver(self, request, timeout=6.0, *, protocol=None):
        assert protocol == HTTP_PROTOCOL
        path = request["path"]
        if path == "/":
            return self._response(
                b'<input name="html_response_page" value="index.asp">'
                b'<input name="graph_id" value="7">'
                b'<input name="alert_id" value="0">')
        if path == "/login.cgi":
            return self._response(b"ok")
        if path == "/lan.asp":
            return self._response(b'login_who="admin"')
        if path == "/dhcp_release.cgi":
            self.countdown = request["form"]["countdown_time"]
            return self._response(b"saved")
        assert path == "/restore_default_wireless.cgi"
        if self.vulnerable and len(self.countdown) >= 2048:
            self.pending_exit.append({
                **self.target, "signal_name": "SIGSEGV",
                "intentional": False})
            return {"receive": "eof", "response_hex": "", "bytes": 286,
                    "sha256": "f" * 64, "http_complete": False,
                    "protocol": HTTP_PROTOCOL}
        return self._response(b"rendered")


def fatal_step_plan() -> dict:
    return validate_plan({
        "analysis": "long countdown state reaches a formatter crash",
        "protocol": HTTP_PROTOCOL,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "home", "method": "GET", "path": "/",
             "capture_fields": ["html_response_page", "graph_id", "alert_id"],
             "statuses": [200]},
            {"id": "login", "method": "POST", "path": "/login.cgi",
             "form": {
                 "login_name": "YWRtaW4=", "login_n": "YWRtaW4=",
                 "login_pass": "", "log_pass": "", "graph_code": "",
                 "login": "Log In",
                 "html_response_page": {"capture": "html_response_page"},
                 "graph_id": {"capture": "graph_id"},
                 "alert_id": {"capture": "alert_id"},
             }, "statuses": [200]},
            {"id": "auth", "method": "GET", "path": "/lan.asp",
             "contains": 'login_who="admin"', "statuses": [200]},
            {"id": "write_control", "method": "POST",
             "path": "/dhcp_release.cgi",
             "form": {"countdown_time": "A" * 40}, "statuses": [200]},
            {"id": "render_control", "method": "POST",
             "path": "/restore_default_wireless.cgi",
             "form": {"html_response_page": "reboot.asp",
                      "html_response_return_page": "reboot.asp",
                      "reboot_type": "none"}, "statuses": [200]},
            {"id": "write_trigger", "method": "POST",
             "path": "/dhcp_release.cgi",
             "form": {"countdown_time": {"text": "A", "count": 4096}},
             "statuses": [200]},
            {"id": "render_trigger", "method": "POST",
             "path": "/restore_default_wireless.cgi",
             "form": {"html_response_page": "reboot.asp",
                      "html_response_return_page": "reboot.asp",
                      "reboot_type": "none"},
             "expect": "fatal_exit"},
        ],
        "confirmations": ["render_trigger"],
    })


def test_repeated_form_value_stays_compact_until_delivery():
    plan = fatal_step_plan()
    trigger = next(item for item in plan["requests"]
                   if item["id"] == "write_trigger")
    assert trigger["form"]["countdown_time"] == {"text": "A", "count": 4096}

    clean = validate_steps(plan["requests"], protocol=HTTP_PROTOCOL)
    compact = next(item for item in clean if item["id"] == "write_trigger")
    assert compact["form"]["countdown_time"] == {"text": "A", "count": 4096}

    invalid = [{**trigger, "form": {"countdown_time": {
        "text": "A", "count": 4097}}}]
    with pytest.raises(RepairError, match="Expanded form value"):
        validate_steps(invalid, protocol=HTTP_PROTOCOL)


def test_basic_auth_steps_survive_validation_and_plan(tmp_path):
    plan = validate_plan({
        "analysis": "authenticated wireless page overflow",
        "protocol": HTTP_PROTOCOL,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "write", "method": "POST",
             "path": "/setform/setSystemWireless",
             "basic_auth": {"username": "admin", "password": "admin"},
             "form": {"ConfigSystemWireless": "1",
                      "WEPEncryption": "A" * 2040}, "statuses": [200]},
            {"id": "render", "method": "GET", "path": "/wireless.htm",
             "basic_auth": {"username": "admin", "password": "admin"},
             "expect": "fatal_exit"},
        ],
        "confirmations": ["render"],
    })

    assert all(item["basic_auth"] == {"username": "admin",
                                      "password": "admin"}
               for item in plan["requests"])
    clean = validate_steps(plan["requests"], protocol=HTTP_PROTOCOL)
    assert clean[0]["basic_auth"]["username"] == "admin"
    with pytest.raises(RepairError, match="basic_auth requires exactly"):
        validate_steps([{**plan["requests"][0],
                         "basic_auth": {"username": "a"}}],
                       protocol=HTTP_PROTOCOL)


def test_multi_step_execution_delivers_auth_and_user_agent():
    class AuthControl:
        def __init__(self):
            self.requests = []
            self.wire = []

        def current_target(self):
            return {"pid": 931, "sha256": "a" * 64}

        def target_exits(self):
            return []

        def deliver(self, request, timeout=0.0, *, protocol=None):
            assert protocol == HTTP_PROTOCOL
            self.requests.append(request)
            self.wire.append(protocol_driver(protocol).encode_request(request))
            raw = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok"
            return {"receive": "eof", "response_hex": raw.hex(),
                    "bytes": len(raw), "sha256": "b" * 64,
                    "http_complete": True, "protocol": protocol}

    control = AuthControl()
    result = execute_steps(
        control,
        [{"id": "trigger", "method": "GET", "path": "/wireless.htm",
          "basic_auth": {"username": "admin", "password": ""},
          "user_agent": "DCS-test-agent", "statuses": [200]}],
        protocol=HTTP_PROTOCOL, exit_timeout=0)

    assert result["passed"] is True
    assert control.requests[0]["basic_auth"] == {
        "username": "admin", "password": ""}
    assert control.requests[0]["user_agent"] == "DCS-test-agent"
    expected_credentials = base64.b64encode(b"admin:")
    assert (b"Authorization: Basic " + expected_credentials + b"\r\n"
            in control.wire[0])
    assert b"User-Agent: DCS-test-agent\r\n" in control.wire[0]


def test_fatal_step_plan_reproduces_stateful_crash(tmp_path, monkeypatch):
    import repair_tool.firmware.rehost as firmware_rehost

    control = StatefulCrashControl(tmp_path / "session")

    def observe_exits(session, before, timeout, **kwargs):
        records = session.pending_exit
        session.pending_exit = []
        session.exits.extend(records)
        session.dead = bool(records)
        return records

    monkeypatch.setattr(firmware_rehost, "observe_exits", observe_exits)
    reproduction = reproduce_and_report(
        control, fatal_step_plan(), tmp_path / "reproduce", exit_timeout=0)

    assert reproduction["confirmed"] is True
    assert reproduction["confirmed_ids"] == ["render_trigger"]
    assert reproduction["outcome"] == "fatal_exit"
    summary = json.loads((tmp_path / "reproduce" / "fault-summary.json").read_text())
    assert summary["signal"] == "SIGSEGV"
    assert summary["scenario"][0]["id"] == "home"
    assert all("cookies" not in item["request"] for item in summary["scenario"])


def test_probe_candidate_can_confirm_expected_fatal_exit(
        tmp_path, monkeypatch):
    import repair_tool.firmware.rehost as firmware_rehost

    control = StatefulCrashControl(tmp_path / "allowed")
    def observe_exits(session, before, timeout, **kwargs):
        records = session.pending_exit
        session.pending_exit = []
        session.exits.extend(records)
        session.dead = bool(records)
        return records

    monkeypatch.setattr(firmware_rehost, "observe_exits", observe_exits)
    plan = fatal_step_plan()
    execution = execute_steps(
        control, plan["requests"], protocol=HTTP_PROTOCOL,
        phase="candidate", exit_timeout=0, allow_fatal_exit=True)

    assert execution["passed"] is True
    assert execution["results"][-1]["status"] == "fault_confirmed"
    assert execution["results"][-1]["exits"][0]["signal_name"] == "SIGSEGV"


def test_normal_candidate_replay_rejects_fatal_exit(
        tmp_path, monkeypatch):
    import repair_tool.firmware.rehost as firmware_rehost

    control = StatefulCrashControl(tmp_path / "rejected")
    def observe_exits(session, before, timeout, **kwargs):
        records = session.pending_exit
        session.pending_exit = []
        session.exits.extend(records)
        session.dead = bool(records)
        return records

    monkeypatch.setattr(firmware_rehost, "observe_exits", observe_exits)
    plan = fatal_step_plan()
    execution = execute_steps(
        control, plan["requests"], protocol=HTTP_PROTOCOL,
        phase="candidate", exit_timeout=0)

    assert execution["passed"] is False
    assert execution["results"][-1]["status"] == "failed"
    assert execution["results"][-1]["reason"] == "target_exited"


def test_fatal_step_candidate_replay_and_test_survive(tmp_path):
    control = StatefulCrashControl(tmp_path / "session", vulnerable=False)
    plan = fatal_step_plan()
    replay = replay_plan(control, plan, tmp_path / "replay", exit_timeout=0)

    assert replay["violations"] == []
    assert replay["stable_identity"] is True

    test = {
        "id": "countdown-crash", "kind": "vulnerability",
        "expect": "fatal_exit", "protocol": HTTP_PROTOCOL,
        "steps": plan["requests"],
    }
    candidate = run_one_test(control, test, phase="candidate", exit_timeout=0)
    assert candidate["passed"] is True


def test_fatal_step_generated_test_uses_complete_scenario(tmp_path, monkeypatch):
    import repair_tool.firmware.rehost as firmware_rehost

    control = StatefulCrashControl(tmp_path / "session")

    def observe_exits(session, before, timeout, **kwargs):
        records = session.pending_exit
        session.pending_exit = []
        session.exits.extend(records)
        session.dead = bool(records)
        return records

    monkeypatch.setattr(firmware_rehost, "observe_exits", observe_exits)
    plan = fatal_step_plan()
    reproduction = reproduce_and_report(
        control, plan, tmp_path / "reproduce", exit_timeout=0)
    scenarios = required_trigger_scenarios(reproduction, plan)

    assert len(scenarios) == 1
    assert scenarios[0]["protocol"] == HTTP_PROTOCOL
    assert scenarios[0]["steps"][-1]["id"] == "render_trigger"
    test = {
        "id": "required-countdown-crash", "kind": "vulnerability",
        "expect": "fatal_exit", "protocol": HTTP_PROTOCOL,
        "steps": scenarios[0]["steps"],
    }
    baseline = run_one_test(
        StatefulCrashControl(tmp_path / "baseline"), test,
        phase="baseline", exit_timeout=0)
    assert baseline["passed"] is True


def test_execute_steps_polls_async_marker_creation(tmp_path, monkeypatch):
    import repair_tool.firmware.http_multi_step as multi_step_mod

    control = StatefulCrashControl(tmp_path / "session")
    (control.rootfs / "var/htdocs/upnp/LAN-1").mkdir(parents=True)
    control.deliver = lambda request, timeout=6.0, protocol=None: control._response(b"ok")
    observations = {"calls": 0}

    def fake_observe_marker(session, marker):
        observations["calls"] += 1
        if observations["calls"] >= 4:
            return {"exists": True, "empty": True, "regular_file": True, "size": 0, "guest_path": marker}
        return {"exists": False, "guest_path": marker}

    monkeypatch.setattr(multi_step_mod, "observe_marker", fake_observe_marker)
    monkeypatch.setattr(multi_step_mod.time, "sleep", lambda _s: None)
    result = execute_steps(
        control,
        [{"id": "trig", "method": "GET", "path": "/go", "expect": "marker_created"}],
        protocol=HTTP_PROTOCOL,
        phase="baseline",
        marker="/var/htdocs/upnp/LAN-1/Q",
        exit_timeout=1.0,
    )
    assert observations["calls"] == 4
    assert result["results"][0]["status"] == "ok"
    assert result["results"][0]["marker_after"]["exists"] is True
