"""Keep business responses observable through cleanup and JSON round trips."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from repair_tool.firmware.ep_runner import (
    CalibratedBaselineRecord, CaseExecution, Expectation, calibrate_baseline,
    collect_candidate_trials, evaluate_non_vacuity, is_vacuous_regex, normalized_observation_digest,
)
from repair_tool.firmware.ep_suite import freeze_suite
from repair_tool.firmware.runtime_observations import (
    HttpObservation, ProtocolObservation, ServiceLivenessObservation,
)
from repair_tool.firmware.v3_verifier import (
    ExpectedTestInventory, NormalTrialRecord, evaluate_check2_functional_equivalence,
)

_LIVE = ServiceLivenessObservation(True, True, True, (), True)
_INVENTORY = ExpectedTestInventory(("restricted",), ("update",), "independent", False)


def _reply(path: str, body: str, status: int = 200) -> ProtocolObservation:
    return ProtocolObservation.from_http_observation(HttpObservation(
        "POST", path, 80, status, len(body.encode()), body, {}, "complete", True, False, 1.0, "http"))


def _trial() -> NormalTrialRecord:
    logout = _reply("/logout.php", "Logged out").to_http_observation()
    return NormalTrialRecord(
        "update", logout, logout, _LIVE,
        normalized_baseline_digest="logout", normalized_candidate_digest="logout",
        baseline_step_digests=("saved", "logout"), candidate_step_digests=("saved", "logout"))


def test_trial_json_with_and_without_step_digests() -> None:
    trial = _trial()
    data = json.loads(json.dumps(trial.to_dict()))
    assert NormalTrialRecord.from_dict(data) == trial
    assert evaluate_check2_functional_equivalence(_INVENTORY, [trial]).passed
    del data["baseline_step_digests"], data["candidate_step_digests"]
    legacy = NormalTrialRecord.from_dict(data)
    assert legacy.baseline_step_digests == legacy.candidate_step_digests == ()
    assert evaluate_check2_functional_equivalence(_INVENTORY, [legacy]).passed


@pytest.mark.parametrize("field", ["baseline_step_digests", "candidate_step_digests"])
@pytest.mark.parametrize("value", ["scalar", None, [""], ["  "], [1]])
def test_trial_digest_validation(field: str, value: object) -> None:
    with pytest.raises((TypeError, ValueError), match=field):
        NormalTrialRecord.from_dict({**_trial().to_dict(), field: value})


@pytest.mark.parametrize("steps", [("failed", "logout"), ("logout",), (), ("saved", "logout", "extra")])
def test_check2_rejects_changed_or_missing_steps_despite_identical_logout(steps: tuple[str, ...]) -> None:
    trial = replace(_trial(), candidate_step_digests=steps)
    result = evaluate_check2_functional_equivalence(_INVENTORY, [trial])
    assert not result.passed and result.fail_tag == "FAIL_FUNCTIONAL"
    assert result.reasons == ("update: multi-step response digest mismatch",)


@pytest.mark.parametrize("path", ["/logout.php", "/logout", "/admin/LOGOUT.CGI?done=1"])
def test_asserted_action_precedes_cleanup(path: str) -> None:
    action = _reply("/boardDataNA.php", "Updated")
    cleanup = _reply(path, "Logged out")
    trace = CaseExecution((action, cleanup), (
        Expectation("body_contains", "Updated", 0), Expectation("status_in", (200,), 1)))
    assert trace.business_observation == action
    assert trace.final_observation == cleanup
    assert evaluate_non_vacuity(trace.observations, None, trace.expectations) == (True, "")
    # Cleanup assertions are still enforced on their own exchange.
    assert evaluate_non_vacuity((action, replace(cleanup, status_code=403)), None, trace.expectations) == (
        False, "Unsatisfied status_in expectation")


def test_logout_fallback_and_business_auth_wall() -> None:
    denied = _reply("/action", "Forbidden", 403)
    logout = _reply("/logout.php", "Logged out")
    extra = _reply("/health", "Live")
    asserted = Expectation("body_regex", "Logged out", 1)
    observations = (denied, logout, extra)
    assert CaseExecution(observations, (asserted,)).business_observation == logout
    assert CaseExecution(observations, ()).business_observation == extra
    ok, reason = evaluate_non_vacuity(observations, None, (Expectation("status_in", (403,), 0), asserted))
    assert not ok and "auth-wall" in reason


@pytest.mark.parametrize("pattern", [
    "Update Success!|Invalid Data!", "OK|Error", "denied|pending|SAVED", "Bad|Welcome",
    "(Success|Invalid)", "(?:OK|Error)", "(?i)(?:Success|Invalid)",
    ".*", ".+", "^.*$", "^.+$", r"[\s\S]*", r"[\s\S]+", r"^[\s\S]+$", r"^[\s\S]*$", "  .*  ",
])
def test_vacuous_expectation_rejected_before_matching(pattern: str) -> None:
    assert is_vacuous_regex(pattern)
    assertions = (Expectation("body_regex", pattern, 0), Expectation("body_contains", "Done", 1))
    assert evaluate_non_vacuity((_reply("/action", "OK"), _reply("/next", "Done")), None, assertions) == (
        False, "Vacuous regex expectation")


@pytest.mark.parametrize(("pattern", "body"), [
    ("Update Success!|Rebooting", "Update Success!"), ("OK|Rebooting", "OK"),
    ("PING|bytes from", "bytes from"), ("<Result>OK</Result>", "<Result>OK</Result>"),
    ("200|302", "302"), (r"OK\|Error", "OK|Error"),
    ("OK[|]Error", "OK|Error"), ("(?:OK|Rebooting)", "OK"), ("OK|Badger", "OK"),
])
def test_specific_expectations_still_match(pattern: str, body: str) -> None:
    assert not is_vacuous_regex(pattern)
    assertion = Expectation("body_regex", pattern)
    assert evaluate_non_vacuity((_reply("/action", body),), None, (assertion,)) == (True, "")


class _Session:
    host = "guest"

    def __init__(self, action_reply: str) -> None:
        self.action_reply = action_reply

    def check_service_alive(self, *, serial_offset: int) -> ServiceLivenessObservation:
        return _LIVE

    def deliver_protocol(self, *, method: str, path: str, **kwargs: object) -> ProtocolObservation:
        assert method == "POST"
        body = {"/action": self.action_reply, "/logout.php": "Logged out", "/restricted": "OK"}[path]
        return _reply(path, body)


@pytest.mark.parametrize("assert_action", [True, False])
def test_two_step_calibration_and_candidate_replay(tmp_path: Path, assert_action: bool) -> None:
    source = tmp_path / "cases.py"
    action_check = 'client.expect_body_contains("Saved")' if assert_action else "client.expect_status_in([200])"
    source.write_text(f"""from repair_tool.firmware.ep_suite import case

@case("valid_typical")
def update(client):
    client.http("POST", "/action")
    {action_check}
    client.http("POST", "/logout.php")
    client.expect_status_in([200])

@case("invalid_repro")
def restricted(client):
    client.http("POST", "/restricted")
    client.expect_policy_denied()
""", encoding="utf-8")
    frozen = freeze_suite(source, tmp_path / "frozen", require_full_roles=False)
    baseline = calibrate_baseline(
        frozen, _Session("Saved"), baseline_sha256="a" * 64, vuln_class="access_control",
        require_persistent_nvram_check=False, dest_dir=tmp_path)
    if not assert_action:
        assert not baseline.usable and any("positive business assertion" in issue for issue in baseline.issues)
        return
    assert baseline.usable, baseline.issues
    data = json.loads((tmp_path / "baseline_evidence.json").read_text(encoding="utf-8"))
    restored = CalibratedBaselineRecord.from_dict(data)
    assert restored == baseline
    base = restored.valid_baselines["update"]
    logout = normalized_observation_digest(_reply("/logout.php", "Logged out"))
    assert base.normalized_digests == (normalized_observation_digest(_reply("/action", "Saved")), logout)
    primary = 0
    assert base.normalized_digest == base.normalized_digests[primary]

    for body in ("Saved", "Error"):
        inventory, normal, _, _ = collect_candidate_trials(restored, _Session(body))
        trial, = normal
        assert trial.candidate_postcondition_ok == (body == "Saved")
        assert trial.baseline_step_digests == base.normalized_digests
        assert trial.candidate_step_digests == (normalized_observation_digest(_reply("/action", body)), logout)
        assert trial.normalized_candidate_digest == trial.candidate_step_digests[primary]
        result = evaluate_check2_functional_equivalence(inventory, normal)
        assert result.passed == (body == "Saved")
        if body == "Error":
            assert result.fail_tag == "FAIL_FUNCTIONAL"
            assert "update: candidate postcondition failed" in result.reasons

    # Old runners selected the last asserted response even when it was logout.
    saved = data["valid_baselines"]["update"]
    del saved["normalized_digests"]
    saved["observation"] = saved["runs"][0]["execution"]["observations"][-1]
    saved["normalized_digest"] = logout
    legacy = CalibratedBaselineRecord.from_dict(data)
    assert legacy.valid_baselines["update"].normalized_digests == ()
    inventory, normal, _, _ = collect_candidate_trials(legacy, _Session("Saved"))
    assert evaluate_check2_functional_equivalence(inventory, normal).passed
