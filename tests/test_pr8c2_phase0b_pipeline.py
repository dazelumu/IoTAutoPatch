"""Exercise independent QA, calibrated verification and exact causal replay offline."""
from __future__ import annotations

import json
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from repair_tool.firmware.cli_patch_pipeline import (
    CliAgentConfig, HttpProbeSpec, PipelineCaseSpec, build_cli_command, build_phase0b_prompt,
    run_end_to_end_pipeline,
)
from repair_tool.firmware.ep_runner import (
    calibrate_baseline, collect_candidate_trials, execute_single_case_reproduction,
)
from repair_tool.firmware.iotpatch_mcp import RepairTools
from repair_tool.firmware.runtime_observations import MarkerObservation, ServiceLivenessObservation
from repair_tool.firmware.runtimes.firmae_live import _extract
from repair_tool.firmware.v3_verifier import evaluate_check1_safety_and_state
from test_pr4_endpoint_coverage import A, B, freeze
from test_pr6_cli_pipeline import (
    ALIVE, EOF_HTTP, OK_HTTP, _FakeSession, _source, baseline_case,
)
from test_pr8b_ep_suite_and_runner import _Session, _freeze, _obs


_TCP_CASE = """
@case("invalid_repro")
def restricted(client):
    client.tcp(9000, b"read")
    client.expect_body_contains("Access DENIED")
    client.expect_policy_denied()
"""


class _TcpSession(_Session):
    def __init__(self, reply):
        super().__init__()
        self.reply = reply

    def deliver_protocol(self, *, scheme, path, **kwargs):
        if scheme != "tcp":
            return super().deliver_protocol(scheme=scheme, path=path, **kwargs)
        self.events.append((kwargs["port"], kwargs["body"]))
        return self.reply


@pytest.mark.parametrize(("reply", "denied", "reproduced"), [
    (replace(_obs(b"", scheme="tcp"), receive="closed", transport_ok=False), False, False),
    (_obs(b"Access DENIED", scheme="tcp"), True, False),
    (_obs(b"record", scheme="tcp"), False, True),
    (replace(_obs(b"", scheme="tcp"), receive="timeout", timed_out=True), False, False),
], ids=["closed", "denied", "accepted", "timeout"])
def test_tcp_access_control_and_single_case_reproduction(tmp_path, reply, denied, reproduced):
    frozen = _freeze(tmp_path, invalid=_TCP_CASE)
    baseline = calibrate_baseline(
        frozen, _TcpSession(_obs(b"record", scheme="tcp")),
        baseline_sha256="a" * 64, vuln_class="access_control",
    )
    assert baseline.usable and baseline.reproduced_case_ids == ("restricted",)
    session = _TcpSession(reply)
    inventory, _, safety, _ = collect_candidate_trials(baseline, session)
    assert safety[0].policy_satisfied is denied
    check = evaluate_check1_safety_and_state(inventory, safety, vuln_class="access_control")
    assert check.passed is denied

    session.events.clear()
    assert execute_single_case_reproduction(
        frozen, "restricted", session, vuln_class="access_control",
    ) == (reproduced, ALIVE)
    assert session.events == [(9000, b"read")]


def test_configured_markers_and_liveness(tmp_path: Path) -> None:
    checks: list[tuple[int, str, int, str | None]] = []
    markers: list[tuple[str, ...]] = []

    class Guest(_Session):
        def serial_offset(self) -> int:
            return 17

        def check_markers(self, paths: tuple[str, ...]) -> MarkerObservation:
            markers.append(paths)
            present = "/restricted" in self.events
            return MarkerObservation(True, True, present, {paths[0]: {"present": present, "size": None}})

        def check_service_alive(
            self, *, serial_offset: int, probe_path: str = "/", port: int = 80,
            process_name: str | None = None,
        ) -> ServiceLivenessObservation:
            checks.append((serial_offset, probe_path, port, process_name))
            return ALIVE

    frozen = _freeze(tmp_path)
    baseline = calibrate_baseline(
        frozen, session_factory=Guest, baseline_sha256="a" * 64, vuln_class="command_injection",
        default_marker_paths=("/tmp/flag", "/tmp/flag"), liveness_probe_path="/health",
        liveness_port=8080, process_name="web",
    )
    assert baseline.usable and baseline.reproduced_case_ids == ("rejection",)
    assert markers == [("/tmp/flag",)] * 4
    assert checks == [(17, "/health", 8080, "web")] * 4
    assert execute_single_case_reproduction(
        frozen, "rejection", _Session(), vuln_class="access_control",
        liveness_probe_path="/health", liveness_port=8080, process_name="web",
    ) == (True, ALIVE)


def test_candidate_filters_only_recurring_user_signals(tmp_path: Path) -> None:
    class Guest(_Session):
        def check_service_alive(self, *, serial_offset: int) -> ServiceLivenessObservation:
            signals = ("SIGSEGV",) if self.events[-1] == "/normal" else ("SIGSEGV", "Kernel panic")
            return replace(ALIVE, serial_crash_signals=signals, service_alive_after=False)

    baseline = calibrate_baseline(
        _freeze(tmp_path), Guest(), baseline_sha256="a" * 64, vuln_class="access_control",
    )
    assert baseline.baseline_normal_serial_signals == ("SIGSEGV",)
    _, normal, safety, _ = collect_candidate_trials(baseline, Guest())
    assert normal[0].liveness == ALIVE
    assert safety[0].liveness.serial_crash_signals == ("Kernel panic",)
    assert not safety[0].liveness.service_alive_after


def test_headless_tool_restrictions(tmp_path: Path) -> None:
    cfg = CliAgentConfig()
    assert (cfg.qa_max_turns, cfg.qa_max_rounds) == (50, 3)
    assert (cfg.max_turns, cfg.cli_timeout_seconds) == (40, 1200.0)
    blocked = {"Read", "Glob", "Grep", "Agent", "LS"}
    assert blocked.issubset(cfg.disallowed_tools)
    cmd = build_cli_command(cfg, tmp_path / "mcp.json")
    assert blocked.issubset(cmd[cmd.index("--disallowedTools") + 1:])


def test_extract_home_webroot(tmp_path: Path) -> None:
    root = tmp_path / "root"
    web = root / "home/www"
    web.mkdir(parents=True)
    (root / "program").write_bytes(b"target")
    (web / "index.php").write_bytes(b"page")
    (web / "session.inc").write_bytes(b"helper")
    output = tmp_path / "output"
    result = _extract(root, "program", output, count=2, limit=64, use_sudo=False)
    assert result["web_files"] == ["home/www/index.php", "home/www/session.inc"]
    assert (output / "home/www/session.inc").read_bytes() == b"helper"


def test_qa_prompt_includes_configured_markers_and_readiness(qa_case: PipelineCaseSpec) -> None:
    spec = replace(qa_case, marker_paths=("/tmp/a", "/tmp/b"), ready_port=8080, ready_path="/health")
    prompt = build_phase0b_prompt(spec, "", artifact_kind="elf", round_index=1)
    assert "Configured marker paths: /tmp/a, /tmp/b" in prompt
    assert "ready_port=8080" in prompt and "ready_path=/health" in prompt


def test_single_case_replay_rejects_unknown_or_missing_exchange(tmp_path):
    frozen = _freeze(tmp_path, invalid=_TCP_CASE.replace('client.tcp(9000, b"read")', "return"))
    session = _Session()
    with pytest.raises(ValueError, match="Unknown frozen case"):
        execute_single_case_reproduction(frozen, "absent", session, vuln_class="access_control")
    with pytest.raises(RuntimeError, match="No exchange"):
        execute_single_case_reproduction(frozen, "restricted", session, vuln_class="access_control")
    assert session.events == []


_VALID = """
from repair_tool.firmware.ep_suite import case

@case("valid_typical")
def typical(client):
    client.http("GET", "/normal")
    client.expect_body_contains("ok")

@case("valid_sibling")
def sibling(client):
    client.http("GET", "/related")
    client.expect_body_contains("ok")
"""
_BOUNDARY = """
@case("valid_boundary", holdout=True)
def private_edge_73(client):
    client.http("GET", "/limit-91")
    client.expect_body_contains("ok")
"""
# Only the second and third invalid cases reproduce. Replay must select the second.
_BINARY = _VALID + _BOUNDARY + """
@case("invalid_repro")
def alternate(client):
    client.http("GET", "/alternate")

@case("invalid_repro")
def observed(client):
    client.http("GET", "/trigger")

@case("invalid_variant")
def variant(client):
    client.http("GET", "/variant")
"""
_VACUOUS = _BINARY.replace('"/normal"', '"/wall"')
_POLICY = """
@case("invalid_variant")
def other_policy(client):
    client.http("GET", "/blocked")
    client.expect_policy_denied()

@case("invalid_repro")
def observed(client):
    client.http("GET", "/protected")
    client.expect_policy_denied()
"""
_CONFIG = _VALID + _POLICY + """
INAPPLICABLE_ROLES = {"valid_boundary": "Categorical access policy has no numeric boundary"}
"""


class _Guest(_FakeSession):
    """Record which deployed bytes handled each request, including both reboots."""

    def __init__(self, target: bytes, narrow_sha: str | None):
        super().__init__(target, good_sha="", bad_sha="")
        self.narrow_sha = narrow_sha
        self.requests = []

    def deliver_http(self, method, path, **kwargs):
        self.requests.append((self._current_sha, path))
        original = self._current_sha == self._baseline_sha
        if path in ("/trigger", "/variant") and original:
            return replace(EOF_HTTP, path=path)
        if path == "/wall" or (path == "/protected" and not original):
            return replace(OK_HTTP, path=path, http_status=302, headers={"Location": "/login"},
                           body_text="login", body_bytes=5)
        if path == "/blocked" or (path == "/limit-91" and self._current_sha == self.narrow_sha):
            return replace(OK_HTTP, path=path, http_status=403, body_text="denied", body_bytes=6)
        return replace(OK_HTTP, path=path)


class _Agents:
    """Stand in for the headless CLI while using the generated MCP arguments and real submissions."""

    def __init__(self, *suites: str):
        self.suites = iter(suites)
        self.calls = []
        self.qa_prompts = []
        self.repair_prompts = []
        self.narrow_sha = None
        self.guests = []

    def session_factory(self, spec, sandbox):
        guest = _Guest(spec.firmae_config.image_path.read_bytes(), self.narrow_sha)
        self.guests.append(guest)
        return guest

    def __call__(self, cmd, prompt, env, timeout, cwd):
        del env  # Keep inherited credentials out of pytest's argument display.
        config = Path(cmd[cmd.index("--mcp-config") + 1])
        args = json.loads(config.read_bytes())["mcpServers"]["iotpatch"]["args"]

        def option(name):
            return args[args.index(name) + 1]

        mode = option("--mode")
        self.calls.append((mode, cmd[cmd.index("--model") + 1]))
        tools = RepairTools(option("--state-dir"), option("--target-binary"),
                            option("--webroot-dir"), mode=mode,
                            require_full_roles="--no-require-full-roles" not in args)
        if mode == "qa":
            self.qa_prompts.append(prompt)
            result = tools.submit_ep_suite(next(self.suites), "Independent regression suite")
            assert result["submitted"], result
        else:
            self.repair_prompts.append(prompt)
            if mode == "repair":
                sites = [A, B]
                limit = 8 if len(self.repair_prompts) == 1 else 64
                built = tools.compile_and_implant([
                    dict(site=site, mode="wrapper", source=_source(limit)) for site in sites
                ])
                if limit == 8:
                    self.narrow_sha = built["candidate_sha256"]
            else:
                assert mode == "text_repair"
                built = tools.propose_text_patch([dict(old="allow", new="deny")])
            assert built["check3_passed"], built
            assert tools.submit_candidate(built["candidate_id"], "Update behavior")["submitted"]
        stdout = "{}"
        if mode == "qa":
            index = len(self.qa_prompts)
            stdout = json.dumps({"num_turns": 3 * index, "total_cost_usd": 0.125 * index})
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")


@pytest.fixture
def qa_case(baseline_case):
    return replace(baseline_case, normal_probes=(), safety_probes=(), enable_phase0b_qa=True)


def _run(spec: PipelineCaseSpec, output: Path, agents: _Agents, **options):
    return run_end_to_end_pipeline(
        spec, output, CliAgentConfig(model="repair-m", qa_model="qa-m", **options),
        session_factory=agents.session_factory, cli_runner=agents,
    )


def _assert_causal_pass(result, guest, path):
    assert result.verdict == "PASS", result.fail_tags
    checks = result.rounds[-1].verdict.checks
    for name in ("check1", "check2", "check3", "causal_redeploy"):
        assert checks[name].passed
    assert (guest.rollbacks, guest.redeploys) == (1, 2)
    paths = ["/normal", path] if result.phase0b else [path]
    expected = [(digest, request) for digest in (result.phase0.baseline_sha256, result.final_candidate_sha256)
                for request in paths]
    assert guest.requests[-len(expected):] == expected


def test_binary_qa_retry_holdout_isolation_and_exact_replay(tmp_path, qa_case):
    spec = replace(qa_case, strict_sealed_holdout=False,
                   frozen_manifest=freeze(qa_case.firmae_config.image_path, A, B))
    agents = _Agents(_VACUOUS, _BINARY)
    out = tmp_path / "run"
    result = _run(spec, out, agents, max_rounds=2, qa_max_rounds=2)
    assert agents.calls == [("qa", "qa-m")] * 2 + [("repair", "repair-m")] * 2
    rejected = json.loads((out / "phase0b/round_01/frozen/baseline_evidence.json").read_bytes())
    assert not rejected["usable"] and not rejected["valid_baselines"]["typical"]["postcondition_ok"]
    assert "auth-wall" in agents.qa_prompts[1]
    qa = result.phase0b
    assert qa.usable and qa.rounds_used == 2
    assert (qa.qa_num_turns, qa.qa_total_cost_usd) == (9, 0.375)
    saved = json.loads((out / "phase0b/phase0b_artifacts.json").read_bytes())
    assert (saved["qa_num_turns"], saved["qa_total_cost_usd"]) == (9, 0.375)
    assert qa.suite_path.read_text() == _BINARY
    assert qa.holdout_case_ids == ("private_edge_73",)
    assert qa.reproduced_case_ids == ("observed", "variant")

    assert result.rounds_used == 2
    first, second = result.rounds
    assert first.verdict.fail_tags == ("FAIL_FUNCTIONAL",)
    reasons = first.verdict.checks["check2"].reasons
    assert reasons and all(reason.startswith("private_edge_73:") for reason in reasons)
    dev = json.loads((out / "round_01/phase2/dev_verdict.json").read_bytes())
    assert dev["verdict"] == "PASS"
    assert dev["checks"]["check2"]["details"]["case_ids"] == ["typical", "sibling"]
    feedback = first.feedback_for_next_round
    assert feedback and "Held-out" in feedback and feedback in agents.repair_prompts[1]
    for text in [feedback, *agents.repair_prompts]:
        assert "private_edge_73" not in text and "/limit-91" not in text
    assert agents.guests[-2].rollbacks == 0
    assert second.feedback_for_next_round is None
    _assert_causal_pass(result, agents.guests[-1], "/trigger")


@pytest.mark.parametrize(("name", "kind", "original", "suite"), [
    ("page.php", "php", '<?php $policy = "allow";\n', _VALID + _BOUNDARY + _POLICY),
    ("access.conf", "config", "policy=allow\n", _CONFIG),
], ids=["php", "config"])
def test_text_targets_and_http_redirect_refusal(tmp_path, qa_case, name, kind, original, suite):
    spec = replace(qa_case, target_rel=f"etc/{name}", vuln_class="access_control")
    spec.firmae_config.image_path.write_text(original)
    agents = _Agents(suite)
    out = tmp_path / "run"
    result = _run(spec, out, agents, max_rounds=1)
    assert agents.calls == [("qa", "qa-m"), ("text_repair", "repair-m")]
    assert result.phase0.target_binary.name == name
    assert result.phase0.target_binary.read_text() == original
    assert result.phase0b.usable and result.phase0b.reproduced_case_ids == ("observed",)
    assert result.rounds_used == 1
    assert result.rounds[0].phase1.submission.artifact_kind == kind
    assert result.final_candidate_path.read_text() == original.replace("allow", "deny")
    _assert_causal_pass(result, agents.guests[-1], "/protected")
    row, = result.rounds[0].verdict.checks["check3"].details["per_site"]
    assert row["artifact_kind"] == kind and row["syntax_checked"]
    trials = json.loads((out / "round_01/phase2/phase2_trials.json").read_bytes())
    observed = next(t for t in trials["safety_trials"] if t["case_id"] == "observed")
    assert observed["http"]["http_status"] == 302
    assert observed["expected_policy_denied"] and observed["policy_satisfied"]
    if kind == "config":
        evidence = json.loads(result.phase0b.calibrated_baseline_path.read_bytes())
        inventory = evidence["frozen_suite"]["inventory"]
        assert set(inventory["inapplicable_roles"]) == {"valid_boundary"}


def test_empty_holdout_stops_phase0b_before_calibration(tmp_path, qa_case):
    agents = _Agents(_VALID.split('@case("valid_sibling")')[0]
                     + '@case("invalid_repro")\ndef trigger(client): client.http("GET", "/trigger")\n')
    result = _run(replace(qa_case, qa_require_full_roles=False), tmp_path, agents, qa_max_rounds=1)
    assert result.fail_tag == "FAIL_EVIDENCE" and result.rounds_used == 0
    assert result.phase0b.issues == ("A non-empty holdout is required",)
    assert result.phase0b.calibrated_baseline_path is None


def test_unusable_phase0b_never_starts_repair(tmp_path, qa_case):
    agents = _Agents(_VACUOUS, _VACUOUS)
    out = tmp_path / "run"
    result = _run(qa_case, out, agents, qa_max_rounds=2)
    assert agents.calls == [("qa", "qa-m")] * 2
    assert not result.phase0b.usable and result.phase0b.rounds_used == 2
    assert any("auth-wall" in issue for issue in result.phase0b.issues)
    assert (result.verdict, result.fail_tag) == ("FAIL", "FAIL_EVIDENCE")
    assert result.rounds_used == 0 and result.rounds == ()
    assert result.final_candidate_path is None and not (out / "round_01").exists()


def test_legacy_normal_before_safety_and_second_probe_replay(tmp_path, baseline_case):
    spec = replace(baseline_case, safety_probes=(
        HttpProbeSpec("alternate", "GET", "/alternate"),
        HttpProbeSpec("observed", "GET", "/trigger"),
    ))
    agents = _Agents()
    result = _run(spec, tmp_path / "run", agents, max_rounds=1)
    assert result.phase0b is None and agents.calls == [("repair", "repair-m")]
    assert result.phase0.reproduced_safety_case_ids == (spec.safety_probes[1].case_id,)
    baseline, candidate = agents.guests
    paths = ["/ok", "/next", "/alternate", "/trigger"]
    assert baseline.requests == [(result.phase0.baseline_sha256, path) for path in paths]
    assert candidate.requests[:-2] == [(result.final_candidate_sha256, path) for path in paths]
    _assert_causal_pass(result, candidate, spec.safety_probes[1].path)
