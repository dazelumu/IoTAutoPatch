"""Integration tests for the three-phase CLI repair and verification orchestrator."""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from repair_tool.arch.names import ARM32LE
from repair_tool.firmware.cli_patch_pipeline import (
    CliAgentConfig,
    HttpProbeSpec,
    PipelineCaseSpec,
    SubmissionRecord,
    _apply_baseline_liveness,
    _render_prior_attempt_markdown,
    build_cli_command,
    build_phase1_prompt,
    execute_probe_sequence,
    format_non_leaky_feedback,
    parse_env_file,
    run_end_to_end_pipeline,
    run_phase0_baseline,
    run_phase2_independent_verify,
)
from repair_tool.firmware.iotpatch_mcp import RepairTools
from repair_tool.firmware.local_preservation import LocalPreservationVerdict
from repair_tool.firmware.runtime_observations import (
    HttpObservation,
    MarkerObservation,
    NvramSnapshot,
    ServiceLivenessObservation,
)
from repair_tool.firmware.runtimes.firmae_authoritative import FirmAECaseConfig
from repair_tool.firmware.v3_verifier import CausalRedeployRecord, NormalTrialRecord, SafetyTrialRecord
from repair_tool.storage import sha
from test_pr4_endpoint_coverage import A, B, call_elf, freeze

CLEAN_NVRAM = NvramSnapshot(True, True, "ext4", "persistent_disk", False, {}, {})
ALIVE = ServiceLivenessObservation(True, True, True, (), True)
CRASHED = ServiceLivenessObservation(True, False, False, ("SIGSEGV",), False)
OK_HTTP = HttpObservation("GET", "/ok", 80, 200, 128, "ok" * 64, {}, "complete", True, False, 1.0, "http")
EOF_HTTP = HttpObservation("GET", "/trigger", 80, None, 0, "", {}, "eof_empty", False, False, 1.0, "http")
REJECT_HTTP = HttpObservation("GET", "/ok", 80, 403, 16, "denied" * 2, {}, "complete", True, False, 1.0, "http")


def _source(limit: int) -> str:
    return f"""int repair_entry(char *dst, const char *src) {{
    if (!dst || !src) return 1;
    for (unsigned i = 0; i < {limit}u; ++i) {{
        if (src[i] == 0) return 0;
    }}
    return 1;
}}"""


class _FakeSession:
    """In-memory FirmAE stand-in driving multi-round Phase 0 and Phase 2 checks."""

    def __init__(self, target_bytes: bytes, good_sha: str, bad_sha: str):
        self._baseline = target_bytes
        self._baseline_sha = sha_bytes(target_bytes)
        self._current_sha = self._baseline_sha
        self._good_sha = good_sha
        self._bad_sha = bad_sha
        self.rollbacks = 0
        self.redeploys = 0

    def extract_target_and_webroot(self, target_rel: str, out_dir: Path) -> dict:
        out_dir.mkdir(parents=True, exist_ok=True)
        target = out_dir / Path(target_rel).name
        target.write_bytes(self._baseline)
        web = out_dir / "webroot"
        web.mkdir(exist_ok=True)
        (web / "index.html").write_text("<input name='item' maxlength='32'>", encoding="utf-8")
        return {
            "target": str(target),
            "target_sha256": self._baseline_sha,
            "web_files": ["webroot/index.html"],
            "web_file_count": 1,
        }

    def start(self, **_kwargs):
        return self

    def snapshot_nvram(self):
        return CLEAN_NVRAM

    def serial_offset(self):
        return 0

    def serial_crash_signals(self, start_offset=0):
        return []

    def check_markers(self, paths):
        return MarkerObservation(True, True, False, {p: {"present": False, "size": None} for p in paths})

    def deliver_http(self, method: str, path: str, **_kwargs) -> HttpObservation:
        if "token_page" in path:
            return HttpObservation(
                method, path, 80, 200, 32, "csrf=TOK999", {"Set-Cookie": "sid=abc123; Path=/"},
                "complete", True, False, 1.0, "http",
            )
        if "trigger" in path:
            return EOF_HTTP if self._current_sha == self._baseline_sha else replace(OK_HTTP, path=path)
        if self._current_sha == self._bad_sha:
            return replace(REJECT_HTTP, path=path)
        return replace(OK_HTTP, path=path)

    def check_service_alive(self, **_kwargs) -> ServiceLivenessObservation:
        return ALIVE

    def replace_target_and_reboot(self, target_rel: str, candidate: Path, **_kwargs) -> dict:
        self._current_sha = sha(candidate)
        self.redeploys += 1
        return {"ok": True, "target": target_rel, "sha256": self._current_sha, "live_verified": True}

    def rollback_and_reboot(self, target_rel: str, **_kwargs) -> dict:
        self._current_sha = self._baseline_sha
        self.rollbacks += 1
        return {"ok": True, "target": target_rel, "sha256": self._baseline_sha, "live_verified": True}

    def close(self):
        pass


def sha_bytes(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def test_parse_env_file_and_cli_command(tmp_path: Path):
    env_file = tmp_path / ".env.local"
    env_file.write_text(
        '# comment\nexport FOO="bar baz"\nPLAIN=value123\nEMPTY=\n',
        encoding="utf-8",
    )
    assert parse_env_file(env_file) == {"FOO": "bar baz", "PLAIN": "value123", "EMPTY": ""}

    cfg = CliAgentConfig(
        cli_bin="/usr/bin/claude",
        model="glm-5.3",
        max_turns=35,
        permission_mode="bypassPermissions",
    )
    cmd = build_cli_command(cfg, tmp_path / "mcp.json")
    assert cmd[:8] == [
        "/usr/bin/claude", "-p", "--model", "glm-5.3", "--output-format", "json", "--max-turns", "35"
    ]
    assert "--strict-mcp-config" in cmd
    assert "--permission-mode" in cmd and "bypassPermissions" in cmd
    assert cmd[cmd.index("--disallowedTools") + 1:] == list(cfg.disallowed_tools)


def test_headless_cli_defaults_and_overrides(tmp_path):
    cfg = CliAgentConfig()
    assert cfg.cli_timeout_seconds == 1200.0
    cmd = build_cli_command(cfg, tmp_path / "mcp.json")
    blocked = cmd[cmd.index("--disallowedTools") + 1:]
    assert set(blocked) == {
        "WebSearch", "WebFetch", "Bash", "Edit", "Write", "NotebookEdit",
        "Read", "Glob", "Grep", "Agent", "LS",
        "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "TodoWrite",
    }
    custom = replace(cfg, disallowed_tools=(), cli_timeout_seconds=60.0)
    assert "--disallowedTools" not in build_cli_command(custom, tmp_path / "mcp.json")
    assert custom.cli_timeout_seconds == 60.0


def test_execute_probe_sequence_propagates_cookie_and_token():
    seen = []

    class _Recorder:
        def deliver_http(self, method, path, *, port=80, headers=None, body=None, **_kw):
            seen.append((method, path, dict(headers or {}), body))
            if path == "/token_page":
                return HttpObservation(
                    "GET", path, port, 200, 16, "<input value='T42'>",
                    {"Set-Cookie": "SESSION=s1; Path=/"}, "complete", True, False, 1.0, "http",
                )
            return OK_HTTP

    probe = HttpProbeSpec(
        case_id="auth-post",
        method="POST",
        path="/apply?tok={{csrf}}",
        body="tok={{csrf}}&val=hello",
        prerequisite_requests=(
            {"method": "GET", "path": "/token_page", "extract_regex": {"csrf": r"value='([^']+)'"}},
        ),
    )
    obs = execute_probe_sequence(_Recorder(), probe)
    assert obs.http_status == 200
    assert seen[1][1] == "/apply?tok=T42"
    assert seen[1][2]["Cookie"] == "SESSION=s1"
    assert seen[1][3] == b"tok=T42&val=hello"


@pytest.fixture
def baseline_case(tmp_path):
    """Provide two normal probes so a single failed observation can block repair."""
    image = tmp_path / "base"
    image.write_bytes(call_elf())
    return PipelineCaseSpec(
        case_id="baseline", vuln_class="buffer_overflow", endpoint="/apply",
        require_execution_witness=False, enable_independent_reviewer=False,
        target_rel="bin/service", firmware_sha256="1" * 64,
        firmae_config=FirmAECaseConfig(ARM32LE, "raw_scratch", image, tmp_path, "192.0.2.1"),
        case_brief="Check service availability.",
        safety_probes=(HttpProbeSpec("safety", "GET", "/trigger"),),
        normal_probes=(HttpProbeSpec("first", "GET", "/ok"), HttpProbeSpec("second", "GET", "/next")),
        normal_corpus_provenance="independent_business_spec",
    )


@pytest.fixture
def valid_submission(tmp_path, baseline_case, monkeypatch):
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"patched")
    patch = tmp_path / "patch.json"
    patch.write_text("{}")
    local = LocalPreservationVerdict(
        True, None, sha(baseline_case.firmae_config.image_path), sha(candidate), (), (),
    )
    monkeypatch.setattr("repair_tool.firmware.phase2_verification.verify_final_elf_preservation",
                        lambda **kwargs: local)
    return SubmissionRecord("test", candidate, sha(candidate), patch, tmp_path / "sources", (), "")


def test_prior_elf_sources_share_budget_and_close_fences(valid_submission):
    sub = replace(valid_submission, covered_sites=(A, B), summary="first pass " + "x" * 15000)
    sub.c_sources_path.write_text(json.dumps({
        str(A): "/* ```` */\n" + "a" * 15000, hex(B): "int second(void);",
    }))
    markdown = _render_prior_attempt_markdown(sub, Mock(), 2)
    assert len(markdown) <= 12000
    assert "Round 2" in markdown and "first pass" in markdown
    assert f"{A:#x}, {B:#x}" in markdown
    assert "`````c\n/* ```` */" in markdown and "\n`````\n" in markdown
    assert "truncated" in markdown and "```c\nint second(void);\n```" in markdown


@pytest.mark.parametrize("current_format", [False, True])
def test_prior_custom_elf_shows_only_locations_and_helper(valid_submission, current_format):
    helper = "int helper(void);"
    sub = valid_submission
    if current_format:
        sub.c_sources_path.write_text(json.dumps({0: helper}))
        record = {"declared_edits": [{"file_offset": 24, "site": A, "replacement_hex": "feedface"}]}
    else:
        sub = replace(sub, c_sources_path=None)
        record = {"byte_edits": [{"offset": 24, "vaddr": hex(A), "expected_hex": "feedface"}],
                  "helper_c_source": helper}
    sub.patch_record_path.write_text(json.dumps({**record, "private": "do not share"}))
    markdown = _render_prior_attempt_markdown(sub, Mock(), 1)
    assert "0x18" in markdown and hex(A) in markdown and f"```c\n{helper}\n```" in markdown
    assert "feedface" not in markdown and "do not share" not in markdown


def test_prior_text_diff_is_bounded_and_fenced(tmp_path, valid_submission):
    baseline = tmp_path / "original"
    baseline.write_text("old\n")
    sub = replace(valid_submission, artifact_kind="shell", c_sources_path=None)
    sub.candidate_path.write_text("new ```\n" + "y" * 20000)
    markdown = _render_prior_attempt_markdown(sub, Mock(target_binary=baseline), 1)
    assert "````diff\n--- baseline\n+++ candidate" in markdown
    assert "-old\n+new ```\n" in markdown and "\n````\n" in markdown
    assert "truncated" in markdown and len(markdown) <= 12000


@pytest.mark.parametrize("submitted", [True, False])
def test_timeout_preserves_last_submitted_attempt(
    tmp_path, baseline_case, valid_submission, monkeypatch, submitted,
):
    sub = replace(valid_submission, summary="first candidate", covered_sites=(A,))
    sub.c_sources_path.write_text(json.dumps({A: _source(8)}))
    monkeypatch.setattr("repair_tool.firmware.cli_patch_pipeline._load_submission",
                        Mock(side_effect=[sub if submitted else None, None, None]))
    done = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")
    runner = Mock(side_effect=[done, subprocess.TimeoutExpired("cli", 1), done])
    result = run_end_to_end_pipeline(
        baseline_case, tmp_path / "run", CliAgentConfig(max_rounds=3), cli_runner=runner,
        session_factory=lambda *_: _FakeSession(call_elf(), "good", sub.candidate_sha256),
    )
    first, second, third = (call.args[1] for call in runner.call_args_list)
    assert "first candidate" not in first
    assert result.rounds[1].verdict.fail_tag == "FAIL_GENERATION"
    if submitted:
        assert result.rounds[0].verdict.fail_tag == "FAIL_FUNCTIONAL"
        attempt = _render_prior_attempt_markdown(sub, result.phase0, 1)
        for prompt in (second, third):
            assert result.rounds[0].feedback_for_next_round in prompt
            assert attempt in prompt and _source(8) in prompt
        assert "Round 2 exited without submitting" in third and "submit earlier" in third
    else:
        assert "FAIL_GENERATION" in second and "FAIL_GENERATION" in third
        assert "first candidate" not in third


def test_production_requires_a_holdout_by_default(baseline_case):
    assert baseline_case.require_nonempty_holdout is True
    with pytest.raises(TypeError, match="require_nonempty_holdout"):
        replace(baseline_case, require_nonempty_holdout="false")


@pytest.mark.parametrize("delay", [-0.01, float("nan"), float("inf"), -float("inf"), True, "1", None])
def test_invalid_probe_delay(delay):
    with pytest.raises(ValueError, match="post_probe_settle_seconds"):
        HttpProbeSpec("normal", "GET", "/ok", post_probe_settle_seconds=delay)


def test_settle_after_each_probe_before_observations(
    tmp_path, baseline_case, valid_submission, monkeypatch,
):
    assert baseline_case.normal_probes[0].post_probe_settle_seconds == 0.0
    spec = replace(
        baseline_case, marker_paths=("/tmp/marker",),
        normal_probes=(replace(baseline_case.normal_probes[0], post_probe_settle_seconds=0.5,
                               prerequisite_requests=({"path": "/token_page"},)),),
        safety_probes=(replace(baseline_case.safety_probes[0], post_probe_settle_seconds=3),),
    )
    session = Mock(wraps=_FakeSession(
        spec.firmae_config.image_path.read_bytes(), valid_submission.candidate_sha256, "bad",
    ))
    session.sleep = Mock()
    monkeypatch.setattr("repair_tool.firmware.cli_patch_pipeline.time.sleep", session.sleep)
    phase0 = run_phase0_baseline(spec, tmp_path / "phase0", session_factory=lambda *_: session)
    verdict = run_phase2_independent_verify(
        spec, phase0, valid_submission, tmp_path / "phase2", session_factory=lambda *_: session,
    )
    assert verdict.checks["causal_redeploy"].passed
    events = [args[1] if name == "deliver_http" else args[0] if name == "sleep" else name
              for name, args, _ in session.method_calls
              if name in {"deliver_http", "sleep", "check_markers", "check_service_alive",
                          "snapshot_nvram", "serial_offset", "serial_crash_signals"}]
    normal = ["serial_offset", "/token_page", "/ok", 0.5]
    safety = ["serial_offset", "/trigger", 3, "check_markers", "check_service_alive"]
    assert events == [
        "snapshot_nvram", *normal, "serial_crash_signals", *safety,  # baseline
        "snapshot_nvram", *normal, "check_service_alive", "snapshot_nvram",
        "snapshot_nvram", *safety, "snapshot_nvram",
        *safety, "snapshot_nvram", *safety, "snapshot_nvram",  # rollback and redeploy
    ]


def test_baseline_learns_only_usable_normal_probe_signals(tmp_path, baseline_case):
    session = _FakeSession(baseline_case.firmae_config.image_path.read_bytes(), "good", "bad")
    session.serial_offset = Mock(side_effect=[10, 20, 30])
    session.deliver_http = Mock(side_effect=[EOF_HTTP, OK_HTTP, EOF_HTTP])
    session.serial_crash_signals = Mock(return_value=[
        {"signal_name": name} for name in ("SIGSEGV", "SIGABRT", "SIGSEGV")
    ])
    phase0 = run_phase0_baseline(baseline_case, tmp_path, session_factory=lambda *_: session)
    session.serial_crash_signals.assert_called_once_with(start_offset=20)
    assert phase0.baseline_normal_serial_signals == ("SIGABRT", "SIGSEGV")
    saved = json.loads((tmp_path / "phase0_artifacts.json").read_text())
    assert saved["baseline_normal_serial_signals"] == ["SIGABRT", "SIGSEGV"]


@pytest.mark.parametrize("vuln_class,signals,remaining", [
    ("command_injection", ("SIGSEGV",), ()),
    ("command_injection", ("SIGSEGV", "SIGBUS"), ("SIGBUS",)),
    ("command_injection", ("Kernel panic",), ("Kernel panic",)),
    ("buffer_overflow", ("SIGSEGV",), ("SIGSEGV",)),
])
def test_candidate_liveness_against_baseline(tmp_path, baseline_case, valid_submission,
                                             vuln_class, signals, remaining):
    spec = replace(baseline_case, vuln_class=vuln_class, marker_paths=("/tmp/marker",),
                   process_name="mini_httpd")
    session = _FakeSession(
        spec.firmae_config.image_path.read_bytes(), valid_submission.candidate_sha256, "bad",
    )
    session.serial_crash_signals = Mock(return_value=[{"signal_name": "SIGSEGV"}])
    present = MarkerObservation(True, True, True, {"/tmp/marker": {"present": True, "size": 0}})
    absent = session.check_markers(spec.marker_paths)
    session.check_markers = Mock(side_effect=[present, absent, present, absent])
    phase0 = run_phase0_baseline(spec, tmp_path / "phase0", session_factory=lambda *_: session)
    assert phase0.baseline_defect_reproduced
    live = ServiceLivenessObservation(True, True, True, signals, False)
    session.check_service_alive = Mock(return_value=live)
    verdict = run_phase2_independent_verify(
        spec, phase0, valid_submission, tmp_path / "phase2", session_factory=lambda *_: session,
    )
    assert verdict.verdict == ("FAIL" if remaining else "PASS")
    assert verdict.checks["check1"].passed == verdict.checks["check2"].passed == (not remaining)
    trials = json.loads((tmp_path / "phase2" / "phase2_trials.json").read_text())
    for trial in trials["safety_trials"] + trials["normal_trials"]:
        assert trial["liveness"]["serial_crash_signals"] == list(remaining)
    if not remaining:
        assert verdict.checks["causal_redeploy"].passed


@pytest.mark.parametrize("signal", ["Kernel panic", "Unhandled kernel", "do_page_fault"])
def test_kernel_faults_remain_fatal_even_in_baseline(signal):
    live = ServiceLivenessObservation(True, True, None, (signal,), False)
    assert _apply_baseline_liveness(
        live, vuln_class="command_injection", baseline_normal_signals=(signal,),
    ) == live


@pytest.mark.parametrize("http,process,alive", [
    (True, None, True), (False, True, False), (True, False, False),
])
def test_baseline_signals_cannot_override_failed_probes(http, process, alive):
    live = ServiceLivenessObservation(True, http, process, ("SIGSEGV",), False)
    result = _apply_baseline_liveness(
        live, vuln_class="command_injection", baseline_normal_signals=("SIGSEGV",),
    )
    assert result.service_alive_after is alive
    assert result.serial_crash_signals == (() if alive else ("SIGSEGV",))


@pytest.mark.parametrize("second,safety", [
    (OK_HTTP, OK_HTTP),
    (replace(OK_HTTP, timed_out=True, receive="timeout"), EOF_HTTP),
    (replace(OK_HTTP, transport_ok=False), EOF_HTTP),
    (replace(OK_HTTP, http_status=None), EOF_HTTP),
    (replace(OK_HTTP, http_status=500), EOF_HTTP),
    (replace(OK_HTTP, http_status=503), EOF_HTTP),
], ids=["no-reproduction", "timeout", "transport", "no-status", "500", "503"])
def test_unusable_baseline_skips_cli(tmp_path, baseline_case, second, safety, monkeypatch):
    """Persist the failed baseline without creating a round or starting the CLI."""
    session = _FakeSession(baseline_case.firmae_config.image_path.read_bytes(), "good", "bad")
    session.deliver_http = Mock(side_effect=[OK_HTTP, second, safety])
    runner = Mock(side_effect=AssertionError("Phase 1 must not run"))
    sleep = Mock()
    monkeypatch.setattr("repair_tool.firmware.cli_patch_pipeline.time.sleep", sleep)
    output = tmp_path / "run"
    result = run_end_to_end_pipeline(
        baseline_case, output, CliAgentConfig(), session_factory=lambda *_: session, cli_runner=runner,
    )
    runner.assert_not_called()
    sleep.assert_not_called()
    assert not (output / "round_01").exists()
    assert result.phase0.baseline_defect_reproduced is (safety is EOF_HTTP)
    assert result.verdict == "FAIL" and result.fail_tag == "FAIL_INFRA"
    assert result.fail_tags == ("FAIL_INFRA",)
    assert result.rounds_used == 0 and result.rounds == ()
    assert result.final_candidate_path is None and result.final_candidate_sha256 is None
    assert json.loads((output / "pipeline_result.json").read_text()) == result.to_dict()


@pytest.mark.parametrize("required,status", [(False, 503), (True, 499)])
def test_baseline_opt_out_and_usable_status(tmp_path, baseline_case, required, status):
    """Allow repair for a usable 4xx response or an explicit opt-out."""
    session = _FakeSession(baseline_case.firmae_config.image_path.read_bytes(), "good", "bad")
    session.deliver_http = Mock(side_effect=[
        OK_HTTP, replace(OK_HTTP, http_status=status), EOF_HTTP if required else OK_HTTP,
    ])
    runner = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="{}", stderr=""))
    result = run_end_to_end_pipeline(
        replace(baseline_case, require_baseline_usable=required), tmp_path / "run",
        CliAgentConfig(max_rounds=1), session_factory=lambda *_: session, cli_runner=runner,
    )
    runner.assert_called_once()
    assert result.rounds_used == 1


@pytest.mark.parametrize("retry_passes", [True, False], ids=["recovered", "persistent"])
def test_phase2_infra_retries_same_submission_once(
    tmp_path, baseline_case, valid_submission, monkeypatch, retry_passes,
):
    runner = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="{}", stderr=""))
    monkeypatch.setattr("repair_tool.firmware.cli_patch_pipeline._load_submission",
                        lambda _: valid_submission)
    from repair_tool.firmware.phase2_verification import run_phase2_state_machine
    verify = Mock(wraps=run_phase2_state_machine)
    monkeypatch.setattr("repair_tool.firmware.cli_patch_pipeline.run_phase2_state_machine", verify)

    def session_factory(spec, sandbox):
        session = _FakeSession(spec.firmae_config.image_path.read_bytes(),
                               valid_submission.candidate_sha256, "bad")
        if sandbox.parent.name == "phase2" or not retry_passes:
            session.replace_target_and_reboot = Mock(side_effect=TimeoutError("boot timed out"))
        return session

    output = tmp_path / "run"
    result = run_end_to_end_pipeline(
        baseline_case, output, CliAgentConfig(max_rounds=3),
        session_factory=session_factory, cli_runner=runner,
    )

    runner.assert_called_once()
    assert result.rounds_used == 1
    assert verify.call_count == 2
    assert all(call.args[2] is valid_submission for call in verify.call_args_list)
    first, retry = [output / "round_01" / name for name in ("phase2", "phase2_retry")]
    assert json.loads((first / "verdict.json").read_text())["fail_tags"] == ["FAIL_INFRA"]
    assert json.loads((retry / "verdict.json").read_text()) == result.rounds[0].verdict.to_dict()
    assert result.verdict == ("PASS" if retry_passes else "FAIL")
    assert result.fail_tag == (None if retry_passes else "FAIL_INFRA")
    assert result.fail_tags == (() if retry_passes else ("FAIL_INFRA",))


def test_two_round_pipeline_non_leaky_feedback_and_causal_pass(tmp_path: Path, monkeypatch, baseline_case):
    arm_clang = bool(
        shutil.which("clang")
        and "arm " in subprocess.run(["clang", "-print-targets"], capture_output=True, text=True).stdout
    )
    if not arm_clang:
        return

    target_bytes = call_elf()
    base_elf = tmp_path / "base_elf"
    base_elf.write_bytes(target_bytes)
    manifest = freeze(base_elf, A, B)

    # Pre-compute the two candidate digests via RepairTools so the fake VM knows which fails Check 2.
    secret_normal_query = "SECRET_NORMAL_PAYLOAD_999"
    spec = replace(
        baseline_case,
        case_id="CASE-01",
        vuln_class="buffer_overflow",
        endpoint="/apply",
        target_rel="bin/service",
        firmware_sha256="1" * 64,
        firmae_config=FirmAECaseConfig(
            arch=ARM32LE,
            image_source="raw_scratch",
            image_path=base_elf,
            kernel_dir=tmp_path,
            guest_ip="192.0.2.1",
            host_cidr="192.0.2.2/24",
        ),
        case_brief="Two strcpy calls in /apply handler need verified bounds checks.",
        safety_probes=(HttpProbeSpec("trig-1", "GET", "/trigger?x=long"),),
        normal_probes=(HttpProbeSpec("norm-1", "GET", f"/ok?q={secret_normal_query}"),),
        normal_corpus_provenance="independent_business_spec",
        frozen_manifest=manifest,
        enable_causal_redeploy=True,
        post_ready_settle_seconds=0.25,
    )

    built_hashes: dict[int, str] = {}
    prompts_seen: list[str] = []

    def fake_cli_runner(cmd, prompt, env, timeout, cwd):
        prompts_seen.append(prompt)
        assert secret_normal_query not in prompt
        mcp_cfg = json.loads((cwd / "mcp_config.json").read_text(encoding="utf-8"))
        args = mcp_cfg["mcpServers"]["iotpatch"]["args"]
        state_dir = Path(args[args.index("--state-dir") + 1])
        target_bin = Path(args[args.index("--target-binary") + 1])
        web_dir = Path(args[args.index("--webroot-dir") + 1])
        tools = RepairTools(state_dir, target_bin, web_dir)
        round_no = len(prompts_seen)
        src = _source(8 if round_no == 1 else 64)
        built = tools.compile_and_implant([
            {"site": A, "mode": "wrapper", "source": src},
            {"site": B, "mode": "wrapper", "source": src},
        ])
        assert built["check3_passed"], built
        built_hashes[round_no] = built["candidate_sha256"]
        tools.submit_candidate(built["candidate_id"], f"round {round_no} patch")
        payload = json.dumps({"num_turns": 4, "total_cost_usd": 0.02, "is_error": False, "result": "ok"})
        return subprocess.CompletedProcess(cmd, 0, stdout=payload, stderr="")

    sessions: list[_FakeSession] = []

    def session_factory(_spec, _sandbox):
        sess = _FakeSession(
            target_bytes,
            good_sha=built_hashes.get(2, "none"),
            bad_sha=built_hashes.get(1, "none"),
        )
        sessions.append(sess)
        return sess

    waits = []

    def record_wait(seconds):
        waits.append((seconds, len(sessions), sessions[-1].redeploys, sessions[-1].rollbacks))

    monkeypatch.setattr("repair_tool.firmware.cli_patch_pipeline.time.sleep", record_wait)
    result = run_end_to_end_pipeline(
        spec,
        tmp_path / "run_out",
        CliAgentConfig(max_turns=20, max_rounds=3),
        session_factory=session_factory,
        cli_runner=fake_cli_runner,
    )
    assert result.verdict == "PASS"
    assert waits == [
        (0.25, 1, 0, 0),  # baseline
        (0.25, 2, 1, 0),  # first candidate
        (0.25, 3, 1, 0),  # second candidate
        (0.25, 3, 1, 1),  # rollback
        (0.25, 3, 2, 1),  # redeploy
    ]
    assert result.fail_tag is None
    assert result.rounds_used == 2
    assert result.rounds[0].verdict.fail_tag == "FAIL_FUNCTIONAL"
    assert secret_normal_query not in (result.rounds[0].feedback_for_next_round or "")
    assert "FAIL_FUNCTIONAL" in prompts_seen[1]
    assert result.rounds[1].verdict.checks["causal_redeploy"].passed
    assert sessions[-1].rollbacks == 1 and sessions[-1].redeploys == 2
    saved = json.loads((tmp_path / "run_out" / "pipeline_result.json").read_text(encoding="utf-8"))
    assert saved["verdict"] == "PASS"
    for index, status in [(1, 403), (2, 200)]:
        phase2 = tmp_path / "run_out" / f"round_{index:02d}" / "phase2"
        assert (phase2 / "verdict.json").is_file()
        trials = json.loads((phase2 / "phase2_trials.json").read_text(encoding="utf-8"))
        safety, = trials["safety_trials"]
        normal, = trials["normal_trials"]
        assert SafetyTrialRecord.from_dict(safety).nvram_after == CLEAN_NVRAM
        pair = NormalTrialRecord.from_dict(normal)
        assert pair.baseline_http.http_status == 200 and pair.patched_http.http_status == status
        assert pair.liveness == ALIVE
        if index == 1:
            assert trials["causal_redeploy"] is None
        else:
            assert trials["causal_redeploy"] == CausalRedeployRecord(
                True, True, True, True, redeploy_fault_blocked=True).to_dict()

    class InterruptedSession(_FakeSession):
        def rollback_and_reboot(self, *args, **kwargs):
            raise TimeoutError("rollback timed out")

    interrupted = tmp_path / "interrupted"
    verdict = run_phase2_independent_verify(
        spec, result.phase0, result.rounds[-1].phase1.submission, interrupted,
        session_factory=lambda *_: InterruptedSession(target_bytes, built_hashes[2], built_hashes[1]),
    )
    assert verdict.fail_tag == "FAIL_INFRA"
    partial = json.loads((interrupted / "phase2_trials.json").read_text(encoding="utf-8"))
    assert partial == {**trials, "causal_redeploy": None}


def test_role_specific_env_files(tmp_path: Path, baseline_case) -> None:
    """Allow QA and reviewer sessions to use independent API env files."""
    from repair_tool.firmware.cli_patch_pipeline import Phase0Artifacts, run_independent_review, run_phase0b_qa_synthesis

    repair_env = tmp_path / "repair.env"
    qa_env = tmp_path / "qa.env"
    rev_env = tmp_path / "rev.env"
    repair_env.write_text("ANTHROPIC_BASE_URL=https://repair.invalid\n", encoding="utf-8")
    qa_env.write_text("ANTHROPIC_BASE_URL=https://qa.invalid\n", encoding="utf-8")
    rev_env.write_text("ANTHROPIC_BASE_URL=https://reviewer.invalid\n", encoding="utf-8")

    spec = baseline_case
    target = tmp_path / "target.sh"
    cand = tmp_path / "cand.sh"
    web = tmp_path / "web"
    web.mkdir()
    target.write_text("echo old\n", encoding="utf-8")
    cand.write_text("echo new\n", encoding="utf-8")
    b_sha = sha_bytes(target.read_bytes())
    c_sha = sha_bytes(cand.read_bytes())
    phase0 = Phase0Artifacts(target, web, b_sha, {}, {}, CLEAN_NVRAM, True, 0)
    summary_md = tmp_path / "dev_summary.md"
    summary_md.write_text(
        f"# Dev Verification Summary\n\n- Baseline SHA-256: `{b_sha}`\n- Candidate SHA-256: `{c_sha}`\n",
        encoding="utf-8",
    )

    seen: list[tuple[str, str]] = []

    def fake_runner(cmd, prompt, env, timeout, cwd):
        seen.append((cmd[cmd.index("--model") + 1], env.get("ANTHROPIC_BASE_URL", "")))
        if "review" in cwd.name:
            state = cwd / "mcp_state"
            state.mkdir(parents=True, exist_ok=True)
            (state / "review_submission.json").write_text(json.dumps({
                "decision": "ACCEPT", "feedback": "ok",
                "baseline_sha256": b_sha, "candidate_sha256": c_sha,
            }), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"is_error": False, "result": "ok"}), "")

    cfg = CliAgentConfig(
        model="repair-m", qa_model="qa-m", reviewer_model="rev-m",
        env_file=repair_env, qa_env_file=qa_env, reviewer_env_file=rev_env,
        qa_max_rounds=1,
    )
    run_phase0b_qa_synthesis(spec, phase0, tmp_path / "qa_out", cfg, cli_runner=fake_runner)
    run_independent_review(
        spec, phase0, tmp_path / "review_out", cfg,
        candidate_path=cand, candidate_sha256=c_sha, dev_summary_path=summary_md,
        cli_runner=fake_runner,
    )
    assert seen == [
        ("qa-m", "https://qa.invalid"),
        ("rev-m", "https://reviewer.invalid"),
    ]
