"""Independent review across real MCP submissions and simulated guest sessions."""
from __future__ import annotations

import json
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from repair_tool.firmware import cli_patch_pipeline as pipeline
from repair_tool.firmware import phase2_verification as phase2
from repair_tool.firmware.custom_elf_patch import build_custom_elf_candidate
from repair_tool.firmware.iotpatch_mcp import RepairTools
from repair_tool.firmware.local_preservation import LocalPreservationVerdict
from repair_tool.firmware.runtime_observations import NvramEntry
from repair_tool.firmware.v3_verifier import (
    CLOSED_FAIL_TAGS, BinaryVerdict, CausalRedeployRecord, CheckResult, ReviewVerdict, adjudicate_binary_verdict,
)
from repair_tool.storage import sha
from scripts.package import collect_files
from test_pr4_endpoint_coverage import A
from test_pr6_cli_pipeline import baseline_case, valid_submission
from test_pr_q3b_phase2_state_machine import _Harness, _json, _trials, spec

_MARKDOWN = "  **etc/example.conf:1**\n\nPreserve the documented value.\n\n- Check `policy`  \n"


@pytest.fixture
def text_case(baseline_case):
    baseline_case.firmae_config.image_path.write_text("policy=allow\n")
    return replace(baseline_case, target_rel="etc/example.conf", enable_independent_reviewer=True,
                   enable_phase0b_qa=True, normal_probes=(), safety_probes=(), require_execution_witness=True)


class _ReviewAgents(_Harness):
    def __init__(self, *decisions, witness=()):
        super().__init__(*witness)
        self.decisions = iter(decisions)
        self.reviews = []

    def __call__(self, cmd, prompt, env, timeout, cwd):
        if cwd.name != "review":
            return super().__call__(cmd, prompt, env, timeout, cwd)
        config = _json(cwd / "mcp_config.json")
        args = config["mcpServers"]["iotpatch"]["args"]

        def option(name):
            return args[args.index(name) + 1]

        assert option("--mode") == "reviewer"
        assert "--extension-parent-suite" not in args and "--smoke-endpoint-config" not in args
        assert "--ghidra-index-dir" not in args and "--strict-mcp-config" in cmd
        assert cmd[cmd.index("--tools") + 1] == "" and "--no-session-persistence" in cmd
        assert "--resume" not in cmd and {"Read", "Write", "Bash", "Edit"} <= set(cmd)
        assert "holdout" not in prompt.lower() and "repair_entry" not in prompt
        assert "PYTHONPATH" not in env and "QA_SUITE" not in env
        summary = Path(option("--dev-summary"))
        assert summary == cwd.parent / "dev_summary.md" and not self.paths("sandbox_holdout")
        assert "dev_summary.md" in prompt and not summary.with_suffix(".json").exists()
        assert not summary.stat().st_mode & 0o222
        for hidden in ("private_edge_73", "ep_suite.py", "holdout_case_ids", "sealed-token", "@case("):
            assert hidden not in prompt and hidden not in summary.read_text()
            assert hidden not in json.dumps(config) and all(hidden not in v for v in env.values())
        tools = RepairTools(option("--state-dir"), option("--target-binary"), option("--webroot-dir"),
                            mode="reviewer", candidate_binary=option("--candidate"), dev_summary_path=summary)
        assert set(tools.active_tools()) <= {
            "inspect_webroot", "read_artifact_bytes", "read_target_text", "read_candidate_text",
            "read_patch_diff", "disassemble_window", "read_memory", "inspect_elf_overview",
            "search_strings", "list_functions", "find_xrefs", "decompile_function",
            "list_call_sites", "read_dev_summary", "submit_review"}
        assert set(tools.active_tools()["submit_review"][1]["properties"]) == {
            "decision", "candidate_sha256", "feedback"}
        for name in ("submit_candidate", "shell", "compile_and_implant", "propose_text_patch",
                     "sandbox_smoke_test", "apply_custom_elf_patch", "submit_ep_suite"):
            with pytest.raises(ValueError, match="Unknown tool"):
                tools.call(name, {})
        tools.call("inspect_elf_overview" if tools.artifact_kind == "elf" else "read_target_text", {})
        pair = tools.call("read_patch_diff", {})
        public = tools.call("read_dev_summary", {})
        assert public == summary.read_text(encoding="utf-8")
        assert public.startswith("# Dev Verification Summary\n")
        assert pair.startswith("# Patch Diff\n")
        assert ("## ELF byte edits" if tools.artifact_kind == "elf" else "```diff") in pair
        for line in (f"- Baseline SHA-256: {tools.digest}", f"- Candidate SHA-256: {tools.candidate_digest}"):
            assert line in pair.splitlines() and line in public.splitlines()
        self.reviews.append((cwd, cmd, public))
        action = next(self.decisions)
        if action == "timeout":
            raise subprocess.TimeoutExpired(cmd, timeout)
        if action == "exit":
            return subprocess.CompletedProcess(cmd, 1, "", "temporary CLI failure")
        if action == "error":
            return subprocess.CompletedProcess(cmd, 0, '{"is_error":true}', "")
        if action != "missing":
            tools.call("submit_review", dict(decision=action, candidate_sha256=tools.candidate_digest,
                                             feedback="" if action == "ACCEPT" else _MARKDOWN))
        return subprocess.CompletedProcess(cmd, 0, "{}", "")


def test_defaults_and_package(baseline_case):
    assert pipeline.PipelineCaseSpec.__dataclass_fields__["enable_independent_reviewer"].default is True
    with pytest.raises(TypeError):
        replace(baseline_case, enable_independent_reviewer=0)
    with pytest.raises(ValueError):
        pipeline.CliAgentConfig(reviewer_max_turns=0)
    root = Path(__file__).resolve().parents[1]
    skill = root / "skills/iot-patch-reviewer/SKILL.md"
    assert skill in collect_files(root) and "holdout" not in skill.read_text().lower()
    assert len(CLOSED_FAIL_TAGS) == 8


@pytest.mark.parametrize("failure", ["no_callback", "none", "dict", "decision", "baseline", "candidate",
                                     "file", "target", "empty_revision"])
def test_gate_rejects_missing_malformed_or_unbound(tmp_path, baseline_case, valid_submission, failure):
    agents = _Harness()
    case = replace(baseline_case, enable_independent_reviewer=True)
    initial = pipeline.run_phase0_baseline(case, tmp_path / "init", session_factory=agents.session_factory)

    def review(candidate, digest, summary, directory):
        assert candidate == valid_submission.candidate_path and digest == sha(candidate)
        assert "- Dev trials: 3" in summary.read_text() and directory.name == "review"
        result = ReviewVerdict("ACCEPT", digest, initial.baseline_sha256)
        if failure == "none":
            return None
        if failure == "dict":
            return result.to_dict()
        if failure == "decision":
            return replace(result, decision="accept")
        if failure == "empty_revision":
            return replace(result, decision="REVISE")
        if failure in ("candidate", "baseline"):
            return replace(result, **{failure + "_sha256": "a" * 64})
        (candidate if failure == "file" else initial.target_binary).write_bytes(b"changed")
        return result

    outcome = phase2.run_phase2_state_machine(
        case, initial, valid_submission, tmp_path / "phase2", session_factory=agents.session_factory,
        review_fn=None if failure == "no_callback" else review)
    assert outcome.dev_verdict.verdict == "PASS"
    assert outcome.verdict.fail_tags == ("FAIL_EVIDENCE",)
    assert not outcome.holdout_started and outcome.review_verdict is None
    assert not any(g.rollbacks for g in agents.guests)


def test_general_elf_verdict_only_interface(tmp_path, baseline_case):
    agents = _Harness()
    case = replace(baseline_case, enable_independent_reviewer=True, require_execution_witness=True)
    initial = pipeline.run_phase0_baseline(case, tmp_path / "init", session_factory=agents.session_factory)
    target = initial.target_binary
    built = build_custom_elf_candidate(target, tmp_path / "general", byte_edits=[dict(
        vaddr=A, expected_hex=target.read_bytes()[0x200:0x204].hex(), replacement_hex="0000a0e1")])
    record = tmp_path / "record.json"
    record.write_text(json.dumps(built["record"]))
    sub = pipeline.SubmissionRecord("general", built["candidate"], sha(built["candidate"]), record, None, (A,), "")

    def review(candidate, digest, summary, directory):
        assert "- Status: not_applicable" in summary.read_text()
        return ReviewVerdict("ACCEPT", digest, initial.baseline_sha256)

    verdict = phase2.run_phase2_independent_verify(
        case, initial, sub, tmp_path / "phase2", session_factory=agents.session_factory, review_fn=review)
    assert verdict.verdict == "PASS" and verdict.checks["review"].passed
    assert "execution_witness" not in verdict.checks and verdict.checks["causal_redeploy"].passed


def test_witness_extension_before_review(tmp_path, spec, monkeypatch):
    monkeypatch.setattr("test_pr8c2_phase0b_pipeline._source",
                        lambda limit: "int repair_entry(char *p){return !p[0];}")
    agents = _ReviewAgents("ACCEPT", witness=("missing", "pass"))
    result = agents.run(replace(spec, enable_independent_reviewer=True), tmp_path)
    assert result.verdict == "PASS", result.fail_tags
    (cwd, cmd, public), = agents.reviews
    assert cwd == tmp_path / "round_01/phase2/review"
    assert "- Dev trials: 6" in public and "- Status: passed" in public
    assert "Unguarded pointer" in public
    assert public.count("(allowed)") == 2 and "- Unexercised sites: none" in public
    assert cmd[cmd.index("--model") + 1] == pipeline.CliAgentConfig().model
    assert cmd[cmd.index("--max-turns") + 1] == "40"
    assert _trials(tmp_path)["qa_extended"] and _trials(tmp_path)["holdout_started"]
    assert agents.paths("sandbox_holdout").count("/private") == 1
    round_ = result.rounds[0]
    assert round_.verdict.checks["causal_redeploy"].passed
    assert pipeline.RoundResult.from_dict(round_.to_dict()) == round_


def test_revision_feedback_exactly_preserved(tmp_path, spec):
    agents = _ReviewAgents("REVISE", "ACCEPT", witness=("pass", "pass"))
    result = agents.run(replace(spec, enable_independent_reviewer=True), tmp_path, rounds=3)
    first, second = result.rounds
    assert first.verdict.fail_tags == ("FAIL_SAFETY",)
    assert pipeline.RoundResult.from_dict(first.to_dict()) == first
    assert first.feedback_for_next_round == _MARKDOWN == first.review_verdict.feedback
    assert agents.repair_prompts[1].endswith(_MARKDOWN + "\n")
    assert first.review_verdict.candidate_sha256 != second.review_verdict.candidate_sha256
    assert not _trials(tmp_path)["holdout_started"] and _trials(tmp_path, 2)["holdout_started"]
    assert _trials(tmp_path)["review_status"] == "REVISE"
    assert _json(tmp_path / "round_01/phase2/review_verdict.json") == first.review_verdict.to_dict()
    assert second.review_verdict.decision == "ACCEPT" and result.verdict == "PASS"
    assert sum(g.rollbacks for g in agents.guests) == 1


def test_text_review_isolated_and_bound(tmp_path, text_case, monkeypatch):
    agents = _ReviewAgents("ACCEPT")
    # Inject an advisory from Check 3 and unrelated private data in the trial
    # envelope. Only the explicit response metadata and safe advisory may pass.
    verify = phase2.verify_artifact_preservation
    collect = phase2.collect_candidate_trials

    def advisory(**kwargs):
        return replace(verify(**kwargs), safety_warnings=(
            "Changed line count 220 exceeds limit 200", "strncpy /sealed-token/ep_suite.py"))

    def contaminated(*args, **kwargs):
        inventory, normal, safety, details = collect(*args, **kwargs)
        for detail in details.values():
            detail.update(source="@case('sealed-token')", suite_path="/sealed-token/ep_suite.py")
            detail["execution"]["observations"][0]["response_text"] = "sealed-token"
        if normal:
            first = normal[0]
            normal[0] = replace(
                first, ignored_nvram_keys=("clock",),
                nvram_before=replace(first.nvram_before, keys={"clock": NvramEntry(1, "sha256", "a" * 64)}),
                nvram_after=replace(first.nvram_after, keys={"clock": NvramEntry(1, "sha256", "b" * 64)}))
        details["private_edge_73"] = {"source": "sealed-token"}
        return inventory, normal, safety, details

    monkeypatch.setattr(phase2, "verify_artifact_preservation", advisory)
    monkeypatch.setattr(phase2, "collect_candidate_trials", contaminated)
    monkeypatch.setenv("QA_SUITE", "sealed-token")
    monkeypatch.setenv("PYTHONPATH", "sealed-token")
    cfg = pipeline.CliAgentConfig(reviewer_model="independent", reviewer_max_turns=17,
                                  extra_env={"TEST_PATH": "sealed-token"}, disallowed_tools=(),
                                  extra_cli_args=("--resume", "other-session"))
    result = pipeline.run_end_to_end_pipeline(
        text_case, tmp_path, cfg, cli_runner=agents, session_factory=agents.session_factory)
    assert result.verdict == "PASS", result.fail_tags
    (cwd, cmd, public), = agents.reviews
    assert cmd[cmd.index("--model") + 1] == "independent" and cmd[cmd.index("--max-turns") + 1] == "17"
    assert "- Dev trials: 5" in public and public.count("- **") == 5
    assert "- Status: not_applicable" in public
    assert "Normal · HTTP 200" in public and "→ HTTP 200" in public and "(+0 B)" in public
    assert "Candidate raw NVRAM: persistent_disk, changed `clock`" in public
    assert "- Changed line count 220 exceeds limit 200\n- strncpy [private detail omitted]" in public
    review = _json(cwd.parent / "review_verdict.json")
    assert review == _trials(tmp_path)["review_verdict"] == result.rounds[0].review_verdict.to_dict()
    assert review["baseline_sha256"] == result.phase0.baseline_sha256
    assert review["candidate_sha256"] == sha(result.final_candidate_path)
    assert _trials(tmp_path)["holdout_started"] and result.rounds[0].verdict.checks["causal_redeploy"].passed
    old = result.rounds[0].to_dict()
    del old["review_verdict"]
    with pytest.raises(ValueError, match="review"):
        pipeline.RoundResult.from_dict(old)
    del old["verdict"]["checks"]["review"]
    assert pipeline.RoundResult.from_dict(old).review_verdict is None
    with pytest.raises(ValueError, match="review"):
        pipeline.RoundResult.from_dict({**old, "review_verdict": review})


@pytest.mark.parametrize("field,value", [
    ("decision", "REVISE"), ("decision", "INCONCLUSIVE"),
    ("baseline_sha256", "3" * 64), ("candidate_sha256", "3" * 64),
])
def test_stored_pass_requires_consistent_review(field, value):
    base, candidate = "1" * 64, "2" * 64
    review = ReviewVerdict("ACCEPT", candidate, base, "feedback")
    verdict = adjudicate_binary_verdict(
        baseline_sha256=base, candidate_sha256=candidate, structural_ok=True, review=review,
        check1=CheckResult("check1", True, None, (), {}), check2=CheckResult("check2", True, None, (), {}),
        check3=LocalPreservationVerdict(True, None, base, candidate, (), ()))
    phase1 = pipeline.Phase1RoundArtifacts(1, 0, 1, None, None, None, False, "", None)
    data = pipeline.RoundResult(1, phase1, verdict, None, review_verdict=review).to_dict()
    data["review_verdict"][field] = value
    with pytest.raises(ValueError, match="review"):
        pipeline.RoundResult.from_dict(data)
    data["verdict"]["checks"]["review"]["details"][field] = value
    with pytest.raises(ValueError, match="review"):
        BinaryVerdict.from_dict(data["verdict"])
    with pytest.raises(ValueError, match="review"):
        pipeline.RoundResult.from_dict(data)


def test_inconclusive_ends_repair(tmp_path, text_case):
    agents = _ReviewAgents("INCONCLUSIVE")
    result = agents.run(text_case, tmp_path, rounds=3)
    assert result.rounds_used == 1 and result.fail_tags == ("FAIL_EVIDENCE",)
    assert result.rounds[0].feedback_for_next_round is None
    assert result.rounds[0].review_verdict.decision == "INCONCLUSIVE"
    assert not _trials(tmp_path)["holdout_started"] and not agents.paths("sandbox_holdout")


def test_missing_cli_submission_is_evidence_failure(tmp_path, text_case):
    agents = _ReviewAgents("missing")
    result = agents.run(text_case, tmp_path, rounds=3)
    assert result.rounds_used == 1 and result.fail_tags == ("FAIL_EVIDENCE",)
    assert result.rounds[0].review_verdict is None and not _trials(tmp_path)["holdout_started"]
    checks = result.rounds[0].verdict.checks
    assert checks["check1"].passed and checks["check2"].passed and not checks["review"].passed
    assert pipeline.RoundResult.from_dict(result.rounds[0].to_dict()) == result.rounds[0]


def test_accepted_review_cannot_override_sealed_failure(tmp_path, text_case):
    agents = _ReviewAgents("ACCEPT")
    agents.reject_holdout = True
    result = agents.run(text_case, tmp_path, rounds=3)
    assert result.rounds_used == 1 and result.fail_tag == "FAIL_FUNCTIONAL"
    assert result.rounds[0].verdict.checks["review"].passed and _trials(tmp_path)["holdout_started"]
    assert pipeline.RoundResult.from_dict(result.rounds[0].to_dict()) == result.rounds[0]
    assert not any(g.rollbacks for g in agents.guests)


@pytest.mark.parametrize("first,second", [("exit", "ACCEPT"), ("timeout", "error")])
def test_bounded_cli_retry(tmp_path, text_case, first, second):
    agents = _ReviewAgents(first, second)
    result = agents.run(text_case, tmp_path, rounds=3)
    assert result.rounds_used == 1 and len(agents.repair_prompts) == 1
    assert [cwd.parent.name for cwd, _, _ in agents.reviews] == ["phase2", "phase2_retry"]
    assert not _trials(tmp_path)["holdout_started"] and _trials(tmp_path)["review_status"] == "infra_error"
    assert _json(tmp_path / "round_01/phase2/verdict.json")["fail_tags"] == ["FAIL_INFRA"]
    assert result.fail_tags == (() if second == "ACCEPT" else ("FAIL_INFRA",))


@pytest.mark.parametrize("decision,tag", [("REVISE", "FAIL_SAFETY"), ("INCONCLUSIVE", "FAIL_EVIDENCE")])
def test_review_requires_meaningful_feedback(decision, tag):
    base, candidate = "1" * 64, "2" * 64
    for blank in ("", " \t\n", None):
        with pytest.raises(ValueError, match="feedback is required for REVISE or INCONCLUSIVE"):
            ReviewVerdict(decision, candidate, base, blank)
    review = ReviewVerdict(decision, candidate, base, "reason")
    # Simulate a stale record constructed before the validation was added.
    object.__setattr__(review, "feedback", "  ")
    verdict = adjudicate_binary_verdict(
        baseline_sha256=base, candidate_sha256=candidate, structural_ok=True, review=review,
        check1=CheckResult("check1", True, None, (), {}), check2=CheckResult("check2", True, None, (), {}),
        check3=LocalPreservationVerdict(True, None, base, candidate, (), ()))
    assert verdict.fail_tags == (tag,)
    assert verdict.checks["review"].reasons == (f"Independent reviewer returned {decision}",)


@pytest.mark.parametrize("side", ["baseline", "candidate"])
@pytest.mark.parametrize("ep", [False, True])
def test_artifact_change_after_last_checks_fails_closed(
        tmp_path, baseline_case, spec, request, monkeypatch, side, ep):
    agents = _Harness("pass")
    original = phase2._Verification._finish_production

    def tamper(self, session, held):
        verdict = original(self, session, held)
        assert verdict.verdict == "PASS"
        path = self.submission.candidate_path if side == "candidate" else self.phase0.target_binary
        path.write_bytes(b"changed after final checks")
        return verdict

    monkeypatch.setattr(phase2._Verification, "_finish_production", tamper)
    if ep:
        result = agents.run(spec, tmp_path)
        verdict = result.rounds[0].verdict
        directory = tmp_path / "round_01/phase2"
        assert _trials(tmp_path)["holdout_started"]
    else:
        initial = pipeline.run_phase0_baseline(baseline_case, tmp_path / "init", session_factory=agents.session_factory)
        valid_submission = request.getfixturevalue("valid_submission")
        directory = tmp_path / "phase2"
        verdict = phase2.run_phase2_independent_verify(
            baseline_case, initial, valid_submission, directory, session_factory=agents.session_factory)
    assert verdict.fail_tags == ("FAIL_EVIDENCE",)
    assert "Baseline or candidate artifact changed during verification" in str(verdict.reasons)
    assert _json(directory / "verdict.json") == verdict.to_dict()


def test_closed_adjudication():
    base, candidate = "1" * 64, "2" * 64
    review = ReviewVerdict("ACCEPT", candidate, base)
    args = dict(baseline_sha256=base, candidate_sha256=candidate, structural_ok=True,
                check1=CheckResult("check1", True, None, (), {}),
                check2=CheckResult("check2", True, None, (), {}),
                check3=LocalPreservationVerdict(True, None, base, candidate, (), ()))
    assert "review" not in adjudicate_binary_verdict(**args).checks
    for field in ("baseline_sha256", "candidate_sha256"):
        verdict = adjudicate_binary_verdict(**args, review=replace(review, **{field: "3" * 64}))
        assert verdict.fail_tags == ("FAIL_EVIDENCE",)
        assert verdict.checks["review"].reasons == ("Independent review used a different artifact pair",)
    for field, value, tag in (
        ("check1", CheckResult("check1", False, "FAIL_SAFETY", ("unsafe",), {}), "FAIL_SAFETY"),
        ("check2", CheckResult("check2", False, "FAIL_FUNCTIONAL", ("regression",), {}), "FAIL_FUNCTIONAL"),
        ("check3", LocalPreservationVerdict(False, "FAIL_LOCAL_EQUIV", base, candidate, (), ("local",)),
         "FAIL_LOCAL_EQUIV"),
        ("causal_redeploy", CausalRedeployRecord(True, False, True, True), "FAIL_EVIDENCE"),
    ):
        verdict = adjudicate_binary_verdict(**{**args, field: value}, review=review)
        assert verdict.fail_tags == (tag,) and verdict.checks["review"].passed
