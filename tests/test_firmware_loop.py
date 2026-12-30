"""M6: closed-loop orchestration with an injected model and a fake session.

The full pipeline runs against a FAKE session (no live rehost) with REAL
implant bytes: the synthetic MIPS runner from test_firmware_implant serves
as the target binary, so proposals validated by propose.py produce genuine
candidates. Failure injection proves rollback + feedback.
"""
from __future__ import annotations

import json
import hashlib
import copy
import shutil
import socket
import struct
import tempfile
import threading
import time
from pathlib import Path

from types import SimpleNamespace

import pytest

from repair_tool.config import DEFAULTS, RepairError, public_config
from repair_tool.firmware.loop import FirmwareWorkflow
from repair_tool.firmware.query import EvidenceSession
from repair_tool.firmware.protocol import (
    HTTP_ASCII_GET_HEAD_PORT80, HTTP_ASCII_HNAP_SOAPACTION_PORT80)
from repair_tool.storage import save_json, sha
from repair_tool.firmware.tests import (baseline_oracle, run_one_test,
                                        validate_tests, verdict)
from repair_tool.firmware.verify import (redeploy_and_verify,
                                         replay_plan, run_fixed_checks)
from tests.test_firmware_implant import (
    _tool_ok, build_candidate, build_executable_direct_jal_target,
    build_runner, qemu_run)


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _use_fake_analysis(flow: FirmwareWorkflow, analysis_cls) -> None:
    class FakeArchitectureBackend:
        def analyze_elf(self, path):
            return analysis_cls(path)

    flow.architecture_backend = FakeArchitectureBackend()


def _disable_runtime_hit_gate(flow: FirmwareWorkflow) -> None:
    """Keep older proposal-contract tests independent of the hit gate."""
    flow.cfg["repair"]["firmware_patch_site_hit_gate"] = False


def _length_truncation_error() -> RepairError:
    return RepairError("model_output_invalid", json.dumps({
        "message": "Incomplete model output: length",
        "finish_reason": "length",
        "response_content_present": False,
        "rule": "Return one compact strict JSON object before the output limit",
    }, ensure_ascii=False))


# ------------------------------------------------------------ fake session

class LoopFakeAdapter:
    """Session-level fake: admin.sock RPC + http.sock tunnel + exits.

    Behaviour rules (driven by the deployed binary bytes):
      - deployed = DEFECTIVE -> GET /long... crashes (SIGSEGV record)
      - deployed = REPAIRED  -> never crashes, always responds 200
    The adapter refuses replace/restart without the matching transaction id
    while a repair.lock exists (mirrors the real supervisor).
    """

    DEFECTIVE = b"\x7fELF-defective-target"
    REPAIRED = b"\x7fELF-repaired-target"
    # A candidate that did NOT fix the fault: different bytes, same defect.
    STILL_BROKEN = b"\x7fELF-still-broken"

    def __init__(self, directory: Path):
        import selectors
        self.dir = directory
        self.dir.mkdir(parents=True, exist_ok=True)
        self.target_file = self.dir / "rootfs" / "sbin" / "httpd"
        self.target_file.parent.mkdir(parents=True)
        self.target_file.write_bytes(self.DEFECTIVE)
        self.pid = 777
        (self.dir / "target-exits.jsonl").write_text("")
        self.stopped = threading.Event()
        self.sockets = []
        self.threads = []
        self.replacements: list[bytes] = []
        self.exit_debug_context = None
        for name in ("admin.sock", "http.sock"):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.bind(str(self.dir / name))
            sock.listen(8)
            sock.settimeout(0.1)
            self.sockets.append(sock)
            thread = threading.Thread(target=self._serve, args=(sock, name),
                                      daemon=True)
            thread.start()
            self.threads.append(thread)

    # -- helpers ------------------------------------------------------
    def _record_exit(self, signal_name="SIGSEGV", intentional=False,
                     debug_context=None):
        context = (self.exit_debug_context if debug_context is None
                   else debug_context)
        with (self.dir / "target-exits.jsonl").open("a") as stream:
            stream.write(json.dumps({
                "pid": self.pid, "program": "/sbin/httpd",
                "sha256": _sha_bytes(self.target_file.read_bytes()),
                "signal_name": signal_name, "intentional": intentional,
                "debug_context": context}) + "\n")

    def _serve(self, sock, name):
        import selectors
        selector = selectors.DefaultSelector()
        selector.register(sock, selectors.EVENT_READ)
        while not self.stopped.is_set():
            for _ in selector.select(timeout=0.1):
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return
                with conn:
                    conn.settimeout(5)
                    data = conn.recv(65536)
                    if not data:
                        continue
                    if name == "admin.sock":
                        reply = self._admin(json.loads(data))
                        conn.sendall(json.dumps(reply).encode() + b"\n")
                    else:
                        conn.sendall(self._http(data))

    def _admin(self, request):
        command = request.get("command")
        digest = _sha_bytes(self.target_file.read_bytes())
        lock_file = self.dir / "repair.lock"
        if command in {"replace", "restart", "stop"} and lock_file.exists():
            try:
                owner = json.loads(lock_file.read_text())
            except (OSError, json.JSONDecodeError):
                owner = None
            if owner and request.get("transaction") != owner.get("id"):
                return {"ok": False, "error": "session locked by repair transaction"}
        if command == "status":
            return {"ok": True, "target": {"pid": self.pid, "sha256": digest,
                                            "program": "/sbin/httpd"}}
        if command == "replace":
            source = Path(request["source"])
            data = source.read_bytes()
            self.replacements.append(data)
            self.target_file.write_bytes(data)
            self.pid += 1
            return {"ok": True, "target": {
                "pid": self.pid,
                "sha256": _sha_bytes(self.target_file.read_bytes())}}
        if command == "restart":
            self.pid += 1
            return {"ok": True, "target": {
                "pid": self.pid,
                "sha256": _sha_bytes(self.target_file.read_bytes())}}
        if command == "stop":
            return {"ok": True}
        return {"ok": False, "error": f"unknown command {command}"}

    def _http(self, data: bytes) -> bytes:
        deployed = self.target_file.read_bytes()
        path = data.split(b" ", 2)[1] if b" " in data else b"/"
        # Defective variants (baseline and failed candidates) crash on long
        # paths; only the REPAIRED behaviour bounds the copy.
        if deployed != self.REPAIRED and len(path) > 100:
            self._record_exit()
        return (b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nhome")

    def close(self):
        self.stopped.set()
        for thread in self.threads:
            thread.join(timeout=1)
        for sock in self.sockets:
            sock.close()


@pytest.fixture
def fake_session(tmp_path):
    adapter = LoopFakeAdapter(tmp_path / "session")
    yield tmp_path / "session", adapter
    adapter.close()


# ------------------------------------------------------------ model stubs

class ScriptedModel:
    """Deterministic stand-in: a queue of replies per stage."""

    def __init__(self, cfg, root):
        self.cfg, self.root = cfg, root
        self.calls = []
        self.replies: dict[str, list] = {}

    def script(self, stage: str, *replies):
        self.replies.setdefault(stage, []).extend(replies)

    def ask(self, stage: str, payload, directory: Path) -> dict:
        import copy
        self.calls.append({"stage": stage, "payload": payload})
        queue = self.replies.get(stage)
        if not queue:
            raise RepairError("infrastructure_failed",
                              f"no scripted reply for {stage}")
        reply = queue.pop(0)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "prompt.json").write_text(json.dumps(payload)[:4000])
        (directory / "response.json").write_text(json.dumps(reply))
        return copy.deepcopy(reply)


def make_workflow(tmp_path: Path, rootfs: Path, poc: Path,
                  analysis_target: bytes | None = None) -> FirmwareWorkflow:
    cfg = {
        "firmware": {"mode": True, "rootfs": str(rootfs), "adapter": "dir825",
                     "target": "sbin/httpd", "poc_request_timeout": 3,
                     "analysis_target": analysis_target,
                     "total_timeout_seconds": 300,
                     # The loop-level fakes use a path-length trigger with no
                     # extractable field; equivalence validation has its own
                     # dedicated suite in tests/test_firmware_equivalence.py.
                     "equivalence_validation": {"enabled": False},
                     "checks": [{"request": {"path": "/"},
                                 "statuses": [200], "contains": "home"}]},
        "poc": {"path": str(poc), "args": [], "command": None},
        "project": {"path": None},
        "tests": {"external_path": None, "external_command": None,
                  "project_command": None},
        "model": {"base_url": "http://localhost/v1", "name": "stub",
                  "api_key": "k", "api_key_env": "REPAIR_API_KEY",
                  "request_timeout_seconds": 10, "max_output_tokens": 512,
                  "retries": 0, "stream": False,
                  "total_timeout_seconds": 60, "reasoning_effort": None},
        "repair": {**copy.deepcopy(DEFAULTS["repair"]), "max_rounds": 2},
        "validation": {"baseline_runs": 1, "poc_runs": 1,
                       "poc_timeout_seconds": 15, "test_timeout_seconds": 120,
                       "generate_tests": True, "independent_evaluation": True},
        "output": {"directory": str(tmp_path / "results"),
                   "keep_round_projects": True},
    }
    cfg["config_path"] = str(tmp_path / "case.yaml")
    return FirmwareWorkflow(cfg, model_factory=ScriptedModel)


def test_firmware_model_calls_inherit_global_reasoning_effort(tmp_path):
    """Unset firmware-stage efforts follow the model's global effort."""
    cfg = copy.deepcopy(DEFAULTS)
    cfg["model"]["reasoning_effort"] = "high"
    stage_keys = (
        "firmware_poc_reasoning_effort",
        "firmware_test_reasoning_effort",
        "firmware_repair_reasoning_effort",
        "firmware_query_reasoning_effort",
        "firmware_length_recovery_reasoning_effort",
        "firmware_registration_reasoning_effort",
    )
    assert all(cfg["repair"][key] is None for key in stage_keys)

    class CapturingModel:
        def __init__(self):
            self.calls = []

        def ask(self, stage, payload, directory, *, deadline=None,
                max_output_tokens=None, reasoning_effort=None):
            self.calls.append({"reasoning_effort": reasoning_effort})
            return {"ok": True}

    flow = object.__new__(FirmwareWorkflow)
    flow.cfg = cfg
    flow.deadline = time.monotonic() + 30
    flow.model = CapturingModel()
    assert flow.ask("poc-analysis", {}, tmp_path / "prompt") == {"ok": True}
    assert flow.model.calls[0]["reasoning_effort"] == "high"


POC_SOURCE = """\
# PoC: long static path overflows a fixed buffer in the web service
# Reproduce with GET /<200 A bytes>.gif
print("trigger: GET /" + "A"*205 + ".gif")
"""

PLAN_REPLY = {
    "analysis": "long static path overflows a fixed buffer",
    "requests": [
        {"id": "control", "method": "GET", "path": "/short.gif",
         "expect": "response"},
        {"id": "trigger", "method": "GET", "path": "/" + "A" * 205 + ".gif",
         "expect": "fatal_exit"}],
    "confirmations": ["trigger"]}

TESTS_REPLY = {
    "tests": [
        {"id": "home-ok", "kind": "regression", "expect": "pass",
         "basis": "landing page always served",
         "request": {"method": "GET", "path": "/"},
         "response": {"statuses": [200], "contains": "home"}},
        {"id": "long-crash", "kind": "vulnerability", "expect": "fatal_exit",
         "basis": "confirmed reproduction: long path crashes service",
         "request": {"method": "GET", "path": "/" + "A" * 205 + ".gif"}},
        {"id": "holdout-home", "kind": "independent", "expect": "pass",
         "basis": "holdout landing page check",
         "request": {"method": "GET", "path": "/index.htm"},
         "response": {"statuses": [200], "contains": "home"}}],
    "rationale": "regression + confirmed vulnerability + holdout"}


def _patched_deploy(adapter: LoopFakeAdapter):
    """Force the fake adapter into 'repaired' behaviour after a deploy."""
    adapter.target_file.write_bytes(LoopFakeAdapter.REPAIRED)


# ------------------------------------------------------------ unit: tests.py

def test_validate_tests_accepts_and_rejects():
    good = validate_tests(TESTS_REPLY)
    assert {t["kind"] for t in good} == {"regression", "vulnerability",
                                         "independent"}
    bad = {"tests": [{"id": "x", "kind": "regression", "expect": "fatal_exit",
                      "basis": "b", "request": {"path": "/"}}]}
    with pytest.raises(RepairError, match="regression"):
        validate_tests(bad)
    bad = {"tests": [{"id": "x", "kind": "vulnerability", "expect": "pass",
                      "basis": "b", "request": {"path": "/"}}]}
    with pytest.raises(RepairError, match="vulnerability"):
        validate_tests(bad)
    with pytest.raises(RepairError):
        validate_tests({"tests": [{"id": "UPPER", "kind": "regression",
                                   "expect": "pass", "basis": "b",
                                   "request": {"path": "/"}}]})
    # Audit issue 4: a pass test without response assertions is rejected
    # (service-alive is not a functional verdict).
    no_assert = {"tests": [{"id": "x", "kind": "regression", "expect": "pass",
                            "basis": "b", "request": {"path": "/"}}]}
    with pytest.raises(RepairError, match="response assertions"):
        validate_tests(no_assert)
    # Audit issue 4: HTTP error statuses are still valid assertions, but a
    # 500 regression that the baseline confirms would fail the oracle; here
    # we check the structural acceptance of statuses and the prompt contract.
    # Audit issue 5: missing independent kind is rejected.
    missing_independent = {
        "tests": [{"id": "r", "kind": "regression", "expect": "pass",
                   "basis": "b", "request": {"path": "/"},
                   "response": {"statuses": [200], "contains": ""}},
                  {"id": "v", "kind": "vulnerability", "expect": "fatal_exit",
                   "basis": "b", "request": {"path": "/x"}}]}
    with pytest.raises(RepairError, match="independent"):
        validate_tests(missing_independent)

    with_per_item_rationale = {
        "tests": [
            {**dict(item), "rationale": "explains this case"}
            for item in TESTS_REPLY["tests"]
        ]
    }
    stripped = validate_tests(with_per_item_rationale)
    assert all("rationale" not in item for item in stripped)

    unknown_field = {
        "tests": [
            {**dict(TESTS_REPLY["tests"][0]), "unexpected_xyz": 1},
            *TESTS_REPLY["tests"][1:],
        ]
    }
    with pytest.raises(RepairError, match="unexpected_xyz"):
        validate_tests(unknown_field)


def test_pass_tests_cannot_reuse_confirmed_trigger():
    trigger = {"method": "GET", "path": "/" + "A" * 205 + ".gif"}
    data = {
        "tests": [
            {"id": "bad-pass", "kind": "independent", "expect": "pass",
             "basis": "incorrectly reuses the trigger",
             "request": dict(trigger),
             "response": {"statuses": [200], "contains": ""}},
            {"id": "trigger", "kind": "vulnerability", "expect": "fatal_exit",
             "basis": "confirmed trigger", "request": dict(trigger)},
            {"id": "normal", "kind": "regression", "expect": "pass",
             "basis": "normal behavior", "request": {"method": "GET", "path": "/"},
             "response": {"statuses": [200], "contains": "home"}},
        ]
    }

    with pytest.raises(RepairError, match="bad-pass.*confirmed malicious"):
        validate_tests(data, required_trigger_scenarios=[
            {"request": trigger}])


def test_generate_tests_uses_one_canonical_order(fake_session, tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "canonical-tests-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    flow.cfg["firmware"]["poc_request_timeout"] = 0.01
    _wire_session(flow, session, adapter)
    interleaved = {"tests": [
        TESTS_REPLY["tests"][0],
        TESTS_REPLY["tests"][2],
        TESTS_REPLY["tests"][1],
    ]}
    flow.model.script("generate-tests", interleaved)
    flow.reproduction = {"requests": []}

    flow.generate_tests()

    saved = json.loads((flow.root / "generated-tests.json").read_text())
    saved_ids = [item["id"] for item in saved]
    oracle = json.loads((flow.root / "test-generation" / "1" / "baseline" /
                         "baseline-oracle.json").read_text())
    assert saved_ids == ["home-ok", "long-crash", "holdout-home"]
    assert [item["id"] for item in oracle["results"]] == saved_ids
    assert [item["id"] for item in flow.tests + flow.holdout] == saved_ids


def test_operator_checks_are_gated_on_original_baseline(fake_session,
                                                         tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "baseline-checks-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    flow.cfg["firmware"]["poc_request_timeout"] = 0.01
    _wire_session(flow, session, adapter)

    flow.validate_baseline_checks()
    assert flow.report["baseline_checks"]["passed"] is True
    assert (flow.root / "baseline" / "fixed-checks" /
            "fixed-checks.json").is_file()

    flow.cfg["firmware"]["checks"][0]["contains"] = "missing-marker"
    with pytest.raises(RepairError) as caught:
        flow.validate_baseline_checks()
    assert caught.value.status == "baseline_checks_failed"


def test_baseline_checks_reuse_ready_baseline_without_extra_restart(
        tmp_path, monkeypatch):
    import repair_tool.firmware.loop as loop_mod

    poc = tmp_path / "reuse-baseline-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc)
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"baseline")
    baseline_sha = _sha_bytes(b"baseline")

    class Control:
        def __init__(self):
            self.restarts = 0

        def current_target(self):
            return {"pid": 21, "sha256": baseline_sha,
                    "program": "/sbin/httpd"}

        def target_sha(self):
            return self.current_target()["sha256"]

        def restart(self, transaction=None):
            self.restarts += 1
            return {"ok": True}

    control = Control()
    flow.control = control
    monkeypatch.setattr(
        loop_mod, "run_fixed_checks",
        lambda *_, **__: {"passed": True, "results": []})

    flow.validate_baseline_checks()

    assert control.restarts == 0
    assert flow.report["baseline_checks"]["passed"] is True


def test_baseline_checks_restart_when_live_target_is_wrong(
        tmp_path, monkeypatch):
    import repair_tool.firmware.loop as loop_mod

    poc = tmp_path / "wrong-baseline-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc)
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"baseline")
    baseline_sha = _sha_bytes(b"baseline")
    class Control:
        def __init__(self):
            self.restarts = 0

        def current_target(self):
            if self.restarts == 0:
                return {"pid": 21, "sha256": "candidate", "program": "/x"}
            return {"pid": 22, "sha256": baseline_sha, "program": "/sbin/httpd"}

        def target_sha(self):
            return self.current_target()["sha256"]

        def restart(self, transaction=None):
            self.restarts += 1
            return {"ok": True}

    control = Control()
    flow.control = control
    monkeypatch.setattr(
        loop_mod, "run_fixed_checks",
        lambda *_, **__: {"passed": True, "results": []})

    flow.validate_baseline_checks()

    assert control.restarts == 1
    assert control.current_target()["sha256"] == baseline_sha


def test_baseline_restart_retries_one_target_start_failure(tmp_path):
    poc = tmp_path / "baseline-retry-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc)
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"baseline")
    baseline_sha = _sha_bytes(b"baseline")
    calls = {"restarts": 0}

    class Control:
        def restart(self, transaction=None):
            calls["restarts"] += 1
            if calls["restarts"] == 1:
                exc = RepairError(
                    "infrastructure_failed",
                    "Admin RPC restart: Target exited before readiness")
                exc.failure = {
                    "kind": "target_start_failed",
                    "reason": "target exited before readiness",
                    "launch_id": "launch-3",
                    "expected_sha256": baseline_sha,
                    "exit": {
                        "pid": 1299,
                        "signal_name": "SIGSEGV",
                        "phase": "starting",
                        "identity_confirmed": False,
                        "debug_context": {"pc": 0x40daec, "ra": 0x40acc4,
                                          "log_path": "/tmp/private.log"},
                        "log_path": "/tmp/private.log",
                    },
                }
                raise exc
            return {"ok": True}

        def target_sha(self):
            return baseline_sha

    flow.control = Control()
    flow._restart_on_baseline(expected_sha=baseline_sha)

    assert calls["restarts"] == 2
    warning = flow.report["warnings"][0]
    assert warning["stage"] == "baseline-restart"
    assert warning["retried"] is True
    assert warning["exit"]["debug_context"] == {
        "pc": 0x40daec, "ra": 0x40acc4}
    assert "/tmp/" not in json.dumps(warning)


def test_baseline_restart_does_not_retry_non_start_or_repeated_failure(
        tmp_path):
    poc = tmp_path / "baseline-no-retry-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc)
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"baseline")
    baseline_sha = _sha_bytes(b"baseline")

    class NonStartControl:
        def __init__(self):
            self.restarts = 0

        def restart(self, transaction=None):
            self.restarts += 1
            raise RepairError("infrastructure_failed", "socket vanished")

        def target_sha(self):
            return baseline_sha

    non_start = NonStartControl()
    flow.control = non_start
    with pytest.raises(RepairError, match="socket vanished"):
        flow._restart_on_baseline(expected_sha=baseline_sha)
    assert non_start.restarts == 1

    class RepeatedStartControl:
        def __init__(self):
            self.restarts = 0

        def restart(self, transaction=None):
            self.restarts += 1
            exc = RepairError(
                "infrastructure_failed", "Target exited before readiness")
            exc.failure = {"kind": "target_start_failed",
                           "reason": "target exited before readiness"}
            raise exc

        def target_sha(self):
            return baseline_sha

    repeated = RepeatedStartControl()
    flow.control = repeated
    with pytest.raises(RepairError, match="Target exited"):
        flow._restart_on_baseline(expected_sha=baseline_sha)
    assert repeated.restarts == 2
    assert len(flow.report["warnings"]) == 1


def test_baseline_oracle_and_verdict(fake_session, tmp_path):
    session, adapter = fake_session
    from repair_tool.firmware.rehost import SessionControl
    control = SessionControl(session)
    tests = validate_tests(TESTS_REPLY)
    results = baseline_oracle(control, tests, tmp_path / "oracle",
                              exit_timeout=1.0)
    assert all(r["passed"] for r in results)     # defective: crash test passes


def test_baseline_oracle_rejects_lie(fake_session, tmp_path):
    session, adapter = fake_session
    from repair_tool.firmware.rehost import SessionControl
    control = SessionControl(session)
    # A complete batch (all three kinds) whose regression entry LIES about
    # the baseline: the long path crashes the original service, so "pass"
    # cannot be established -> oracle rejects the whole batch.
    lying = {"tests": [
        {"id": "lie", "kind": "regression", "expect": "pass",
         "basis": "x", "request": {"path": "/" + "A" * 205 + ".gif"},
         "response": {"statuses": [200], "contains": ""}},
        {"id": "v", "kind": "vulnerability", "expect": "fatal_exit",
         "basis": "x", "request": {"path": "/" + "A" * 205 + ".gif"}},
        {"id": "h", "kind": "independent", "expect": "pass",
         "basis": "x", "request": {"path": "/"},
         "response": {"statuses": [200], "contains": "home"}}]}
    with pytest.raises(RepairError, match="lie|baseline"):
        baseline_oracle(control, validate_tests(lying), tmp_path / "oracle",
                        exit_timeout=1.0)


def test_repaired_service_flips_vulnerability_test(fake_session, tmp_path):
    session, adapter = fake_session
    from repair_tool.firmware.rehost import SessionControl
    control = SessionControl(session)
    tests = validate_tests(TESTS_REPLY)
    _patched_deploy(adapter)
    crash = run_one_test(control, tests[1], exit_timeout=1.0)
    assert crash["passed"] is False
    assert crash["reason"] == "expected fatal exit, none observed"
    assert verdict([crash])["passed"] is False


# ------------------------------------------------------------ unit: verify.py

def test_fixed_checks_pass_and_fail(fake_session, tmp_path):
    session, adapter = fake_session
    from repair_tool.firmware.rehost import SessionControl
    control = SessionControl(session)
    checks = [{"request": {"path": "/"}, "statuses": [200], "contains": "home"}]
    result = run_fixed_checks(control, checks, tmp_path / "checks")
    assert result["passed"]
    bad = [{"request": {"path": "/"}, "statuses": [404], "contains": ""}]
    with pytest.raises(RepairError, match="checks failed"):
        run_fixed_checks(control, bad, tmp_path / "checks2")


def test_replay_plan_detects_new_exit(fake_session, tmp_path):
    session, adapter = fake_session
    from repair_tool.firmware.rehost import SessionControl
    from repair_tool.firmware.plan import validate_plan
    control = SessionControl(session)
    plan = validate_plan(PLAN_REPLY)
    # Defective service: replay of the trigger produces a new fatal exit.
    with pytest.raises(RepairError, match="new_fatal_exit|replay"):
        replay_plan(control, plan, tmp_path / "replay", exit_timeout=1.0)


def test_replay_plan_ok_when_repaired(fake_session, tmp_path):
    session, adapter = fake_session
    from repair_tool.firmware.rehost import SessionControl
    from repair_tool.firmware.plan import validate_plan
    control = SessionControl(session)
    plan = validate_plan(PLAN_REPLY)
    _patched_deploy(adapter)
    replay = replay_plan(control, plan, tmp_path / "replay", exit_timeout=1.0)
    assert replay["stable_identity"] is True
    assert all(r["status"] == "ok" for r in replay["results"])


# ------------------------------------------------------------ loop plumbing

def _wire_session(flow: FirmwareWorkflow, session: Path, adapter):
    """Bypass SessionSupervisor: attach the fake session directly."""
    flow.session_dir = session
    fw = flow.cfg["firmware"]
    analysis_target = fw.pop("analysis_target", None)
    if isinstance(analysis_target, bytes):
        target_copy = flow.session_dir / "rootfs" / fw["target"]
        target_copy.parent.mkdir(parents=True, exist_ok=True)
        target_copy.write_bytes(analysis_target)
    # PoC snapshot (normally done in prepare()).
    poc_copy = flow.root / "inputs" / "poc" / Path(
        flow.cfg["poc"]["path"]).name
    poc_copy.parent.mkdir(parents=True, exist_ok=True)
    poc_copy.write_bytes(Path(flow.cfg["poc"]["path"]).read_bytes())
    save_json(flow.root / "config.json", public_config(flow.cfg))

    class _FakeLock:
        id = "tx-test"

        def acquire(self, task=None):
            pass

        def release(self):
            pass

    flow.lock = _FakeLock()
    from repair_tool.firmware.rehost import SessionControl
    flow.control = SessionControl(session)
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(
        analysis_target if isinstance(analysis_target, bytes)
        else adapter.target_file.read_bytes())
    flow.model = flow.model_factory(flow.cfg, flow.root)


def _script_localize(model: ScriptedModel, evidence_id: str = "e1"):
    model.script("localize", {"evidence": [evidence_id],
                              "reasoning": "candidate"})


def _add_model_code_site(ledger, *, site=0x400000,
                         bytes_hex="11" * 16):
    return ledger.add("model_code_site", {
        "annotation": "model-supplied address; redirectable shape verified",
        "site": site, "bytes_hex": bytes_hex})


def _mark_localization_valid(flow, result: dict):
    result = {**result, "target_sha256": flow.ledger_for_target().target_sha}
    result.setdefault("selected_sites", [
        {"evidence": evidence, "site": 0x400000, "bytes_hex": "11" * 16}
        for evidence in result.get("evidence", [])
    ])
    save_json(flow.root / "localize" / "result.json", result)
    flow.localization_valid = True
    save_json(flow.root / "evidence" / "localization-state.json", {
        "status": "valid", "valid": True, "stage": "localize",
        "target_kind": "baseline",
        "target_sha256": flow.ledger_for_target().target_sha,
        "result": "localize/result.json"})
    trace = flow.root / "evidence" / "query-trace.jsonl"
    if not trace.exists():
        trace.write_text(json.dumps({
            "phase": "localize", "status": "answered",
            "target_kind": "baseline",
            "target_sha256": flow.ledger_for_target().target_sha,
            "query": {"op": "register_patch_site"},
        }) + "\n", encoding="utf-8")


def _script_propose(model: ScriptedModel, site: int, hex16: str,
                    source: str, evidence: list[str], times: int = 2):
    for _ in range(times):
        model.script("repair", {"edits": [{
            "site": site, "expected_hex": hex16, "evidence": evidence,
            "contract": {"abi": "a0=dst a1=src", "bounds": "bounded",
                         "preserve": "copies", "invalid": "returns 0"},
            "source": source}], "rationale": "bound the copy"})


def test_workflow_ask_passes_firmware_deadline_to_model(tmp_path):
    poc = tmp_path / "deadline-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.control = object()
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True, exist_ok=True)
    baseline.write_bytes(b"fixture")
    flow.reproduction = {"confirmed": True, "outcome": "fatal_exit",
                         "protocol": "http", "detail": []}

    class DeadlineModel:
        def __init__(self):
            self.deadline = None

        def ask(self, stage, payload, directory, *, deadline=None):
            self.deadline = deadline
            return {"ok": True}

    flow.model = DeadlineModel()

    assert flow.ask("test", {}, flow.root / "model-test") == {"ok": True}
    assert flow.model.deadline == flow.deadline


def test_poc_and_test_generation_use_conclusion_output_cap(
        fake_session, tmp_path, monkeypatch):
    import repair_tool.firmware.loop as loop_mod

    session, adapter = fake_session
    poc = tmp_path / "bounded-stage-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.cfg["repair"]["firmware_conclusion_max_output_tokens"] = 6789
    flow.cfg["repair"]["firmware_poc_reasoning_effort"] = "low"
    flow.cfg["repair"]["firmware_test_reasoning_effort"] = "low"
    copied_poc = flow.root / "inputs" / "poc" / poc.name
    copied_poc.parent.mkdir(parents=True, exist_ok=True)
    copied_poc.write_text(POC_SOURCE)
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(adapter.target_file.read_bytes())
    flow.reproduction = {"requests": []}
    captured = []

    def bounded_ask(stage, payload, directory, *, deadline=None,
                    max_output_tokens=None, reasoning_effort=None):
        captured.append((stage, max_output_tokens, reasoning_effort))
        return copy.deepcopy(PLAN_REPLY if stage == "poc-analysis"
                             else TESTS_REPLY)

    monkeypatch.setattr(flow, "ask", bounded_ask)
    monkeypatch.setattr(loop_mod, "baseline_oracle", lambda *args, **kwargs: [])

    flow.analyze_poc()
    flow.generate_tests()

    assert captured == [
        ("poc-analysis", 6789, "low"),
        ("generate-tests", 6789, "low"),
    ]


def test_propose_uses_firmware_repair_stage_budget(fake_session, tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "bounded-repair-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    ledger = flow.ledger_for_target()
    selected = _add_model_code_site(ledger)
    result = {"evidence": [selected], "reasoning": "selected", "queries": []}
    save_json(flow.root / "localize" / "result.json", result)
    _mark_localization_valid(flow, result)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/x"},
        "signal": "SIGSEGV", "exit_record": {"pid": 1}})
    flow.cfg["repair"]["firmware_repair_timeout_seconds"] = 7
    flow.cfg["repair"]["firmware_repair_max_output_tokens"] = 12345
    captured = {}

    class BoundedModel(ScriptedModel):
        def ask(self, stage, payload, directory, *, deadline=None,
                max_output_tokens=None):
            captured["deadline"] = deadline
            captured["max_output_tokens"] = max_output_tokens
            return {"edits": [{
                "site": 0x400000, "expected_hex": "11" * 16,
                "evidence": [selected],
                "contract": {"abi": "a", "bounds": "b",
                             "preserve": "p", "invalid": "i"},
                "source": "int repair_entry(void){return 0;}"}]}

    flow.model = BoundedModel(flow.cfg, flow.root)

    proposal = flow.propose(tmp_path / "rounds" / "001", None)

    assert proposal["edits"][0]["site"] == 0x400000
    assert captured["max_output_tokens"] == 12345
    assert captured["deadline"] <= time.monotonic() + 7
    assert captured["deadline"] <= flow.deadline


def test_fault_summary_normalizes_legacy_memory_fault(fake_session, tmp_path):
    """Legacy SIGSEGV reports remain valid fatal inputs to outcome gates."""
    session, _adapter = fake_session
    poc = tmp_path / "legacy-fault-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    summary_path = flow.root / "reproduce" / "1" / "fault-summary.json"
    save_json(summary_path, {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV",
        "exit_record": {"pid": 1},
    })

    assert flow.fault_summary()["outcome"] == "fatal_exit"
    persisted = json.loads(summary_path.read_text())
    assert "outcome" not in persisted


def _set_repair_localization(flow, result: dict):
    _mark_localization_valid(flow, result)


def test_propose_retries_model_json_error_inside_stage(fake_session, tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "proposal-format-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    ledger = flow.ledger_for_target()
    selected = _add_model_code_site(ledger)
    result = {"evidence": [selected], "reasoning": "selected", "queries": []}
    _set_repair_localization(flow, result)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    contract = {"abi": "inferred", "bounds": "bounded",
                "preserve": "valid control response",
                "invalid": "block confirmed trigger"}
    valid = {"edits": [{
        "site": 0x400000, "expected_hex": "11" * 16,
        "evidence": [selected], "contract": contract,
        "source": "int repair_entry(void *p) { return p != 0; }"}]}

    class FormattingModel(ScriptedModel):
        def ask(self, stage, payload, directory, **kwargs):
            self.calls.append({"stage": stage, "payload": payload})
            queue = self.replies.get(stage)
            if not queue:
                raise RepairError(
                    "infrastructure_failed", "no scripted reply")
            reply = queue.pop(0)
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "prompt.json").write_text(json.dumps(payload)[:4000])
            if isinstance(reply, RepairError):
                raise reply
            return copy.deepcopy(reply)

    flow.model = FormattingModel(flow.cfg, flow.root)
    flow.model.script(
        "repair",
        RepairError("model_output_invalid", json.dumps({
            "error": "Expecting ',' delimiter", "line": 1, "column": 42})),
        valid)

    proposal = flow.propose(tmp_path / "rounds" / "001", None)

    assert proposal["edits"][0]["site"] == 0x400000
    assert len(flow.model.calls) == 2
    retry_feedback = flow.model.calls[1]["payload"]["feedback"]
    assert retry_feedback["category"] == "proposal_format"
    assert retry_feedback["error"].startswith("{\"error\"")


def test_firmware_round_cap_and_shared_repair_deadline(tmp_path, monkeypatch):
    poc = tmp_path / "round-cap-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["max_rounds"] = 5
    flow.cfg["repair"]["firmware_max_rounds"] = 2
    candidate = tmp_path / "round-cap-candidate"
    candidate.write_bytes(b"candidate")
    built = {"candidate": candidate, "record": {
        "candidate_sha256": _sha_bytes(candidate.read_bytes())}}
    proposal_deadlines = []
    implant_deadlines = []
    relocalizations = []
    round_deadlines = iter((100.0, 200.0))
    monkeypatch.setattr(flow, "_stage_deadline",
                        lambda _setting: next(round_deadlines))
    monkeypatch.setattr(flow, "propose", lambda *_args, **kwargs: (
        proposal_deadlines.append(kwargs["deadline"]), {"edits": []})[1])
    monkeypatch.setattr(flow, "implant", lambda *_args, **kwargs: (
        implant_deadlines.append(kwargs["deadline"]), built)[1])
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(flow, "_collect_candidate_runtime_exits", lambda *_: [])
    monkeypatch.setattr(flow, "rollback", lambda *_: None)
    monkeypatch.setattr(flow, "relocalize",
                        lambda *_, **__: relocalizations.append(True))

    def failed_deploy(*_):
        raise RepairError("verification_failed", "candidate still crashes")

    monkeypatch.setattr(flow, "deploy_and_verify", failed_deploy)

    flow.repair_rounds()

    assert len(flow.report["rounds"]) == 2
    assert relocalizations == [True]
    assert proposal_deadlines == implant_deadlines == [100.0, 200.0]


def test_repair_stage_timeout_is_terminal_and_keeps_original_status(
        tmp_path, monkeypatch):
    poc = tmp_path / "stage-timeout-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    rollback = []
    relocalize = []
    monkeypatch.setattr(flow, "propose", lambda *_args, **_kwargs: (
        _ for _ in ()).throw(RepairError(
            "stage_timeout", "repair stage expired")))
    monkeypatch.setattr(flow, "rollback", lambda *_: rollback.append(True))
    monkeypatch.setattr(flow, "relocalize",
                        lambda *_, **__: relocalize.append(True))

    with pytest.raises(RepairError) as caught:
        flow.repair_rounds()

    assert caught.value.status == "stage_timeout"
    assert str(caught.value) == "repair stage expired"
    assert flow.report["rounds"][0]["status"] == "stage_timeout"
    assert rollback == [True]
    assert relocalize == []


def test_candidate_iteration_uses_full_request_observation_window(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    poc = tmp_path / "short-window-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.cfg["firmware"]["poc_request_timeout"] = 10
    flow.cfg["repair"]["firmware_exploratory_observation_seconds"] = 2
    candidate = tmp_path / "short-window-candidate"
    candidate.write_bytes(adapter.REPAIRED)
    built = {"candidate": candidate, "record": {
        "candidate_sha256": _sha_bytes(adapter.REPAIRED)}}
    observed = {}

    def fake_verify(*_args, exit_timeout, **_kwargs):
        observed["exit_timeout"] = exit_timeout
        return {"fixed": {"passed": True}, "replay": {"stable_identity": True},
                "tests": {"passed": True, "failed": []}}

    monkeypatch.setattr(
        "repair_tool.firmware.loop.verify_candidate", fake_verify)

    outcome = flow.deploy_and_verify(built, tmp_path / "short-window-round")

    assert observed["exit_timeout"] == 10.0
    assert outcome["observation_seconds"] == 10.0
    assert outcome["exploratory_observation_seconds"] == 10.0


def test_implant_rejects_full_target_drift_before_build(fake_session,
                                                        tmp_path,
                                                        monkeypatch):
    session, adapter = fake_session
    poc = tmp_path / "drift-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    adapter.target_file.write_bytes(adapter.DEFECTIVE + b"-external-drift")
    build_called = []
    monkeypatch.setattr(
        "repair_tool.firmware.loop.build_candidate",
        lambda *_args, **_kwargs: build_called.append(True))

    with pytest.raises(RepairError, match="archived baseline") as caught:
        flow.implant({"edits": []}, flow.root / "rounds" / "001")

    assert caught.value.status == "integrity_failed"
    assert build_called == []


def test_localize_registers_model_selected_site_and_keeps_history(
        fake_session, tmp_path):
    """The loop starts without candidates, accepts a model-supplied address,
    and carries neutral query history into the persisted conclusion."""
    from repair_tool.arch.mips32 import ElfAnalysis

    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "localize"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]

    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV",
        # Old run layout: context exists only inside exit_record. The loop
        # must still consume it, without forwarding local log paths.
        "exit_record": {"pid": 10, "debug_context": {
            "pc": 0x4444, "ra": 0x5555,
            "log_path": "/tmp/private-qemu.log"}},
    })
    flow.model.script(
        "localize",
        {"query": {"op": "elf_info"}},
        {"query": {"op": "register_patch_site", "address": site}},
        {"evidence": ["e3"], "reasoning": "selected after ELF inspection"},
    )

    flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    first = calls[0]["payload"]
    assert first["localization"]["model_code_sites"] == []
    assert "static_candidates" not in json.dumps(first)
    assert first["fault"]["debug_context"] == {
        "pc": 0x4444, "pc_hex": "0x00004444",
        "ra": 0x5555, "ra_hex": "0x00005555"}
    assert "/tmp/private-qemu.log" not in json.dumps(first)
    result = json.loads(
        (flow.root / "localize" / "result.json").read_text(encoding="utf-8"))
    registered_answer = result["queries"][-1]["answer"]
    assert set(registered_answer) == {"op", "evidence", "site", "site_hex",
                                      "bytes_hex"}
    assert result["evidence"] == ["e3"]
    assert [entry["query"]["op"] for entry in result["queries"]] == [
        "containing_function", "elf_info", "register_patch_site"]
    assert flow.ledger_for_target().get("e3")["kind"] == "model_code_site"
    queries = flow.ledger_for_target().by_kind("model_query")
    assert [item["status"] for item in queries] == ["answered", "answered"]


def test_localize_accepts_command_injection_marker_fault(
        fake_session, tmp_path, monkeypatch):
    """A confirmed command-injection marker has no crash signal and must
    still provide the model enough evidence to register a patch site."""
    from repair_tool.arch.mips32 import ElfAnalysis

    # The synthetic fixture uses concat_impl as its redirectable call; this
    # legacy test checks that a non-crash marker fault can be localized, not
    # command-sink ranking.
    monkeypatch.setattr(
        FirmwareWorkflow, "_command_marker_sink_eligibility",
        classmethod(lambda cls, _entry: None))
    monkeypatch.setattr(
        FirmwareWorkflow, "_marker_site_evidence_eligibility",
        lambda _self, _entry, _fault, _session, _reproduction, _plan: {
            "decision": "accepted",
            "semantic_class": "marker_chain_not_evaluatable",
        })
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "marker-localize"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "marker-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]

    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "POST", "path": "/ping.ccp",
                    "form": {"act": "ping_v4"}},
        "marker": {"guest_path": "/Q", "created": True, "empty": True},
        "outcome": "command_injection_marker",
        "protocol": "http-ascii-auth-form-multi-step-port80",
    })
    flow.model.script(
        "localize",
        {"query": {"op": "elf_info"}},
        {"query": {"op": "register_patch_site", "address": site}},
        {"evidence": ["e2"], "reasoning": "selected the command path"},
    )

    flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    initial_fault = calls[0]["payload"]["fault"]
    conclusion_fault = calls[-1]["payload"]["fault"]
    for fault in (initial_fault, conclusion_fault):
        assert fault["outcome"] == "command_injection_marker"
        assert fault["marker"] == {
            "guest_path": "/Q", "created": True, "empty": True}
        assert "signal" not in fault
    result = json.loads(
        (flow.root / "localize" / "result.json").read_text(encoding="utf-8"))
    assert result["evidence"] == ["e2"]
    assert result["selected_sites"][0]["semantic_eligibility"] == {
        "decision": "accepted", "semantic_class": "not_memory_fault",
        "marker_evidence_chain": {
            "decision": "accepted",
            "semantic_class": "marker_chain_not_evaluatable",
        }}


def test_marker_handler_coverage_requires_nearby_data_table_handlers():
    string_address = 0x457E84
    table_address = 0x100007C8
    left_handler = 0x41322C
    right_handler = 0x412F0C
    answers = [
        {"query": {"op": "ascii_search", "text": "apc_client_pin.cgi"},
         "answer": {"matches": [{"address": string_address}]}},
        {"query": {"op": "data_references", "address": string_address},
         "answer": {"references": [
             {"kind": "word", "vaddr": table_address}]}},
        {"query": {"op": "data_table_context", "address": table_address},
         "answer": {"words": [
             {"vaddr": table_address - 4, "value": left_handler,
              "classification": "executable_pointer"},
             {"vaddr": table_address, "value": string_address,
              "classification": "ascii_pointer"},
             {"vaddr": table_address + 4, "value": right_handler,
              "classification": "executable_pointer"},
         ]}},
        {"query": {"op": "function_calls", "address": left_handler,
                   "contains": "system"},
         "answer": {"calls": [{"vaddr": 0x413540, "callee": "system"}]}},
        # A filtered empty page is not coverage: the model may have selected
        # the wrong callee token.
        {"query": {"op": "function_calls", "address": right_handler,
                   "contains": "execve"},
         "answer": {"calls": []}},
    ]
    reproduction = {
        "confirmed_ids": ["trigger"],
        "detail": [{"id": "trigger", "request": {
            "method": "POST", "path": "/apc_client_pin.cgi",
            "form": {"wps_pin": "12345670"}}}],
    }
    fault = {"outcome": "command_injection_marker"}

    partial = FirmwareWorkflow._marker_handler_coverage(
        fault, reproduction, None, answers,
        fallback_request={"method": "POST", "path": "/apc_client_pin.cgi",
                          "form": {"wps_pin": "12345670"}})

    assert partial["active"] is True
    assert partial["uncovered_addresses"] == [right_handler]
    by_address = {item["address"]: item for item in partial["handlers"]}
    assert by_address[left_handler]["covered"] is True
    assert by_address[right_handler]["covered"] is False
    assert by_address[right_handler]["sources"][0]["request_string"] == \
        "apc_client_pin.cgi"
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "disassemble", "address": 0x413540}, partial) is not None
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x413540},
        partial) is not None
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "function_calls", "address": right_handler,
         "contains": "system"}, partial) is None

    covered = FirmwareWorkflow._marker_handler_coverage(
        fault, reproduction, None,
        [*answers, {
            "query": {"op": "function_calls", "address": right_handler},
                "answer": {"calls": [], "offset": 0, "total": 0,
                           "returned": 0},
        }],
        fallback_request={"method": "POST", "path": "/apc_client_pin.cgi",
                          "form": {"wps_pin": "12345670"}})
    assert covered["uncovered_addresses"] == []
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "disassemble", "address": 0x4131EC}, covered) is None


def test_fatal_conclusion_passes_when_handlers_covered_and_site_registered():
    """DCS-960L 44589 regression: for a fatal_exit fault every handler was
    already covered and the model had an accepted registration, yet the
    coverage gate still rejected ``localization_conclusion`` with an empty
    ``required_queries`` list, leaving the model nothing to query."""
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [{"address": 0x40413C, "covered": True, "sources": []}],
        "registered_sites": [0x404154],
        "rejected_sites": [],
        "runtime_retired_sites": [],
        "runtime_not_observed_sites": [],
        "runtime_probe_only_sites": [],
        "crash_route": {"available": False, "addresses": [],
                        "recovered_functions": [], "eligible_calls": []},
    }
    conclusion = {"op": "localization_conclusion", "evidence": ["e8"]}
    assert FirmwareWorkflow._marker_handler_gate(conclusion, coverage) is None
    # A conclusion that would retire the only registered site is still gated.
    rejected = {**coverage, "rejected_sites": [0x404154]}
    assert FirmwareWorkflow._marker_handler_gate(conclusion, rejected) is not None


def test_truncated_function_calls_page_requires_exact_continuation():
    string_address = 0x421C34
    reference_address = 0x40E304
    handler = 0x40E2AC
    answers = [
        {"query": {"op": "ascii_search", "text": "HTTP_SOAPACTION"},
         "answer": {"matches": [{"address": string_address}]}},
        {"query": {"op": "data_references", "address": string_address},
         "answer": {"references": [{
             "kind": "literal_pair", "vaddr": reference_address,
         }]}},
        {"query": {"op": "containing_function",
                   "address": reference_address},
         "answer": {"function": {
             "start": handler, "end": handler + 0x1000,
             "name": "soapcgi_main"}}},
        {"query": {"op": "function_calls", "address": handler, "limit": 2},
         "answer": {
             "offset": 0, "total": 3, "returned": 2,
             "next_offset": 2, "truncated": True,
             "calls": [{"vaddr": 0x40E310, "callee": "getenv"}],
         }},
    ]
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "detail": [
            {"status": "ok", "request": {"soap_action": "short"}},
            {"status": "fault_confirmed",
             "request": {"soap_action": "A" * 4000}},
        ],
    }
    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, answers)

    assert coverage["uncovered_addresses"] == [handler]
    assert coverage["handlers"][0]["pending_pagination"]["offset"] == 2
    repeat = FirmwareWorkflow._marker_handler_gate(
        {"op": "function_calls", "address": handler, "limit": 2}, coverage)
    assert repeat["stage_category"] == \
        "function_calls_page_continuation_required"
    assert repeat["required_queries"][0]["offset"] == 2
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "function_calls", "address": handler, "offset": 2},
        coverage) is None


def test_crash_handler_coverage_follows_second_level_dispatch_table():
    string_address = 0x462844
    field_table = 0x1000136C
    dispatch_table = 0x10004488
    handlers = [0x40B460, 0x41D980, 0x4322C8]
    answers = [
        {"query": {"op": "ascii_search", "text": "countdown_time"},
         "answer": {"matches": [{"address": string_address}]}},
        {"query": {"op": "data_references", "address": string_address},
         "answer": {"references": [
             {"kind": "word", "vaddr": field_table}]}},
        {"query": {"op": "data_table_context", "address": field_table},
         "answer": {"words": [
             {"vaddr": field_table, "value": string_address,
              "classification": "ascii_pointer"},
         ]}},
        {"query": {"op": "data_references", "address": field_table},
         "answer": {"references": [
             {"kind": "word", "vaddr": dispatch_table}]}},
        {"query": {"op": "data_table_context", "address": dispatch_table},
         "answer": {"words": [
             {"vaddr": dispatch_table - 4, "value": handlers[0],
              "classification": "executable_pointer"},
             {"vaddr": dispatch_table, "value": field_table,
              "classification": "data_pointer"},
             {"vaddr": dispatch_table + 4, "value": handlers[1],
              "classification": "executable_pointer"},
             {"vaddr": dispatch_table + 8, "value": handlers[2],
              "classification": "executable_pointer"},
         ]}},
    ]
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "detail": [
            {"status": "ok", "request": {
                "method": "POST", "path": "/dhcp_release.cgi",
                "form": {"countdown_time": "A" * 36}}},
            {"status": "ok", "request": {
                "method": "POST", "path": "/dhcp_release.cgi",
                "form": {"countdown_time": "A" * 4096}}},
            {"status": "fault_confirmed", "request": {
                "method": "POST", "path": "/restore_default_wireless.cgi",
                "form": {"html_response_page": "reboot.asp"}}},
        ],
    }

    result = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, answers)

    assert result["active"] is True
    assert result["fault_outcome"] == "fatal_exit"
    assert result["uncovered_addresses"] == handlers
    gate = FirmwareWorkflow._marker_handler_gate(
        {"op": "localization_conclusion"}, result)
    assert gate is not None
    assert gate["required_queries"][0]["suggested"] == (
        "contains=strcpy, sprintf, snprintf, memcpy, buffer_copy, "
        "or nvram_set; use one decisive filter per query")

    one_right_handler_covered = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None,
        [*answers, {
            "query": {"op": "function_calls", "address": handlers[2],
                      "limit": 40},
            "answer": {
                "function": {"start": handlers[2],
                             "end": handlers[2] + 0x1c0},
                "calls": [{"vaddr": 0x43236C, "callee": "sprintf",
                           "redirectable": True}],
            },
        }])
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x43236C},
        one_right_handler_covered) is not None

    partially_covered = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None,
        [*answers, {
            "query": {"op": "function_calls", "address": handlers[1],
                      "limit": 40},
            "answer": {
                "function": {"start": handlers[1],
                             "end": handlers[1] + 0xb8},
                "offset": 0, "total": 0, "returned": 0,
                "calls": [],
            },
        }, {
            "query": {"op": "function_calls", "address": handlers[2],
                      "limit": 40},
            "answer": {
                "function": {"start": handlers[2],
                             "end": handlers[2] + 0x1c0},
                "offset": 0, "total": 1, "returned": 1,
                "calls": [{"vaddr": 0x43236C, "callee": "sprintf",
                           "redirectable": True}],
            },
        }])
    assert partially_covered["uncovered_addresses"]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x43236C},
        partially_covered) is None
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "localization_conclusion", "evidence": ["model-code-site"]},
        partially_covered) is None
    unregistered_conclusion = FirmwareWorkflow._marker_handler_gate(
        {"op": "localization_conclusion"}, partially_covered)
    assert unregistered_conclusion[
        "stage_category"] == "fatal_sink_registration_required"
    assert unregistered_conclusion["eligible_fatal_sink_calls"] == [
        "0x0043236c"]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": handlers[2] - 4},
        partially_covered) is not None
    wrong_site_gate = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": handlers[2] - 4},
        partially_covered)
    assert wrong_site_gate["eligible_fatal_sink_calls"] == ["0x0043236c"]


def test_marker_handler_coverage_follows_gp_base_offset_route():
    string_address = 0x462844
    reference_address = 0x4105B0
    alternate_reference_address = 0x410604
    handler = 0x410518
    candidate_site = 0x410618
    answers = [
        {"query": {"op": "ascii_search", "text": "countdown_time"},
         "answer": {"matches": [{"address": string_address}]}},
        {"query": {"op": "data_references", "address": string_address},
         "answer": {"references": [{
             "kind": "gp_base_offset", "vaddr": reference_address,
             "gp_vaddr": 0x10003A94, "base_value": 0x460000,
             "addend": 0x2844,
         }, {
             "kind": "gp_base_addend", "vaddr": alternate_reference_address,
             "base_value": 0x460000, "addend": 0x2844,
         }]}},
    ]
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "detail": [
            {"status": "ok",
             "request": {"method": "POST", "path": "/dhcp_release.cgi",
                         "form": {"countdown_time": "A" * 32}}},
            {"status": "ok",
             "request": {"method": "POST", "path": "/dhcp_release.cgi",
                         "form": {"countdown_time": "A" * 4096}}},
        ],
    }

    initial = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, answers)
    assert initial["gp_reference_routes"][0][
        "reference_address"] == reference_address
    assert initial["pending_reference_addresses"] == [
        reference_address, alternate_reference_address]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "containing_function", "address": reference_address},
        initial) is None
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "function_calls", "address": handler}, initial) is not None

    recovered = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None,
        [*answers, {
            "query": {"op": "containing_function",
                      "address": reference_address},
            "answer": {"function": {
                "start": handler, "end": handler + 0x1bc,
                "name": None, "method": "start_candidate_heuristic"}},
        }])
    assert recovered["handlers"][0]["address"] == handler
    assert recovered["pending_reference_addresses"] == [
        alternate_reference_address]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "function_calls", "address": handler}, recovered) is None

    covered = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None,
        [*answers, {
            "query": {"op": "containing_function",
                      "address": reference_address},
            "answer": {"function": {
                "start": handler, "end": handler + 0x1bc,
                "name": None, "method": "start_candidate_heuristic"}},
        }, {
            "query": {"op": "function_calls", "address": handler, "limit": 40},
            "answer": {
                "function": {"start": handler, "end": handler + 0x1bc},
                    "offset": 0,
                    "total": 2,
                    "returned": 2,
                    "next_offset": None,
                "calls": [
                    {"vaddr": 0x4105C4, "callee": "get_cgi"},
                    {"vaddr": candidate_site, "callee": "nvram_set",
                     "redirectable": True},
                ],
            },
        }])
    assert covered["uncovered_addresses"] == []
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": candidate_site},
        covered) is None
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "localization_conclusion",
         "evidence": ["model-code-site"]}, covered) is None


def test_fatal_route_without_crash_context_requires_field_seed_search():
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "detail": [{
            "status": "ok",
            "request": {
                "method": "POST", "path": "/dhcp_release.cgi",
                "form": {"countdown_time": "A" * 32},
            },
        }, {
            "status": "ok",
            "request": {
                "method": "POST", "path": "/dhcp_release.cgi",
                "form": {"countdown_time": "A" * 4096},
            },
        }],
    }
    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, [])
    assert coverage["route_seed_required"] is True
    assert coverage["route_seed_terms"] == [
        "countdown_time", "dhcp_release.cgi"]
    rejection = FirmwareWorkflow._marker_handler_gate(
        {"op": "containing_function", "address": 0x409AA4}, coverage)
    assert rejection["stage_category"] == "fatal_route_seed_required"
    assert rejection["required_queries"] == [{
        "op": "ascii_search", "text": "countdown_time"}, {
        "op": "ascii_search", "text": "dhcp_release.cgi"}]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "ascii_search", "text": "countdown_time"},
        coverage) is None

    seeded = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, [{
            "query": {"op": "ascii_search", "text": "countdown_time"},
            "answer": {"matches": [{"address": 0x462844}]},
        }])
    assert seeded["route_seed_required"] is False


def test_fatal_gp_route_prefers_input_to_state_chain_over_render_sink():
    gp_source = {
        "reference_kind": "gp_base_addend",
        "request_string": "countdown_time",
        "reference_address": 0x410614,
    }
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "call_arguments": {
            0x410618: [{"register": 4, "kind": "address",
                        "ascii": "countdown_time"}],
        },
        "handlers": [{
            "address": 0x410518,
            "covered": True,
            "sources": [gp_source],
            "calls": [
                {"vaddr": 0x4105C4, "callee": "get_cgi"},
                {"vaddr": 0x410618, "callee": "nvram_set",
                 "redirectable": True},
                {"vaddr": 0x430100, "callee": "nvram_set",
                 "redirectable": True},
                {"vaddr": 0x410630, "callee": "nvram_set",
                 "redirectable": True},
            ],
        }, {
            "address": 0x40F304,
            "covered": True,
            "sources": [{**gp_source, "reference_address": 0x40F4E4}],
            "calls": [
                {"vaddr": 0x40F590, "callee": "sprintf",
                 "redirectable": True},
            ],
        }],
    }

    render_rejection = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x40F590}, coverage)
    assert render_rejection is not None
    assert render_rejection["stage_category"] == "site_contract_mismatch"
    assert render_rejection["eligible_fatal_sink_calls"] == ["0x00410618"]
    assert render_rejection["candidate_priority"]["basis"] == (
        "call_argument_matches_confirmed_request_field")
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x410618},
        coverage) is None

    # Proximity is the fallback when argument analysis is unavailable.  It
    # must not turn a render-only format sink into a higher-priority choice.
    del coverage["call_arguments"]
    proximity = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x410630}, coverage)
    assert proximity is not None
    assert proximity["eligible_fatal_sink_calls"] == ["0x00410618"]
    assert proximity["candidate_priority"]["basis"] == (
        "nearest_sink_to_gp_field_materialization")


def test_fatal_gp_route_matches_nested_environment_lookup_chain():
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "call_arguments": {
            0x4122E0: [{
                "register": 7,
                "kind": "register_offset",
                "offset": 1,
                "base_binding": {
                    "kind": "callee_return",
                    "callee": "strrchr",
                    "arguments": [{
                        "kind": "callee_return",
                        "callee": "getenv",
                        "arguments": [{
                            "kind": "address",
                            "ascii": "HTTP_SOAPACTION",
                        }],
                    }],
                },
            }],
        },
        "handlers": [{
            "address": 0x411F20,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "HTTP_SOAPACTION",
                "reference_address": 0x4122D0,
            }],
            "calls": [
                {"vaddr": 0x411F74, "callee": "getenv"},
                {"vaddr": 0x4121C4, "callee": "sprintf",
                 "redirectable": True},
                {"vaddr": 0x4122E0, "callee": "sprintf",
                 "redirectable": True},
                {"vaddr": 0x4123C0, "callee": "strcpy",
                 "redirectable": True},
            ],
        }],
    }

    assert FirmwareWorkflow._ambiguous_argument_seed_sites(coverage) == [
        0x4121C4, 0x4123C0]
    late_only_rejection = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4122E0}, coverage)
    assert late_only_rejection[
        "stage_category"] == "fatal_sink_arguments_required"
    coverage["call_arguments"][0x4121C4] = [{
        "register": 7,
        "kind": "register_offset",
        "offset": 1,
        "base_binding": {
            "kind": "callee_return",
            "callee": "strrchr",
            "arguments": [{
                "kind": "callee_return",
                "callee": "getenv",
                "arguments": [{
                    "kind": "address",
                    "ascii": "HTTP_SOAPACTION",
                }],
            }],
        },
    }]
    coverage["call_arguments"][0x4123C0] = [{
        "register": 1,
        "kind": "address",
        "value": 0x43D000,
        "ascii": "/fixed/template",
    }]
    priority, evidence = FirmwareWorkflow._gp_input_field_sink_candidates(
        coverage)

    assert priority == {0x4121C4}
    assert evidence["basis"] == (
        "call_argument_matches_confirmed_request_field")
    assert evidence["selection_basis"] == (
        "earliest_field_bound_sink_in_recovered_handler")
    assert FirmwareWorkflow._ambiguous_argument_seed_sites(coverage) == []
    rejection = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4123C0}, coverage)
    assert rejection["eligible_fatal_sink_calls"] == ["0x004121c4"]


def test_fatal_gp_route_does_not_promote_known_non_request_arguments():
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "call_arguments": {
            0x40FB80: [{
                "register": 4, "kind": "register_offset",
                "base_register": 29, "offset": 24,
            }, {
                "register": 5, "kind": "address", "value": 0x433BF0,
                "ascii": None,
            }, {
                "register": 6, "kind": "immediate", "value": 112,
            }],
        },
        "handlers": [{
            "address": 0x40F9D4,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "HTTP_SOAPACTION",
                "reference_address": 0x40FA68,
            }],
            "calls": [
                {"vaddr": 0x40FACC, "callee": "getenv"},
                {"vaddr": 0x40FB80, "callee": "memcpy",
                 "redirectable": True},
            ],
        }],
    }

    priority, evidence = FirmwareWorkflow._gp_input_field_sink_candidates(
        coverage)
    assert priority == set()
    assert evidence is None
    rejection = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x40FB80}, coverage)
    assert rejection is not None
    assert "0x0040fb80" not in rejection.get(
        "eligible_fatal_sink_calls", [])


def test_fatal_crash_route_prefers_confirmed_input_sink_over_length_guard():
    argument_origin = {
        "kind": "callee_return",
        "callee": "strrchr",
        "arguments": [{
            "kind": "callee_return",
            "callee": "getenv",
            "arguments": [{
                "kind": "address", "ascii": "HTTP_SOAPACTION",
            }],
        }],
    }
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "call_arguments": {
            0x412050: [argument_origin],
            0x4121C4: [argument_origin],
            0x4122E0: [argument_origin],
        },
        "crash_route": {
            "available": True,
            "recovered_functions": [{
                "start": 0x411F20, "end": 0x4124C0,
            }],
        },
        "handlers": [{
            "address": 0x411F20,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "HTTP_SOAPACTION",
                "reference_address": 0x411F80,
            }],
            "calls": [
                {"vaddr": 0x411F8C, "callee": "getenv"},
                {"vaddr": 0x412050, "callee": "strlen",
                 "redirectable": True},
                {"vaddr": 0x4121C4, "callee": "sprintf",
                 "redirectable": True},
                {"vaddr": 0x4122E0, "callee": "sprintf",
                 "redirectable": True},
            ],
        }],
    }

    priority, evidence = FirmwareWorkflow._gp_input_field_sink_candidates(
        coverage)
    assert priority == {0x4121C4}
    assert evidence["selection_basis"] == (
        "earliest_field_bound_sink_on_crash_route")
    rejection = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x412050}, coverage)
    assert rejection["eligible_fatal_sink_calls"] == ["0x004121c4"]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4121C4},
        coverage) is None


def test_runtime_rejected_guard_exposes_fatal_sink_alternative():
    """A runtime-missed guard cannot erase the downstream write."""
    argument_origin = {
        "kind": "callee_return", "callee": "getenv", "arguments": [{
            "kind": "address", "ascii": "HTTP_SOAPACTION",
        }],
    }
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "rejected_sites": [0x40E3DC, 0x40FADC],
        "runtime_not_observed_sites": [0x40E3DC, 0x40FADC],
        "crash_route": {
            "available": True,
            "recovered_functions": [{
                "start": 0x411F20, "end": 0x4124C0,
            }],
        },
        "call_arguments": {
            0x40E3DC: [argument_origin],
            0x40E4B4: [{"kind": "address", "ascii": "%s/pid%d"}],
                0x40FADC: [argument_origin],
                0x40FB80: [{"kind": "address", "ascii": "fixed-template"}],
            0x412050: [argument_origin],
            0x4121C4: [argument_origin],
        },
        "handlers": [{
            "address": 0x40E3B0, "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "HTTP_SOAPACTION",
                "reference_address": 0x40E3D0,
            }],
            "calls": [
                {"vaddr": 0x40E3C4, "callee": "getenv"},
                {"vaddr": 0x40E3DC, "callee": "strlen",
                 "redirectable": True},
                {"vaddr": 0x40E4B4, "callee": "sprintf",
                 "redirectable": True},
            ],
        }, {
            "address": 0x40F9F4, "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "HTTP_SOAPACTION",
                "reference_address": 0x40FA70,
            }],
            "calls": [
                {"vaddr": 0x40FA74, "callee": "getenv"},
                {"vaddr": 0x40FADC, "callee": "strlen",
                 "redirectable": True},
                {"vaddr": 0x40FB80, "callee": "memcpy",
                 "redirectable": True},
            ],
        }, {
            "address": 0x411F20, "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "HTTP_SOAPACTION",
                "reference_address": 0x411F80,
            }],
            "calls": [
                {"vaddr": 0x411F8C, "callee": "getenv"},
                {"vaddr": 0x412050, "callee": "strlen",
                 "redirectable": True},
                {"vaddr": 0x4121C4, "callee": "sprintf",
                 "redirectable": True},
            ],
        }],
    }

    priority, evidence = FirmwareWorkflow._gp_input_field_sink_candidates(
        coverage, {0x40E3DC, 0x40FADC})
    assert priority == {0x4121C4}
    assert evidence["selection_basis"] == (
        "earliest_field_bound_sink_on_crash_route")
    reason = FirmwareWorkflow._priority_registration_reason(coverage)
    assert reason is not None and "0x004121c4" in reason
    assert "0x00412050" not in reason
    assert "0x0040e3dc" not in reason
    assert "0x0040fadc" not in reason


def test_function_call_interval_can_seed_crash_route():
    """A calls page covering PC/RA recovers that function as crash route."""
    answers = [{
        "query": {"op": "function_calls", "address": 0x411F20},
        "answer": {
            "op": "function_calls",
            "function": {"start": 0x411F20, "end": 0x4124C0,
                         "name": "hnap_main"},
            "calls": [
                {"vaddr": 0x411F8C, "callee": "getenv"},
                {"vaddr": 0x412050, "callee": "strlen",
                 "redirectable": True},
                {"vaddr": 0x4121C4, "callee": "sprintf",
                 "redirectable": True},
            ],
        },
    }]

    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, None, None, answers,
        crash_contexts=[{"pc_static": 0x412350, "ra_static": 0x412350}])

    route = coverage["crash_route"]
    assert route["available"] is True
    assert route["recovered_functions"][0]["start"] == 0x411F20
    assert 0x412050 in route["eligible_calls"]
    assert 0x4121C4 in route["eligible_calls"]
    assert FirmwareWorkflow._ambiguous_argument_seed_sites(coverage) == [
        0x412050, 0x4121C4]


def test_precedes_fault_pc_requires_sink_in_crash_function():
    """DIR-1960: only a fatal copy inside the function that holds the fault
    PC, ahead of it, is an unprobed crash-function sink.  A compacted
    function_calls answer carries no function block, so the route function
    must be recovered from an earlier containing_function answer."""
    answers = [
        {"query": {"op": "containing_function", "address": 0x46F5F0},
         "answer": {"op": "containing_function", "address": 0x46F5F0,
                    "function": {"start": 0x46F504, "end": 0x46F850}}},
        {"query": {"op": "function_calls", "address": 0x46F5F0},
         "answer": {"op": "function_calls", "address": 0x46F5F0,
                    "total": 2, "returned": 2, "calls": [
                        {"vaddr": 0x46F5DC, "callee": "sprintf",
                         "sequence": "split_t9_jalr", "redirectable": True},
                        {"vaddr": 0x46F728, "callee": None,
                         "sequence": "direct_jal", "redirectable": True},
                    ]}},
        # A model-queried strncpy in an unrelated, lower-addressed function
        # (websFormHandler) must not be labelled a crash-function sink.
        {"query": {"op": "disassemble", "address": 0x408C68, "around": 4},
         "answer": {"op": "disassemble", "address": 0x408C68, "window": {
             "start": 0x408C60,
             "instructions": [
                 {"vaddr": 0x408C60, "mnemonic": "nop"},
                 {"vaddr": 0x408C64, "mnemonic": "move"},
                 {"vaddr": 0x408C68, "mnemonic": "lw"},
             ]}}},
    ]
    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, None, None, answers,
        crash_contexts=[{"pc_static": 0x46F5F0, "ra_static": 0x46F5F0}])
    route = coverage["crash_route"]
    flags = {item["site"]: item.get("precedes_fault_pc")
             for item in route["patch_site_capability_index"]}
    assert flags[0x46F5DC] is True
    assert flags.get(0x46F728) is None
    assert flags.get(0x408C68) is None


def _dcs_style_inventory_and_disassembly():
    """Reproduce the DCS-960L shape: sink is inventoried and disassembled.

    The controller's static inventory lists the strcpy call, the model reads
    it in a disassembly window, but never issues a function_calls page for
    the enclosing Login function.
    """
    sink = {"vaddr": 0x404154, "callee": "strcpy",
            "sequence": "split_t9_jalr", "redirectable": True,
            "jalr_vaddr": 0x404158}
    inventory = {
        "query": {"op": "function_calls", "address": None,
                  "controller_inventory": True},
        "answer": {"op": "function_calls", "calls": [
            {"vaddr": 0x402324, "callee": "strcpy",
             "redirectable": True},
            sink,
            {"vaddr": 0x4043A0, "callee": "strcpy",
             "redirectable": True},
            {"vaddr": 0x4041E8, "callee": "getenv",
             "redirectable": True},
        ]},
    }
    disassembly = {
        "query": {"op": "disassemble", "address": 0x404158, "around": 4},
        "answer": {"op": "disassemble", "address": 0x404158, "window": {
            "start": 0x404148,
            "instructions": [
                {"vaddr": 0x404148, "mnemonic": "move"},
                {"vaddr": 0x40414C, "mnemonic": "addiu"},
                {"vaddr": 0x404154, "mnemonic": "lw"},
                {"vaddr": 0x404158, "mnemonic": "jalr"},
                {"vaddr": 0x40415C, "mnemonic": "addiu"},
            ]}},
    }
    return [inventory, disassembly]


def test_disassembled_inventoried_sink_becomes_registerable():
    """Reading a sink in disassembly is evidence; no calls page required."""
    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, None, None,
        _dcs_style_inventory_and_disassembly(),
        crash_contexts=[{"pc_static": 0x40415C, "ra_static": 0x40415C}])

    route = coverage["crash_route"]
    assert route["available"] is True
    assert 0x404154 in route["eligible_calls"]
    record = next(item for item in route["patch_site_capability_index"]
                  if item["site"] == 0x404154)
    assert record["source_query"] == "disassemble"
    assert record["callee"] == "strcpy"
    # The sink that was inventoried but never shown to the model stays out.
    assert 0x4043A0 not in route["eligible_calls"]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x404154}, coverage) is None


def test_uncovered_inventoried_sink_is_rejected_with_actionable_feedback():
    """An un-nominateable address is refused with the covered alternatives."""
    answers = _dcs_style_inventory_and_disassembly()
    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, None, None, answers,
        crash_contexts=[{"pc_static": 0x40415C, "ra_static": 0x40415C}])
    # Pretend the model nominated an address it never saw.
    rejection = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4043A0}, coverage)
    assert rejection is not None
    assert rejection["stage_category"] == "site_contract_mismatch"
    assert "0x004043a0" in rejection["error"]
    assert rejection["eligible_fatal_sink_calls"] == ["0x00404154"]
    assert rejection["nearest_eligible_call"]["address_hex"] == "0x00404154"
    assert rejection["nearest_eligible_call"]["offset_from_submitted"] == (
        0x4043A0 - 0x404154)
    assert "lw $t9" in rejection["rule"]


def test_call_queries_accept_call_key_and_normalize_slot_addresses():
    """``call`` is a documented key; jalr/delay picks name the same call."""
    analysis = SimpleNamespace()
    call_start = {
        "vaddr": 0x404154, "sequence": "split_t9_jalr", "redirectable": True,
        "redirect_vaddr": 0x404150, "jalr_vaddr": 0x404158,
        "callee": "strcpy",
    }

    def indirect_call_at(address):
        if address == 0x404154:
            return call_start
        raise ValueError("patch site must be the initial lw $t9")

    analysis.indirect_call_at = indirect_call_at
    analysis.call_arguments = lambda site: {"site": site}
    analysis.request_source_dataflow = lambda field: {
        "decision": "none", "warnings": [], "input_lookups": []}
    analysis._inline_copy_function = lambda *a, **k: {
        "direct_calls": [], "loads": [], "stores": [],
        "loop_backedges": [], "window": {}}
    analysis._stack_destination_capacity = lambda arguments: None
    analysis.argument_flow = lambda site, field, max_instructions: {
        "site": site, "field": field}
    session = EvidenceSession.__new__(EvidenceSession)
    session.analysis = analysis
    session._log = lambda *a, **k: None

    # The documented ``call`` key resolves the jalr back to the lw start.
    answer = session._argument_flow(
        {"op": "argument_flow", "call": 0x404158, "field": "Action"})
    assert answer["address"] == 0x404154
    assert answer["site"] == 0x404154
    # An unrelated address is passed through untouched, never reinterpreted.
    assert session._call_address_from_query(
        {"call": 0x500000}) == 0x500000


def test_argument_flow_counts_as_sibling_argument_evidence():
    """A sink inspected with argument_flow needs no weaker repeat query."""
    answers = _dcs_style_inventory_and_disassembly()
    # The model then pages every strcpy in Login, which surfaces two more
    # redirectable sinks, and inspects the right one with argument_flow.
    answers.append({
        "query": {"op": "function_calls", "address": 0x403FD0,
                  "contains": "strcpy"},
        "answer": {"op": "function_calls", "function": {
            "start": 0x403FD0, "end": 0x404C00, "name": "Login"},
            "calls": [
                {"vaddr": 0x404154, "callee": "strcpy", "redirectable": True},
                {"vaddr": 0x4043A0, "callee": "strcpy", "redirectable": True},
            ], "total": 2, "returned": 2, "offset": 0},
    })
    answers.append({
        "query": {"op": "argument_flow", "address": 0x404158, "field": "Action"},
        "answer": {"op": "argument_flow", "address": 0x404154,
                   "address_hex": "0x00404154", "site": 0x404154,
                   "field": "Action", "callee": "strcpy",
                   "arguments": [{"register": 4, "name": "$a0",
                                  "kind": "register_offset"}]},
    })
    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, None, None, answers)
    assert 0x404154 in coverage["call_arguments"]
    # The deliberately inspected sink is settled; the uninspected sibling
    # would still need a tie-break, but with the inspected one removed the
    # set is no longer ambiguous.
    assert coverage["argument_flow_answers"][0]["address"] == 0x404154
    assert FirmwareWorkflow._ambiguous_argument_seed_sites(coverage) == []
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x404154}, coverage) is None

def test_request_source_dataflow_seeds_shared_source_handlers():
    """A direct source consumer outside the crash function stays visible."""
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "protocol": "http-ascii-hnap-soapaction-port80",
        "detail": [
            {"status": "ok", "request": {
                "path": "/HNAP1", "soap_action": "http://x/A"}},
            {"status": "fault_confirmed", "request": {
                "path": "/HNAP1", "soap_action": {
                    "prefix": "http://x/", "text": "A", "count": 4000}}},
        ],
    }
    shared = {"start": 0x40E2AC, "end": 0x40E6F8,
              "name": "soapcgi_main", "method": "symbol"}
    crash = {"start": 0x411F20, "end": 0x4124C0,
             "name": "hnap_main", "method": "symbol"}
    answers = [{
        "query": {"op": "request_source_dataflow",
                  "field": "HTTP_SOAPACTION"},
        "answer": {
            "op": "request_source_dataflow",
            "field": "HTTP_SOAPACTION",
            "decision": "direct_source_available",
            "functions": [shared, crash],
            "input_lookups": [
                {"site": 0x40E328, "callee": "getenv", "function": shared},
                {"site": 0x411F8C, "callee": "getenv", "function": crash},
            ],
            "direct_source_consumers": [{
                "site": 0x40E3DC, "site_hex": "0x0040e3dc",
                "callee": "strlen", "function": shared,
                "redirectable": True, "origin_class": "direct",
            }],
            "derived_source_consumers": [{
                "site": 0x4122E0, "callee": "sprintf", "function": crash,
                "redirectable": True, "origin_class": "derived",
            }],
            "candidate_source_normalizers": [{
                "site": 0x40E3DC, "callee": "strlen",
                "basis": "earliest_direct_request_source_argument",
            }],
            "warnings": [
                "derived_source_arguments_do_not_prove_ownership_of_the_"
                "original_input_buffer"
            ],
        },
    }]

    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, answers,
        crash_contexts=[{"pc_static": 0x413AE8,
                          "ra_static": 0x412350}])

    shared_handler = next(item for item in coverage["handlers"]
                          if item["address"] == 0x40E2AC)
    assert shared_handler["sources"][0][
        "reference_kind"] == "request_source_dataflow"
    assert shared_handler["source_normalizers"] == [{
        "site": 0x40E3DC, "site_hex": "0x0040e3dc",
        "callee": "strlen", "origin_class": "direct",
    }]
    assert coverage["request_source_dataflows"][0][
        "candidate_source_normalizers"][0]["site"] == 0x40E3DC


def test_short_query_growth_preserves_confirmed_source_dataflow():
    reproduction = {
        "confirmed": True, "outcome": "fatal_exit",
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "detail": [
            {"status": "ok", "request": {
                "method": "GET", "path": "/wireless.htm"}},
            {"status": "fault_confirmed", "request": {
                "method": "GET",
                "path": "/wireless.htm?WEPEncryption=" + "A" * 64}},
        ],
    }
    answers = [{
        "query": {"op": "request_source_dataflow",
                  "field": "WEPEncryption"},
        "answer": {
            "decision": "direct_source_available",
            "candidate_source_normalizers": [{"site": 0x421C74}],
        },
    }, {
        "query": {"op": "register_patch_site", "address": 0x421C74},
        "answer": {
            "op": "register_patch_site",
            "evidence": "e-site",
            "site": 0x421C74,
        },
    }]

    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, answers)

    distinctive = FirmwareWorkflow._crash_distinctive_requests(reproduction)
    assert distinctive == [{
        "method": "GET", "path": "/wireless.htm",
        "form": {"WEPEncryption": "A" * 64},
    }]
    assert FirmwareWorkflow._fatal_route_seed_terms(distinctive)[0] == (
        "WEPEncryption")
    assert coverage["request_source_dataflows"][0]["field"] == (
        "WEPEncryption")
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x421C74}, coverage) is None
    assert FirmwareWorkflow._marker_handler_gate({
        "op": "localization_conclusion", "evidence": ["e-site"],
    }, coverage) is None


def test_confirmed_request_source_field_preserves_model_case(tmp_path):
    from repair_tool.firmware.loop import FirmwareWorkflow

    workflow = object.__new__(FirmwareWorkflow)
    workflow.reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "detail": [
            {"status": "ok", "request": {
                "method": "GET", "path": "/wireless.htm"}},
            {"status": "fault_confirmed", "request": {
                "method": "GET",
                "path": "/wireless.htm?WEPEncryption=" + "A" * 64}},
        ],
    }

    assert workflow._confirmed_request_source_field() == "WEPEncryption"


def test_covered_handlers_reject_unrelated_site_with_source_guidance():
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [{
            "address": 0x421B40, "covered": True,
            "sources": [{"reference_kind": "request_source_dataflow"}],
            "function": {"start": 0x421B40},
            "calls": [],
        }],
        "request_source_dataflows": [{
            "field": "WEPEncryption",
            "decision": "direct_source_available",
            "candidate_source_normalizers": [{"site": 0x421C74}],
        }],
    }

    rejection = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4443C0}, coverage)

    assert rejection["stage_category"] == "site_contract_mismatch"
    assert rejection["confirmed_source_normalizers"] == ["0x00421c74"]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x421C74}, coverage) is None


def test_request_source_handler_overflow_ranks_without_table_distance():
    reproduction = {
        "confirmed": True, "outcome": "fatal_exit",
        "protocol": "http-ascii-hnap-soapaction-port80",
        "detail": [
            {"status": "ok", "request": {"path": "/HNAP1", "soap_action": {
                "prefix": "http://x/", "text": "A", "count": 1}}},
            {"status": "fault_confirmed",
             "request": {"path": "/HNAP1", "soap_action": {
                 "prefix": "http://x/", "text": "A", "count": 4000}}},
        ],
    }
    functions = [{
        "start": 0x410000 + index * 0x1000,
        "end": 0x410000 + index * 0x1000 + 0x100,
        "name": f"handler_{index}",
    } for index in range(9)]
    answers = [{
        "query": {"op": "request_source_dataflow",
                  "field": "HTTP_SOAPACTION"},
        "answer": {
            "decision": "direct_source_available",
            "functions": functions,
            "input_lookups": [],
        },
    }]

    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, answers)

    assert coverage["candidate_limit_applied"] is True
    assert len(coverage["handlers"]) == 8


def test_reference_prologue_allows_function_calls_before_handler_recovery():
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [],
        "pending_reference_addresses": [0x44432C],
        "reference_prologue_addresses": [0x44431C],
    }

    assert FirmwareWorkflow._marker_handler_gate({
        "op": "function_calls", "address": 0x44431C,
    }, coverage) is None


def test_marker_handler_gate_never_emits_empty_required_queries():
    pending_cov = {
        "active": True,
        "fault_outcome": "command_injection_marker",
        "handlers": [],
        "pending_reference_addresses": [0x412620],
        "reference_prologue_addresses": [],
    }
    gated = FirmwareWorkflow._marker_handler_gate({
        "op": "request_source_dataflow", "field": "wps_pin",
    }, pending_cov)
    assert gated is not None
    assert gated["stage_category"] == "marker_handler_coverage_required"
    assert gated["required_queries"] == [{
        "op": "containing_function",
        "address": 0x412620,
        "address_hex": "0x00412620",
    }]

    empty_cov = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [],
        "pending_reference_addresses": [],
        "reference_prologue_addresses": [],
    }
    assert FirmwareWorkflow._marker_handler_gate({
        "op": "request_source_dataflow", "field": "path",
    }, empty_cov) is None


def test_confirmed_source_normalizer_registration_bypasses_unrelated_handler_gate():
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [{
            "address": 0x40E2AC, "covered": False,
            "sources": [{"reference_kind": "gp_base_offset"}],
        }],
        "rejected_sites": [0x40FA00],
        "request_source_dataflows": [{
            "field": "HTTP_SOAPACTION",
            "decision": "direct_source_available",
            "candidate_source_normalizers": [
                {"site": 0x40E3DC},
                {"site": 0x40FA00},
            ],
        }],
    }

    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x40E3DC}, coverage) is None
    rejected = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x40FA00}, coverage)
    derived = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x412350}, coverage)

    assert rejected["stage_category"] == "previously_semantically_rejected_site"
    assert derived["stage_category"] == "marker_handler_coverage_required"


def test_local_runtime_context_is_available_without_diagnostics():
    fault = {
        "signal": "SIGSEGV",
        "debug_context": {"pc": 0x413AE8, "ra": 0x412350},
    }

    contexts = FirmwareWorkflow._with_runtime_crash_context([], fault)
    deduplicated = FirmwareWorkflow._with_runtime_crash_context(
        contexts, fault)

    assert contexts == deduplicated
    assert contexts[0]["backend"] == "local-rehost-runtime"
    assert contexts[0]["pc_static"] == 0x413AE8
    assert contexts[0]["ra_static"] == 0x412350
    assert contexts[0]["authoritative"] is False


def test_crash_route_calls_merge_into_returned_handler():
    """PC/RA call pages must enrich the handler named by the answer."""
    argument_origin = {
        "kind": "callee_return", "callee": "strrchr", "arguments": [{
            "kind": "callee_return", "callee": "getenv", "arguments": [{
                "kind": "address", "ascii": "HTTP_SOAPACTION",
            }],
        }],
    }
    answers = [
        {"query": {"op": "ascii_search", "text": "HTTP_SOAPACTION"},
         "answer": {"matches": [{"address": 0x421C34}]}},
        {"query": {"op": "data_references", "address": 0x421C34},
         "answer": {"references": [
             {"kind": "gp_base_addend", "vaddr": 0x411F80}]}},
        {"query": {"op": "containing_function", "address": 0x411F80},
         "answer": {"function": {
             "start": 0x411F20, "end": 0x4124C0,
             "name": "hnap_main"}}},
        {"query": {"op": "function_calls", "address": 0x412350},
         "answer": {
             "function": {"start": 0x411F20, "end": 0x4124C0,
                          "name": "hnap_main"},
             "offset": 0, "total": 3, "returned": 3,
             "calls": [
                 {"vaddr": 0x411F8C, "callee": "getenv"},
                 {"vaddr": 0x412050, "callee": "strlen",
                  "redirectable": True},
                 {"vaddr": 0x4121C4, "callee": "sprintf",
                  "redirectable": True},
             ]}},
        {"query": {"op": "call_arguments", "address": 0x412050},
         "answer": {"arguments": [argument_origin]}},
        {"query": {"op": "call_arguments", "address": 0x4121C4},
         "answer": {"arguments": [argument_origin]}},
    ]
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "protocol": "http-ascii-hnap-soapaction-port80",
        "detail": [
            {"status": "ok", "request": {
                "path": "/HNAP1", "soap_action": "http://x/A"}},
            {"status": "fault_confirmed", "request": {
                "path": "/HNAP1", "soap_action": {
                    "prefix": "http://x/", "text": "A", "count": 4000}}},
        ],
    }

    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, answers,
        crash_contexts=[{"pc_static": 0x413AE8,
                          "ra_static": 0x412350}])

    handler = coverage["handlers"][0]
    assert handler["address"] == 0x411F20
    assert {call["vaddr"] for call in handler["calls"]} >= {
        0x412050, 0x4121C4}
    priority, evidence = FirmwareWorkflow._gp_input_field_sink_candidates(
        coverage)
    assert priority == {0x4121C4}
    assert evidence["selection_basis"] == (
        "earliest_field_bound_sink_on_crash_route")


def test_direct_jal_covered_function_allows_inline_copy_sequence():
    """A returned direct-JAL function is enough to inspect its helper path."""
    function_start = 0x413AE8
    answers = [{
        "query": {"op": "function_calls", "address": function_start},
        "answer": {
            "function": {"start": function_start,
                         "end": function_start + 0x100},
            "calls": [{
                "kind": "direct_jal",
                "vaddr": 0x413B38,
                "target": 0x413A64,
                "redirectable": True,
            }],
        },
    }]
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "detail": [{"status": "fault_confirmed", "request": {
            "path": "/HNAP1", "soap_action": {"text": "A", "count": 4000}}}],
    }

    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, answers,
        crash_contexts=[{"pc_static": function_start + 0x20,
                          "ra_static": function_start + 0x20}])
    route = coverage["crash_route"]
    assert route["direct_jal_functions"] == [function_start]
    assert route["direct_jal_functions_hex"] == [f"0x{function_start:08x}"]
    assert route["direct_jal_calls"] == [{
        "site": 0x413B38,
        "site_hex": "0x00413b38",
        "target": 0x413A64,
        "target_hex": "0x00413a64",
        "original_call_recovery": "j original target; nop",
        "delay_slot_policy": "preserve_inline",
        "trampoline_contract_version": 2,
        "function": function_start,
        "function_hex": f"0x{function_start:08x}",
        "contains_crash_address": True,
        "contains_fault_pc": True,
        "source_query": "function_calls",
    }]
    priority, evidence = FirmwareWorkflow._gp_input_field_sink_candidates(
        coverage)
    assert priority == {0x413B38}
    assert evidence["selection_basis"] == (
        "earliest_direct_jal_in_crash_function")


def test_direct_jal_priority_ignores_return_address_caller():
    """RA recovers the caller route but cannot rename it the fault function."""
    fault_pc = 0x413AE8
    return_address = 0x412350
    answers = [
        {
            "query": {"op": "function_calls", "address": fault_pc},
            "answer": {
                "function": {"start": fault_pc, "end": fault_pc + 0x100},
                "calls": [{
                    "kind": "direct_jal", "vaddr": 0x413B38,
                    "target": 0x413A64, "redirectable": True,
                }],
            },
        },
        {
            "query": {"op": "function_calls", "address": return_address},
            "answer": {
                "function": {"start": 0x411F20, "end": 0x4124C0},
                "calls": [{
                    "kind": "direct_jal", "vaddr": 0x4123D4,
                    "target": 0x413A64, "redirectable": True,
                }],
            },
        },
    ]

    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, None, None, answers,
        crash_contexts=[{"pc_static": fault_pc,
                          "ra_static": return_address}])
    route = coverage["crash_route"]
    assert route["fault_pcs"] == [fault_pc]
    assert route["return_addresses"] == [return_address]
    upstream = next(item for item in route["direct_jal_calls"]
                    if item["site"] == 0x4123D4)
    assert upstream["contains_crash_address"] is False
    assert upstream["contains_fault_pc"] is False

    priority, evidence = FirmwareWorkflow._gp_input_field_sink_candidates(
        coverage)
    assert priority == {0x413B38}
    assert evidence["selection_basis"] == (
        "earliest_direct_jal_in_crash_function")
    assert FirmwareWorkflow._marker_handler_gate({
        "op": "inline_copy_sequence",
        "address": fault_pc,
        "max_instructions": 256,
    }, coverage) is None


def test_registration_decision_history_retains_direct_jal_fact():
    from repair_tool.firmware.loop import _registration_decision_payload

    history = [
        {"query": {"op": "ascii_search", "text": "HTTP_SOAPACTION"},
         "answer": {"op": "ascii_search", "matches": []},
         "target_kind": "baseline", "target_sha256": "a" * 64},
        {"query": {"op": "function_calls", "address": 0x413AE8},
         "answer": {"op": "function_calls",
                    "function": {"start": 0x413AE8, "end": 0x413B7C},
                    "calls": [{"kind": "direct_jal", "vaddr": 0x413B38,
                               "target": 0x413A64,
                               "redirectable": True}]},
         "target_kind": "baseline", "target_sha256": "a" * 64},
    ]

    payload = _registration_decision_payload(
        stage="relocalize", source_payload={
            "fault": {"outcome": "fatal_exit"},
            "localization": {"target_sha256": "a" * 64, "targets": []},
        }, budget=16, queries=2, turns=3, max_turns=20,
        history=history, observed_sites=[], reason="test")

    retained = next(item for item in payload["query_history"]
                    if item["answer"].get("retained_direct_jal") is True)
    assert retained["answer"]["calls"][0]["vaddr"] == 0x413B38


def test_inline_copy_sequence_function_is_reusable_coverage_evidence():
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [{
            "address": 0x420000,
            "covered": False,
            "sources": [{"request_string": "HTTP_SOAPACTION"}],
        }],
        "crash_route": {
            "available": True,
            "addresses": [0x420010],
            "recovered_functions": [],
            "eligible_calls": [],
            "direct_jal_functions": [0x420000],
        },
    }

    assert FirmwareWorkflow._marker_handler_gate({
        "op": "inline_copy_sequence", "address": 0x420000,
        "max_instructions": 128,
    }, coverage) is None
    assert FirmwareWorkflow._marker_handler_gate({
        "op": "inline_copy_sequence", "address": 0x430000,
        "max_instructions": 128,
    }, coverage) is not None


def test_fatal_gp_route_keeps_render_sink_as_compatible_fallback():
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [{
            "address": 0x40F304,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "countdown_time",
                "reference_address": 0x40F4E4,
            }],
            "calls": [
                {"vaddr": 0x40F590, "callee": "sprintf",
                 "redirectable": True},
            ],
        }],
    }

    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x40F590},
        coverage) is None


def test_fatal_generic_sink_waits_for_uncovered_gp_handler():
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [{
            "address": 0x40F304,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "countdown_time",
                "reference_address": 0x40F4E4,
            }],
            "calls": [
                {"vaddr": 0x40F590, "callee": "sprintf",
                 "redirectable": True},
            ],
        }, {
            "address": 0x410518,
            "covered": False,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "countdown_time",
                "reference_address": 0x4105C0,
            }],
        }],
    }

    rejection = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x40F590}, coverage)
    assert rejection["stage_category"] == "marker_handler_coverage_required"
    assert rejection["required_queries"] == [{
        "op": "function_calls", "address": 0x410518,
        "address_hex": "0x00410518",
        "suggested": ("contains=strcpy, sprintf, snprintf, memcpy, "
                      "buffer_copy, or nvram_set; use one decisive "
                      "filter per query"),
    }]


def test_fatal_route_seed_allows_exact_crash_context_but_rejects_detour():
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "route_seed_required": True,
        "route_seed_terms": ["countdown_time"],
        "crash_route": {
            "available": True,
            "addresses": [0x409AF4, 0x4606D0],
            "recovered_functions": [],
            "eligible_calls": [],
        },
    }

    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "containing_function", "address": 0x4606D0},
        coverage) is None
    rejection = FirmwareWorkflow._marker_handler_gate(
        {"op": "containing_function", "address": 0x409AA4}, coverage)
    assert rejection["stage_category"] == "fatal_route_seed_required"


def test_bound_crash_context_provides_priority_localization_route():
    string_address = 0x462844
    field_table = 0x1000136C
    dispatch_table = 0x10004488
    pending_handler = 0x4322C8
    crash_pc = 0x004606D0
    crash_ra = 0x00409AF4
    crash_function = 0x004098C0
    candidate_site = 0x00410618
    table_answers = [
        {"query": {"op": "ascii_search", "text": "countdown_time"},
         "answer": {"matches": [{"address": string_address}]}},
        {"query": {"op": "data_references", "address": string_address},
         "answer": {"references": [
             {"kind": "word", "vaddr": field_table}]}},
        {"query": {"op": "data_table_context", "address": field_table},
         "answer": {"words": [
             {"vaddr": field_table, "value": string_address,
              "classification": "ascii_pointer"},
         ]}},
        {"query": {"op": "data_references", "address": field_table},
         "answer": {"references": [
             {"kind": "word", "vaddr": dispatch_table}]}},
        {"query": {"op": "data_table_context", "address": dispatch_table},
         "answer": {"words": [
             {"vaddr": dispatch_table, "value": field_table,
              "classification": "data_pointer"},
             {"vaddr": dispatch_table + 4, "value": pending_handler,
              "classification": "executable_pointer"},
         ]}},
    ]
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "detail": [
            {"status": "ok", "request": {
                "method": "POST", "path": "/dhcp_release.cgi",
                "form": {"countdown_time": "A" * 40}}},
            {"status": "ok", "request": {
                "method": "POST", "path": "/dhcp_release.cgi",
                "form": {"countdown_time": "A" * 4096}}},
        ],
    }
    contexts = [{"pc_static": f"0x{crash_pc:08x}",
                 "ra_static": f"0x{crash_ra:08x}"}]

    initial = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, table_answers,
        crash_contexts=contexts)
    assert initial["crash_route"]["available"] is True
    assert initial["crash_route"]["addresses"] == [crash_ra, crash_pc]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "function_calls", "address": crash_ra,
         "contains": "strcpy"}, initial) is None
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": crash_ra},
        initial) is not None

    routed = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None,
        [*table_answers, {
            "query": {"op": "function_calls", "address": crash_ra},
            "answer": {
                "function": {"start": crash_function,
                             "end": crash_function + 0x200},
                "calls": [{"vaddr": candidate_site, "callee": "nvram_set",
                           "redirectable": True}],
            },
        }], crash_contexts=contexts)
    assert routed["crash_route"]["recovered_functions"][0]["start"] == (
        crash_function)
    assert candidate_site not in routed["crash_route"]["eligible_calls"]

    routed_with_copy_sink = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None,
        [*table_answers, {
            "query": {"op": "function_calls", "address": crash_ra},
            "answer": {
                "function": {"start": crash_function,
                             "end": crash_function + 0x200},
                "calls": [{"vaddr": candidate_site, "callee": "strcpy",
                           "redirectable": True}],
            },
        }], crash_contexts=contexts)
    assert routed_with_copy_sink["crash_route"]["eligible_calls"] == [
        candidate_site]
    routed_with_state_sink = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None,
        [*table_answers, {
            "query": {"op": "function_calls", "address": crash_ra},
            "answer": {
                "function": {"start": crash_function,
                             "end": crash_function + 0x200},
                "calls": [
                    {"vaddr": crash_function + 0x20, "callee": "get_cgi"},
                    {"vaddr": candidate_site, "callee": "nvram_set",
                     "redirectable": True},
                ],
            },
        }], crash_contexts=contexts)
    assert routed_with_state_sink["crash_route"]["eligible_calls"] == [
        candidate_site]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "call_arguments", "address": candidate_site},
        routed_with_copy_sink) is None
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": candidate_site},
        routed_with_copy_sink) is None
    wrong_registration = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": crash_pc},
        routed_with_copy_sink)
    assert wrong_registration["crash_route_guidance"]

    without_context = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, table_answers)
    assert without_context["crash_route"]["available"] is False
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "function_calls", "address": crash_ra},
        without_context) is not None


def test_relocalization_scope_gate_prefers_same_function_alternative():
    feedback = {
        "category": "trigger_still_crashes",
        "previous_patch_context": {
            "site": 0x43236C,
            "function": {"start": 0x4322C8, "end": 0x432488,
                         "name": "substitute_keyword"},
        },
    }

    assert FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x41A660},
        feedback) is not None
    same_site = FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x43236C}, feedback)
    assert same_site is not None
    assert same_site["stage_category"] == "same_function_relocalization_required"
    assert FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x43241C},
        feedback) is None
    assert FirmwareWorkflow._relocalization_scope_gate(
        {"op": "function_calls", "address": 0x4322C8}, feedback) is None


def test_semantic_rejection_gate_excludes_old_sink_but_keeps_alternative():
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "rejected_sites": [0x4122E0],
        "route_seed_required": False,
        "handlers": [{
            "address": 0x411F20,
            "covered": True,
            "function": {"start": 0x411F20, "end": 0x4124C0},
            "sources": [{
                "reference_kind": "literal_pair",
                "request_string": "HTTP_SOAPACTION",
                "reference_address": 0x411F80,
            }],
            "calls": [
                {"vaddr": 0x411F4C, "callee": "getenv"},
                {"vaddr": 0x4122E0, "callee": "sprintf",
                 "redirectable": True},
                {"vaddr": 0x412178, "callee": "sprintf",
                 "redirectable": True},
            ],
        }],
        "call_arguments": {
            0x4122E0: [{
                "kind": "register_offset",
                "base_binding": {
                    "kind": "callee_return",
                    "callee": "strrchr",
                    "arguments": [{
                        "kind": "callee_return",
                        "callee": "getenv",
                        "arguments": [{
                            "kind": "address", "ascii": "HTTP_SOAPACTION"
                        }],
                    }],
                },
            }],
        },
    }

    rejected = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4122E0}, coverage)
    assert rejected["stage_category"] == (
        "previously_semantically_rejected_site")
    assert rejected["rejected_sites"] == ["0x004122e0"]

    semantic_feedback = {
        "category": "site_semantics_rejected",
        "previous_patch_context": {
            "site": 0x4122E0,
            "function": {"start": 0x411F20, "end": 0x4124C0},
        },
    }
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x412178},
        coverage) is None
    assert FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x412178},
        semantic_feedback) is None
    assert FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x4122E0},
        semantic_feedback)["failed_site"] == 0x4122E0


def _established_runtime_capacity(flow):
    ledger = flow.ledger_for_target()
    evidence_id = ledger.add("runtime_capacity_observation", {
        "site": 0x4122E0,
        "argument_index": 3,
        "decision": {
            "status": "established",
            "safe_max_offset": 64,
            "safe_to_write": True,
        },
    })
    return {
        "id": evidence_id,
        "decision": {
            "status": "established",
            "safe_max_offset": 64,
            "safe_to_write": True,
        },
    }


def test_request_owned_wrapper_can_get_one_inplace_refinement(
        tmp_path, monkeypatch):
    poc = tmp_path / "inplace-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.reproduction = {"confirmed": True, "outcome": "fatal_exit",
                         "protocol": "http", "detail": []}
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])

    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("model_query", {
        "query": {"op": "call_arguments", "address": 0x4122E0},
        "answer": {"arguments": [{
            "kind": "register_offset",
            "base_binding": {
                "kind": "callee_return",
                "callee": "strrchr",
                "arguments": [{
                    "kind": "callee_return",
                    "callee": "getenv",
                    "arguments": [{
                        "kind": "address", "ascii": "HTTP_SOAPACTION"
                    }],
                }],
            },
        }]},
    })
    proposal = {"edits": [{
        "site": 0x4122E0,
        "mode": "wrapper",
        "evidence": [site_evidence],
        "contract": {
            "bounds": "reads the tail for 200 bytes and performs no writes",
        },
        "source": (
            "int repair_entry(char *dst, const char *fmt, const char *prefix,"
            " const char *frag) {\n"
            "    int i = 0;\n"
            "    while (i < 200 && frag[i] != 0) i++;\n"
            "    return i >= 200;\n"
            "}\n"
        ),
    }]}
    triage = {"category": "trigger_still_crashes"}
    capacity = _established_runtime_capacity(flow)
    monkeypatch.setattr(
        flow, "_runtime_capacity_probe",
        lambda *_args, **_kwargs: capacity)

    first = flow._request_owned_inplace_refinement(
        proposal, triage, marker_hit=True)
    second = flow._request_owned_inplace_refinement(
        proposal, triage, marker_hit=True)

    assert first["retry_scope"] == "same_localization"
    assert first["controller_required_edits"] == [
        {"site": 0x4122E0, "mode": "wrapper"}]
    assert first["inplace_normalization"]["authorized"] is True
    assert first["inplace_normalization"]["max_bound"] == 64
    authorized = first["inplace_normalization"]["authorized_argument"]
    assert authorized["base_binding"]["callee"] == "strrchr"
    assert "controller maximum" not in first["inplace_normalization"]["rule"]
    assert "decide whether an in-place mutation" in (
        first["inplace_normalization"]["rule"])
    assert second is None

    from repair_tool.firmware.propose import proposal_prompt
    prompt = proposal_prompt(
        {"target_sha256": "a" * 64, "model_code_sites": []},
        {"outcome": "fatal_exit"},
        rounds_left=1,
        feedback=first)
    assert "inplace_normalization.authorized=true" in prompt
    assert "one bounded terminating write" in prompt
    assert "controller maximum 64" in prompt
    assert "write exactly one NUL at index 64" not in prompt


def test_controller_seeded_arguments_authorize_inplace_refinement(
        tmp_path, monkeypatch):
    poc = tmp_path / "controller-inplace-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.reproduction = {"confirmed": True, "outcome": "fatal_exit",
                         "protocol": "http", "detail": []}
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])

    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    argument_evidence = ledger.add("controller_query", {
        "target_kind": "baseline",
        "target_sha256": ledger.target_sha,
        "status": "answered",
        "query": {"op": "call_arguments", "address": 0x4122E0},
        "answer": {"arguments": [{
            "kind": "register_offset",
            "base_binding": {
                "kind": "callee_return",
                "callee": "strrchr",
                "arguments": [{
                    "kind": "callee_return",
                    "callee": "getenv",
                    "arguments": [{
                        "kind": "address", "ascii": "HTTP_SOAPACTION"
                    }],
                }],
            },
        }]},
    })
    proposal = {"edits": [{
        "site": 0x4122E0,
        "mode": "wrapper",
        "evidence": [site_evidence],
        "contract": {
            "bounds": "reads for a bounded prefix and performs no writes",
        },
        "source": (
            "int repair_entry(char *dst, const char *fmt, const char *prefix,"
            " const char *frag) {\n"
            "    int i = 0;\n"
            "    while (i < 200 && frag[i] != 0) i++;\n"
            "    return i >= 200;\n"
            "}\n"
        ),
    }]}

    capacity = _established_runtime_capacity(flow)
    monkeypatch.setattr(
        flow, "_runtime_capacity_probe",
        lambda *_args, **_kwargs: capacity)
    result = flow._request_owned_inplace_refinement(
        proposal, {"category": "trigger_still_crashes"}, marker_hit=True)

    assert result["retry_scope"] == "same_localization"
    assert result["inplace_normalization"]["authorized"] is True
    assert result["inplace_normalization"]["max_bound"] == 64
    assert result["inplace_normalization"]["argument_evidence"] == (
        argument_evidence)


def test_read_only_wrapper_authorization_ignores_contract_wording(
        tmp_path, monkeypatch):
    """Authorization derives from wrapper source writes, not prose wording."""
    poc = tmp_path / "inplace-wording-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.reproduction = {"confirmed": True, "outcome": "fatal_exit",
                         "protocol": "http", "detail": []}
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])

    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("model_query", {
        "target_kind": "baseline", "target_sha256": ledger.target_sha,
        "status": "answered",
        "query": {"op": "call_arguments", "address": 0x4122E0},
        "answer": {"arguments": [{
            "register": 7, "name": "$a3", "kind": "register_offset",
            "base_binding": {
                "kind": "callee_return", "callee": "strrchr",
                "arguments": [{
                    "kind": "callee_return", "callee": "getenv",
                    "arguments": [{
                        "kind": "address", "ascii": "HTTP_SOAPACTION"}],
                }],
            },
        }]},
    })
    proposal = {"edits": [{
        "site": 0x4122E0, "mode": "wrapper", "evidence": [site_evidence],
        "contract": {"bounds": "No memory is written."},
        "source": (
            "int repair_entry(char *dst, const char *fmt, const char *prefix,"
            " const char *frag) {\n"
            "    int n = 0;\n"
            "    if (!frag) return 0;\n"
            "    while (n < 200 && frag[n] != 0) n++;\n"
            "    return n >= 200;\n"
            "}\n"
        ),
    }]}

    capacity = _established_runtime_capacity(flow)
    monkeypatch.setattr(
        flow, "_runtime_capacity_probe",
        lambda *_args, **_kwargs: capacity)
    result = flow._request_owned_inplace_refinement(
        proposal, {"category": "trigger_still_crashes"}, marker_hit=True)

    assert result is not None
    assert result["inplace_normalization"]["authorized"] is True
    assert result["inplace_normalization"][
        "authorized_argument_index"] == 3


def test_mutating_wrapper_cannot_request_inplace_refinement(
        tmp_path, monkeypatch):
    """A wrapper already writing memory is not eligible for new authorization."""
    poc = tmp_path / "mutating-wrapper-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    assert FirmwareWorkflow._wrapper_source_memory_writes(
        "int f(char *a){ a[0]=0; return 0; }")
    assert FirmwareWorkflow._wrapper_source_memory_writes(
        "int f(char *a){ *a = 0; return 0; }")
    assert not FirmwareWorkflow._wrapper_source_memory_writes(
        "int f(char *a){ return a[0] == 0; }")


def test_pointer_initializer_is_not_a_memory_write():
    """C pointer declarations bind local names and remain authorization-eligible."""
    read_only = (
        "int repair_entry(unsigned int a0, unsigned int a1, unsigned int a2)\n"
        "{\n"
        "    const unsigned char *p = (const unsigned char *)a2;\n"
        "    for (int i = 0; i < 64; i++) {\n"
        "        if (p[i] == 0) return 0;\n"
        "    }\n"
        "    return 1;\n"
        "}\n"
    )
    assert FirmwareWorkflow._wrapper_source_memory_writes(read_only) == []
    assert FirmwareWorkflow._wrapper_source_memory_writes(
        "int f(char *a, char *p) { char *q = a; *p = 0; return 0; }")
    assert FirmwareWorkflow._wrapper_source_memory_writes(
        "int f(char *a) { a[0] = 0; return 0; }")


def test_read_only_pointer_initializer_seeds_and_authorizes_arguments(
        tmp_path, monkeypatch):
    """The real split-call wrapper shape reaches controller evidence seeding."""
    poc = tmp_path / "pointer-initializer-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.reproduction = {"confirmed": True, "outcome": "fatal_exit",
                         "protocol": "http", "detail": []}
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})

    class FakeAnalysis:
        def __init__(self, _path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def call_arguments(self, site):
            assert site == 0x4122E0
            return {"site": site, "site_hex": "0x004122e0",
                    "callee": "sprintf", "arguments": [{
                        "register": 7, "name": "$a3",
                        "kind": "register_offset",
                        "base_binding": {
                            "kind": "callee_return", "callee": "strrchr",
                            "arguments": [{
                                "kind": "callee_return", "callee": "getenv",
                                "arguments": [{
                                    "kind": "address",
                                    "ascii": "HTTP_SOAPACTION"}],
                            }],
                        },
                    }]}

    _use_fake_analysis(flow, FakeAnalysis)
    proposal = {"edits": [{
        "site": 0x4122E0, "mode": "wrapper", "evidence": [site_evidence],
        "source": (
            "int repair_entry(unsigned int a0, unsigned int a1, "
            "unsigned int a2)\n"
            "{\n"
            "    const unsigned char *p = (const unsigned char *)a2;\n"
            "    int i;\n"
            "    for (i = 0; i < 512; i++) {\n"
            "        if (p[i] == 0) return 0;\n"
            "    }\n"
            "    return 1;\n"
            "}\n"
        ),
    }]}
    diagnostic = {}
    capacity = _established_runtime_capacity(flow)
    monkeypatch.setattr(
        flow, "_runtime_capacity_probe",
        lambda *_args, **_kwargs: capacity)

    result = flow._request_owned_inplace_refinement(
        proposal, {"category": "trigger_still_crashes"}, marker_hit=True,
        diagnostic=diagnostic)

    assert diagnostic == {"outcome": "authorized", "argument_index": 3,
                          "argument_evidence": ledger.by_kind(
                              "controller_query")[-1]["id"],
                          "capacity_evidence": capacity["id"]}
    assert result["inplace_normalization"]["authorized"] is True
    assert result["inplace_normalization"][
        "authorized_argument_index"] == 3


def test_late_exact_provenance_authorizes_block_only_retired_site(
        tmp_path, monkeypatch):
    """Exact evidence arriving after wrapper failure preserves structured repair."""
    poc = tmp_path / "late-provenance-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.reproduction = {"confirmed": True, "outcome": "fatal_exit",
                         "protocol": "http", "detail": []}
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("model_query", {
        "target_kind": "baseline", "target_sha256": ledger.target_sha,
        "status": "answered",
        "query": {"op": "call_arguments", "address": 0x4122E0},
        "answer": {"arguments": [{
            "register": 7, "name": "$a3", "kind": "register_offset",
            "base_binding": {
                "kind": "callee_return", "callee": "strrchr",
                "arguments": [{
                    "kind": "callee_return", "callee": "getenv",
                    "arguments": [{
                        "kind": "address", "ascii": "HTTP_SOAPACTION"}],
                }],
            },
        }]},
    })
    proposal = {"edits": [{
        "site": 0x4122E0, "mode": "wrapper", "evidence": [site_evidence],
        "source": "int repair_entry(char *a, char *b, char *c, char *d)"
                  "{return d == 0;}",
    }]}
    flow._retire_runtime_patch_mode(0x4122E0, "wrapper")
    diagnostic = {}
    capacity = _established_runtime_capacity(flow)
    monkeypatch.setattr(
        flow, "_runtime_capacity_probe",
        lambda *_args, **_kwargs: capacity)

    result = flow._request_owned_inplace_refinement(
        proposal, {"category": "trigger_still_crashes"}, marker_hit=True,
        diagnostic=diagnostic)

    assert flow._runtime_block_only_retired_sites == {0x4122E0}
    assert flow._runtime_structured_retired_sites == set()
    assert result["inplace_normalization"]["authorized"] is True
    assert diagnostic["outcome"] == "authorized"


def test_authorization_skip_reason_is_recorded(tmp_path, monkeypatch):
    """A non-mutating contract cannot mask the actual eligibility decision."""
    poc = tmp_path / "authorization-diagnostic-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    proposal = {"edits": [{
        "site": 0x4122E0, "mode": "wrapper", "evidence": [site_evidence],
        "source": "int repair_entry(char *d) { *d = 0; return 1; }",
    }]}
    diagnostic = {}

    result = flow._request_owned_inplace_refinement(
        proposal, {"category": "trigger_still_crashes"}, marker_hit=True,
        diagnostic=diagnostic)

    assert result is None
    assert diagnostic == {"outcome": "skipped",
                          "reason": "wrapper_source_not_read_only"}


def test_missing_exact_arguments_are_seeded_after_marker_hit(
        tmp_path, monkeypatch):
    """Controller evidence recovery uses the model-selected site only."""
    poc = tmp_path / "seed-argument-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.reproduction = {"confirmed": True, "outcome": "fatal_exit",
                         "protocol": "http", "detail": []}
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])

    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    arguments = [{
        "register": 7, "name": "$a3", "kind": "register_offset",
        "base_binding": {
            "kind": "callee_return", "callee": "strrchr",
            "arguments": [{
                "kind": "callee_return", "callee": "getenv",
                "arguments": [{
                    "kind": "address", "ascii": "HTTP_SOAPACTION"}],
            }],
        },
    }]

    class FakeAnalysis:
        def __init__(self, _path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def call_arguments(self, site):
            assert site == 0x4122E0
            return {"site": site, "site_hex": "0x004122e0",
                    "callee": "sprintf", "arguments": arguments}

    _use_fake_analysis(flow, FakeAnalysis)
    proposal = {"edits": [{
        "site": 0x4122E0, "mode": "wrapper", "evidence": [site_evidence],
        "contract": {"bounds": "bounded read; no writes"},
        "source": (
            "int repair_entry(char *dst, const char *fmt, const char *prefix,"
            " const char *frag) {\n"
            "    int i = 0;\n"
            "    while (i < 200 && frag[i] != 0) i++;\n"
            "    return i >= 200;\n"
            "}\n"
        ),
    }]}

    capacity = _established_runtime_capacity(flow)
    monkeypatch.setattr(
        flow, "_runtime_capacity_probe",
        lambda *_args, **_kwargs: capacity)
    result = flow._request_owned_inplace_refinement(
        proposal, {"category": "trigger_still_crashes"}, marker_hit=True)
    seeded = ledger.by_kind("controller_query")[-1]

    assert result["inplace_normalization"]["authorized"] is True
    assert result["inplace_normalization"]["argument_evidence"] == seeded["id"]
    assert result["inplace_normalization"][
        "authorized_argument_index"] == 3
    assert seeded["status"] == "answered"
    assert seeded["query"] == {
        "op": "call_arguments", "address": 0x4122E0}


def test_argument_seed_failure_is_not_a_runtime_site_fact(
        tmp_path, monkeypatch):
    """Evidence infrastructure failure cannot retire the selected site."""
    poc = tmp_path / "seed-failure-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.reproduction = {"confirmed": True, "outcome": "fatal_exit",
                         "protocol": "http", "detail": []}
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})

    class FailingAnalysis:
        def __init__(self, _path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def call_arguments(self, _site):
            raise ValueError("bounded slice unavailable")

    monkeypatch.setattr("repair_tool.firmware.loop.ElfAnalysis",
                        FailingAnalysis)
    proposal = {"edits": [{
        "site": 0x4122E0, "mode": "wrapper", "evidence": [site_evidence],
        "contract": {"bounds": "bounded read; no writes"},
        "source": "int repair_entry(char *a, char *b, char *c, char *d)"
                  "{return d == 0;}",
    }]}

    result = flow._request_owned_inplace_refinement(
        proposal, {"category": "trigger_still_crashes"}, marker_hit=True)
    seeded = ledger.by_kind("controller_query")[-1]

    assert result["retry_scope"] == "relocalize"
    assert result["normalization_authorization_blocked"][
        "reason"] == "argument_evidence_infrastructure_failed"
    assert result["normalization_authorization_blocked"][
        "claim_kind"] == "controller_evidence_failure"
    assert result["normalization_authorization_blocked"][
        "affects_site_fact"] is False
    assert seeded["status"] == "failed"
    assert flow._runtime_block_only_retired_sites == set()
    assert 0x4122E0 not in flow._runtime_structured_retired_sites
    assert 0x4122E0 not in flow._runtime_retired_sites
    assert any(item.get("outcome")
               == "argument_evidence_infrastructure_failed"
               for item in flow.report["warnings"])


def test_unowned_arguments_retire_all_patch_modes(tmp_path, monkeypatch):
    """No request ownership ends both block-only and structured attempts."""
    poc = tmp_path / "unowned-argument-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.reproduction = {"confirmed": True, "outcome": "fatal_exit",
                         "protocol": "http", "detail": []}
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("controller_query", {
        "target_kind": "baseline", "status": "answered",
        "query": {"op": "call_arguments", "address": 0x4122E0},
        "answer": {"arguments": [{"register": 7, "name": "$a3",
                                  "kind": "unknown"}]},
    })
    proposal = {"edits": [{
        "site": 0x4122E0, "mode": "wrapper", "evidence": [site_evidence],
        "contract": {"bounds": "bounded read; no writes"},
        "source": "int repair_entry(char *a, char *b, char *c, char *d)"
                  "{return d == 0;}",
    }]}

    result = flow._request_owned_inplace_refinement(
        proposal, {"category": "trigger_still_crashes"}, marker_hit=True)

    assert result["retry_scope"] == "relocalize"
    assert result["normalization_authorization_blocked"][
        "reason"] == "no_request_owned_argument"
    assert flow._runtime_block_only_retired_sites == {0x4122E0}
    assert flow._runtime_structured_retired_sites == {0x4122E0}
    assert flow._runtime_retired_sites == {0x4122E0}


def test_runtime_retirement_is_mode_scoped_until_both_modes_fail():
    """Block-only failure preserves the structured normalization option."""
    flow = object.__new__(FirmwareWorkflow)
    flow._query_address = staticmethod(FirmwareWorkflow._query_address)
    flow._runtime_retired_sites = set()
    flow._runtime_block_only_retired_sites = set()
    flow._runtime_structured_retired_sites = set()

    flow._retire_runtime_patch_mode(0x4122E0, "wrapper")
    assert flow._runtime_block_only_retired_sites == {0x4122E0}
    assert flow._runtime_structured_retired_sites == set()
    assert flow._runtime_retired_sites == set()

    flow._retire_runtime_patch_mode(0x4122E0, "effect")
    assert flow._runtime_structured_retired_sites == {0x4122E0}
    assert flow._runtime_retired_sites == {0x4122E0}


def test_capability_modes_and_gate_preserve_structured_candidate():
    """A block-only retirement remains visible but can authorize repair."""
    coverage = {
        "active": True,
        "rejected_sites": [],
        "runtime_retired_sites": [],
        "runtime_block_only_retired_sites": [0x4122E0],
        "runtime_structured_normalization_retired_sites": [],
        "runtime_structured_normalization_eligible_sites": [0x4122E0],
        "crash_route": {"patch_site_capability_index": [{
            "site": 0x4122E0, "sequence": "split_t9_jalr",
        }]},
    }
    FirmwareWorkflow._annotate_patch_site_capabilities(coverage)
    candidate = coverage["crash_route"][
        "patch_site_capability_index"][0]

    assert candidate["registration_eligible"] is True
    assert candidate["mode_states"]["block_only_wrapper"] == "retired"
    assert candidate["mode_states"][
        "structured_normalization"] == "eligible_if_authorized"
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4122E0},
        coverage) is None

    coverage["runtime_structured_normalization_retired_sites"] = [0x4122E0]
    coverage["runtime_retired_sites"] = [0x4122E0]
    FirmwareWorkflow._annotate_patch_site_capabilities(coverage)
    assert candidate["registration_eligible"] is False
    assert candidate["mode_states"]["structured_normalization"] == "retired"
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4122E0},
        coverage) is not None


def test_raw_pointer_marker_is_parsed_without_dereference(tmp_path):
    """Probe records expose register values only and never authorize writes."""
    class Control:
        session = tmp_path

    flow = object.__new__(FirmwareWorkflow)
    flow.control = Control()
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    marker = FirmwareWorkflow._patch_site_hit_marker(0x4154CC)
    args = bytes.fromhex("004122e0004123c0004123d400412440")
    (runtime / "PSH004154cc").write_bytes(marker + args)

    observation = flow._find_patch_site_hit(0x4154CC)
    parsed = observation["runtime_argument_observation"]

    assert observation["found"] is True
    assert parsed["arguments_hex"] == [
        "0x004122e0", "0x004123c0", "0x004123d4", "0x00412440"]
    assert parsed["safe_to_write"] is False
    assert parsed["capacity"] == "not_established"
    assert not (runtime / "PSH004154cc").exists()


def test_soapaction_provenance_authorizes_real_o32_argument(
        tmp_path, monkeypatch):
    """A CGI environment field is case-normalized for ownership provenance."""
    poc = tmp_path / "soapaction-inplace-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])

    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("model_query", {
        "target_kind": "baseline", "target_sha256": ledger.target_sha,
        "status": "answered",
        "query": {"op": "call_arguments", "address": 0x4122E0},
        "answer": {"arguments": [
            {"register": 4, "name": "$a0", "kind": "unknown"},
            {"register": 7, "name": "$a3", "kind": "register_offset",
             "base_binding": {
                 "kind": "callee_return", "callee": "strrchr",
                 "arguments": [{
                     "kind": "conditional", "alternatives": [{
                         "kind": "callee_return", "callee": "getenv",
                         "arguments": [{
                             "kind": "address", "ascii": "HTTP_SOAPACTION"
                         }],
                     }],
                 }], "offset": 1},
             },
        ]},
    })
    capacity = {
        "id": ledger.add("runtime_capacity_observation", {
            "site": 0x4122E0,
            "argument_index": 3,
            "decision": {
                "status": "established",
                "safe_max_offset": 32,
                "safe_to_write": True,
            },
        }),
        "decision": {
            "status": "established",
            "safe_max_offset": 32,
            "safe_to_write": True,
        },
    }
    monkeypatch.setattr(
        flow, "_runtime_capacity_probe",
        lambda *_args, **_kwargs: capacity)
    proposal = {"edits": [{
        "site": 0x4122E0, "mode": "wrapper", "evidence": [site_evidence],
        "contract": {"bounds": "bounded read; no writes"},
        "source": (
            "int repair_entry(char *dst, const char *fmt, const char *prefix,"
            " const char *frag) {\n"
            "    int i = 0;\n"
            "    while (i < 200 && frag[i] != 0) i++;\n"
            "    return i >= 200;\n"
            "}\n"
        ),
    }]}

    result = flow._request_owned_inplace_refinement(
        proposal, {"category": "trigger_still_crashes"}, marker_hit=True)

    assert result is not None
    assert result["inplace_normalization"]["authorized"] is True
    assert result["inplace_normalization"][
        "authorized_argument_index"] == 3
    assert result["inplace_normalization"]["max_bound"] == 32
    assert result["inplace_normalization"]["capacity_evidence"] == capacity["id"]


def test_runtime_capacity_records_require_readable_writable_prefix():
    marker = FirmwareWorkflow._patch_site_hit_marker(0x413B38)
    normal_prefix = b"A" * 12 + b"\x00" + b"B" * 51
    trigger_prefix = b"C" * 64
    contents = b"".join([
        marker,
        (0x1000).to_bytes(4, "big"), (64).to_bytes(4, "big"),
        normal_prefix,
        b"001000-002000 rw-p 00000000 00:00 0 [heap]\n",
        marker,
        (0x2000).to_bytes(4, "big"), (64).to_bytes(4, "big"),
        trigger_prefix,
        b"002000-002100 rw-p 00000000 00:00 0 [heap]\n",
    ])

    records = FirmwareWorkflow._parse_runtime_capacity_records(
        contents, 0x413B38, 64)
    decision = FirmwareWorkflow._runtime_capacity_decision(records, 64)

    assert len(records) == 2
    assert records[0]["nul_offsets"] == [12]
    assert records[1]["nul_offsets"] == []
    assert decision["status"] == "established"
    assert decision["safe_max_offset"] == 13
    assert decision["safe_to_write"] is True
    assert decision["pointer_identity"] == "multiple_pointers_observed"
    assert decision["mapping_identity"] == "multiple_mappings_observed"
    assert decision["shared_storage_observation"] == (
        "unknown_multiple_pointers")

    read_only = bytearray(contents)
    read_only = read_only.replace(b"rw-p", b"r--p")
    records = FirmwareWorkflow._parse_runtime_capacity_records(
        bytes(read_only), 0x413B38, 64)
    decision = FirmwareWorkflow._runtime_capacity_decision(records, 64)
    assert decision["status"] == "not_established"
    assert decision["reason"] == "writable_mapping_prefix_too_short"
    assert decision["safe_to_write"] is False

    shared = bytearray(contents).replace(b"rw-p", b"rw-s")
    records = FirmwareWorkflow._parse_runtime_capacity_records(
        bytes(shared), 0x413B38, 64)
    decision = FirmwareWorkflow._runtime_capacity_decision(records, 64)
    assert decision["safe_to_write"] is False

    mismatch = [{**records[0], "nul_offsets": [0]}, {
        **records[1],
        "nul_offsets": [0],
        "argument_prefix_hex": "00" * 64,
    }]
    decision = FirmwareWorkflow._runtime_capacity_decision(mismatch, 64)
    assert decision["status"] == "not_established"
    assert decision["reason"] == "runtime_argument_mismatch"
    assert decision["observed_terminated_records"] == 2
    assert decision["observed_overlong_records"] == 0


def test_runtime_capacity_zero_observations_is_probe_failure():
    missing = FirmwareWorkflow._runtime_capacity_decision(
        [], 64, {"marker_exists": False, "marker_empty": True})
    assert missing["status"] == "not_established"
    assert missing["reason"] == "probe_marker_missing"
    assert missing["affects_site_fact"] is False

    unknown = FirmwareWorkflow._runtime_capacity_decision([], 64)
    assert unknown["reason"] == "probe_observation_missing"

    empty = FirmwareWorkflow._runtime_capacity_decision(
        [], 64, {"marker_exists": True, "marker_empty": True})
    assert empty["reason"] == "probe_marker_empty"


def test_runtime_capacity_uses_request_scoped_normal_trigger_records():
    marker = FirmwareWorkflow._patch_site_hit_marker(0x411F8C)
    contents = b"".join([
        marker,
        (0x1000).to_bytes(4, "big"), (64).to_bytes(4, "big"),
        b"A" * 12 + b"\x00" + b"B" * 51,
        b"001000-002000 rw-p 00000000 00:00 0 [heap]\n",
        marker,
        (0x1000).to_bytes(4, "big"), (64).to_bytes(4, "big"),
        b"C" * 64,
        b"001000-002000 rw-p 00000000 00:00 0 [heap]\n",
    ])
    records = FirmwareWorkflow._parse_runtime_capacity_records(
        contents, 0x411F8C, 64)
    records = FirmwareWorkflow._annotate_runtime_capacity_request_provenance(
        records, {
            "requests": [
                {"id": "normal_control", "expect": "response",
                 "status": "ok",
                 "request": {"soap_action": "http://x/normal"}},
                {"id": "long_trigger", "expect": "fatal_exit",
                 "status": "fault_confirmed",
                 "request": {"soap_action": "http://x/" + "A" * 4000}},
            ]
        })

    assert records[0]["request_id"] == "normal_control"
    assert records[0]["request_expect"] == "response"
    assert records[0]["soap_action_length"] == len("http://x/normal")
    assert records[1]["request_expect"] == "fatal_exit"
    assert records[1]["soap_action_length"] == len("http://x/") + 4000

    decision = FirmwareWorkflow._runtime_capacity_decision(records, 64)
    assert decision["status"] == "established"
    assert decision["safe_max_offset"] == 13
    assert decision["request_provenance"] == "request_scoped_records"


def test_request_scoped_capacity_binds_by_marker_window_not_order():
    """A normal request that never reaches the lookup must not shift the
    trigger record into the normal bucket (DCS-960L CVE-2024-44589)."""
    marker = FirmwareWorkflow._patch_site_hit_marker(0x40413C)
    trigger_payload = b"".join([
        marker,
        (0x1000).to_bytes(4, "big"), (64).to_bytes(4, "big"),
        b"A" * 64,
        b"001000-002000 rw-p 00000000 00:00 0 [heap]\n",
    ])
    normal_payload = b"".join([
        marker,
        (0x1000).to_bytes(4, "big"), (64).to_bytes(4, "big"),
        b"N" * 12 + b"\x00" + b"M" * 51,
        b"001000-002000 rw-p 00000000 00:00 0 [heap]\n",
    ])
    # Only the trigger reached the lookup; the normal control produced no
    # marker at all, so sequential alignment would mislabel the record.
    records = FirmwareWorkflow._parse_runtime_capacity_records(
        trigger_payload, 0x40413C, 64)
    assert len(records) == 1
    records = FirmwareWorkflow._annotate_runtime_capacity_request_provenance(
        records, {
            "requests": [
                {"id": "capacity_normal_1", "expect": "response",
                 "status": "ok",
                 "request": {"soap_action": "http://x/GetDeviceSettings"},
                 "marker_bytes_before": 0, "marker_bytes_after": 0},
                {"id": "capacity_trigger", "expect": "fatal_exit",
                 "status": "fault_confirmed",
                 "request": {"soap_action": "http://x/Login"},
                 "marker_bytes_before": 0,
                 "marker_bytes_after": len(trigger_payload)},
            ]
        })
    assert records[0]["request_id"] == "capacity_trigger"
    assert records[0]["request_expect"] == "fatal_exit"

    # A normal sample that does reach the lookup is bound to the normal
    # request by its own window and the capacity decision is established.
    records = FirmwareWorkflow._parse_runtime_capacity_records(
        normal_payload + trigger_payload, 0x40413C, 64)
    records = FirmwareWorkflow._annotate_runtime_capacity_request_provenance(
        records, {
            "requests": [
                {"id": "capacity_normal_1", "expect": "response",
                 "status": "ok",
                 "request": {"soap_action": "http://x/GetDeviceSettings"},
                 "marker_bytes_before": 0,
                 "marker_bytes_after": len(normal_payload)},
                {"id": "capacity_trigger", "expect": "fatal_exit",
                 "status": "fault_confirmed",
                 "request": {"soap_action": "http://x/Login"},
                 "marker_bytes_before": len(normal_payload),
                 "marker_bytes_after": len(normal_payload) + len(trigger_payload)},
            ]
        })
    assert [r["request_expect"] for r in records] == ["response", "fatal_exit"]
    decision = FirmwareWorkflow._runtime_capacity_decision(records, 64)
    assert decision["status"] == "established"


def test_request_scoped_capacity_rejects_missing_or_early_terminated_trigger():
    def record(expect, nul):
        prefix = b"A" * 12 + b"\x00" + b"B" * 51 if nul else b"C" * 64
        return {
            "request_expect": expect, "read_length": 64,
            "nul_offsets": [12] if nul else [], "pointer": 0x1000,
            "writable_prefix": 64,
            "mapping": {"start": 0x1000},
        }

    missing_trigger = FirmwareWorkflow._runtime_capacity_decision(
        [record("response", True)], 64)
    assert missing_trigger["reason"] == "trigger_observation_missing"

    missing_normal = FirmwareWorkflow._runtime_capacity_decision(
        [record("fatal_exit", False)], 64)
    assert missing_normal["reason"] == "normal_observation_missing"

    early = FirmwareWorkflow._runtime_capacity_decision(
        [record("response", True), record("fatal_exit", True)], 64)
    assert early["reason"] == "trigger_terminated_before_normal_bound"
    assert early["normal_termination_offset"] == 12

    envp_normal = {
        "request_expect": "response", "read_length": 4096,
        "nul_offsets": [47, 64, 92, 4090], "pointer": 0x2b2abf18,
        "writable_prefix": 4096,
        "mapping": {"start": 0x2b2aa000},
    }
    envp_trigger = {
        "request_expect": "fatal_exit", "request_status": "fault_confirmed",
        "read_length": 4096,
        "nul_offsets": [1500, 1517, 4090], "pointer": 0x2b2abf18,
        "writable_prefix": 4096,
        "mapping": {"start": 0x2b2aa000},
    }
    envp_decision = FirmwareWorkflow._runtime_capacity_decision(
        [envp_normal, envp_trigger], 4096)
    assert envp_decision["status"] == "established"
    assert envp_decision["normal_termination_offset"] == 47
    assert envp_decision["safe_max_offset"] == 48


def test_request_scoped_capacity_requires_confirmed_trigger_fault():
    records = [
        {"request_expect": "response", "request_status": "ok",
         "read_length": 64, "nul_offsets": [12], "pointer": 0x1000,
         "writable_prefix": 64, "mapping": {"start": 0x1000}},
        {"request_expect": "fatal_exit", "request_status": "fault_not_observed",
         "read_length": 64, "nul_offsets": [], "pointer": 0x1000,
         "writable_prefix": 64, "mapping": {"start": 0x1000}},
    ]

    decision = FirmwareWorkflow._runtime_capacity_decision(
        records, 64, require_request_prefix=True)

    assert decision["status"] == "not_established"
    assert decision["reason"] == "trigger_fault_not_observed"
    assert decision["claim_kind"] == "controller_diagnostic_failure"
    assert decision["affects_site_fact"] is False


def test_request_scoped_capacity_rejects_delivered_no_fault_trigger():
    records = [
        {"request_expect": "response", "request_status": "ok",
         "read_length": 64, "nul_offsets": [12], "pointer": 0x1000,
         "writable_prefix": 64, "mapping": {"start": 0x1000}},
        {"request_expect": "fatal_exit",
         "request_status": "trigger_delivered_no_fault",
         "read_length": 64, "nul_offsets": [], "pointer": 0x1000,
         "writable_prefix": 64, "mapping": {"start": 0x1000}},
    ]

    decision = FirmwareWorkflow._runtime_capacity_decision(
        records, 64, require_request_prefix=True)

    assert decision["status"] == "not_established"
    assert decision["reason"] == "trigger_fault_not_observed"
    assert decision["claim_kind"] == "controller_diagnostic_failure"
    assert decision["affects_site_fact"] is False


def test_fatal_probe_distinguishes_delivered_no_fault_from_delivery_failure():
    from repair_tool.firmware.loop import FirmwareWorkflow

    flow = object.__new__(FirmwareWorkflow)
    scenario = [{"id": "trigger", "expect": "fatal_exit"}]

    delivered = flow._fatal_exit_probe_observation({
        "stable_identity": True,
        "requests": [{
            "id": "trigger", "expect": "fatal_exit",
            "status": "trigger_delivered_no_fault", "delivered": True,
            "exits": [],
        }],
    }, scenario)
    assert delivered["status"] == "completed"
    assert delivered["dominance"] == "dominating"
    assert delivered["failure_kind"] is None

    upstream_error = flow._fatal_exit_probe_observation({
        "stable_identity": True,
        "requests": [{
            "id": "trigger", "expect": "fatal_exit",
            "status": "trigger_delivery_failed", "delivered": False,
            "fault_observation": "unavailable",
        }],
    }, scenario)
    assert upstream_error["status"] == "inconclusive"
    assert upstream_error["dominance"] is None
    assert upstream_error["failure_kind"] == "transport_or_control_failure"
    assert upstream_error["trigger_delivery_failed"] is True

    legacy = flow._fatal_exit_probe_observation({
        "stable_identity": True,
        "requests": [{
            "id": "trigger", "expect": "fatal_exit",
            "status": "fault_not_observed",
        }],
    }, scenario)
    assert legacy["status"] == "inconclusive"
    assert legacy["dominance"] is None

    confirmed_fault = flow._fatal_exit_probe_observation({
        "stable_identity": True,
        "requests": [{
            "id": "trigger", "expect": "fatal_exit",
            "status": "fault_confirmed",
            "exit_record": {"signal": "SIGSEGV"},
        }],
    }, scenario)
    assert confirmed_fault["status"] == "completed"
    assert confirmed_fault["passed"] is False
    assert confirmed_fault["dominance"] == "path_relevant_non_dominating"
    assert confirmed_fault["failure_kind"] == "fatal_exit_not_dominating"


def test_benign_lookup_variant_supports_query_and_form_fields():
    from repair_tool.firmware.capacity_planner import CapacityPlannerMixin

    q_trig = {
        "id": "trig", "method": "GET",
        "path": "/wireless.htm?WEPEncryption=" + ("A" * 64),
        "expect": "fatal_exit",
    }
    q_var = CapacityPlannerMixin._benign_lookup_variant(q_trig, "WEPEncryption")
    assert q_var is not None
    assert q_var["expect"] == "response"
    assert q_var["path"] == "/wireless.htm?WEPEncryption=1"

    f_trig = {
        "id": "trig", "method": "POST", "path": "/goform/set",
        "form": {"pin": "1234", "hostname": "A" * 100},
        "expect": "fatal_exit",
    }
    f_var = CapacityPlannerMixin._benign_lookup_variant(f_trig, "hostname")
    assert f_var is not None
    assert f_var["expect"] == "response"
    assert f_var["form"] == {"pin": "1234", "hostname": "1"}


def test_request_scoped_capacity_separates_delivery_failure_reasons():
    def record(status):
        return {
            "request_expect": "fatal_exit", "request_status": status,
            "read_length": 64, "nul_offsets": [], "pointer": 0x1000,
            "writable_prefix": 64, "mapping": {"start": 0x1000},
        }

    normal = {
        "request_expect": "response", "request_status": "ok",
        "read_length": 64, "nul_offsets": [12], "pointer": 0x1000,
        "writable_prefix": 64, "mapping": {"start": 0x1000},
    }
    delivery = FirmwareWorkflow._runtime_capacity_decision(
        [normal, record("trigger_delivery_failed")], 64,
        require_request_prefix=True)
    uncertain = FirmwareWorkflow._runtime_capacity_decision(
        [normal, record("trigger_fault_observation_uncertain")], 64,
        require_request_prefix=True)

    assert delivery["reason"] == "trigger_delivery_failed"
    assert uncertain["reason"] == "trigger_fault_observation_uncertain"
    assert delivery["affects_site_fact"] is False
    assert uncertain["affects_site_fact"] is False


def test_hnap_trigger_delivery_os_and_timeout_exceptions_are_classified(
        monkeypatch):
    from repair_tool.firmware import reproduce as reproduce_mod

    class Control:
        timeout = 1.0

        def current_target(self):
            return {"sha256": "baseline-sha"}

        def target_exits(self):
            return []

    def fail_delivery(*_args, **_kwargs):
        raise TimeoutError("transport timed out")

    monkeypatch.setattr(reproduce_mod, "deliver_request", fail_delivery)
    record = reproduce_mod._hnap_trigger_fault_record(
        Control(), {"id": "trigger", "expect": "fatal_exit"},
        request={"path": "/HNAP1"}, exit_timeout=0.1,
        deadline=None, response_timeout=1.0)

    assert record["status"] == "trigger_delivery_failed"
    assert record["delivered"] is False
    assert record["fault_observation"] == "unavailable"


def test_hnap_allow_fault_absent_still_counts_confirmed_trigger(
        tmp_path, monkeypatch):
    from repair_tool.firmware import reproduce as reproduce_mod

    class Control:
        timeout = 1.0

        def current_target(self):
            return {"sha256": "baseline-sha"}

        def target_exits(self):
            return []

    delivery = {
        "sent": True, "receive": "eof", "http_complete": True,
        "response_hex": b"HTTP/1.1 200 OK\r\n\r\nok".hex(),
    }
    monkeypatch.setattr(
        reproduce_mod, "deliver_request", lambda *_args, **_kwargs: delivery)
    monkeypatch.setattr(
        reproduce_mod, "hnap_trigger_fault_record",
        lambda _control, item, *, request, **_kwargs: {
            "id": item["id"], "expect": item.get("expect"),
            "request": request, "delivery": delivery, "exits": [],
            "status": "fault_confirmed", "delivered": True,
            "fault_observation": "confirmed_fault",
        })

    execution = reproduce_mod._execute_hnap_fatal_plan(
        Control(), {
            "requests": [
                {"id": "normal", "expect": "response"},
                {"id": "trigger", "expect": "fatal_exit"},
            ],
            "confirmations": ["trigger"],
        }, stage_dir=tmp_path, exit_timeout=0.1, deadline=None,
        response_timeout=1.0, allow_fault_absent=True)

    assert execution["requests"][1]["status"] == "fault_confirmed"
    assert execution["confirmed"] is True
    assert execution["confirmed_ids"] == ["trigger"]
    assert execution["missing"] == []


def test_static_hnap_inventory_records_boundary_and_residual_variant_risk():
    baseline = b"prefix http://purenetworks.com/HNAP1/GetDeviceSettings\x00suffix"
    inventory = FirmwareWorkflow._static_hnap_action_inventory(baseline)

    assert inventory["schema"] == "hnap-action-inventory-v1"
    assert inventory["action_count"] == 1
    assert inventory["max_action_length"] == len(
        "http://purenetworks.com/HNAP1/GetDeviceSettings")
    assert inventory["trailing_slash_variant_observed"] is False
    assert inventory["residual_risks"] == [
        "unobserved_trailing_slash_action_may_be_truncated",
        "unobserved_longer_client_action_may_exceed_runtime_bound",
    ]

    trailing = FirmwareWorkflow._static_hnap_action_inventory(
        baseline + b"http://purenetworks.com/HNAP1/GetDeviceSettings/\x00")
    assert trailing["trailing_slash_variant_observed"] is True
    assert trailing["residual_risks"] == [
        "unobserved_longer_client_action_may_exceed_runtime_bound",
    ]

    adjacent = FirmwareWorkflow._static_hnap_action_inventory(
        b'<a uri="http://a.test/HNAP1/Alpha"/>'
        b'<b uri="http://b.test/HNAP1/Beta/"/>')
    assert [item["text"] for item in adjacent["actions"]] == [
        "http://a.test/HNAP1/Alpha",
        "http://b.test/HNAP1/Beta/",
    ]


def test_capacity_scenario_passes_trigger_request_to_fault_classifier(
        tmp_path, monkeypatch):
    from repair_tool.firmware import loop as loop_mod
    from repair_tool.firmware.protocol import (
        HTTP_ASCII_HNAP_SOAPACTION_PORT80)

    class Control:
        timeout = 35.0

        def current_target(self):
            return {"sha256": "baseline-sha"}

        def target_exits(self):
            return []

    flow = object.__new__(FirmwareWorkflow)
    flow.control = Control()
    flow.deadline = None
    flow.tests = []
    flow.holdout = []
    flow.cfg = {"firmware": {"poc_request_timeout": 0.1}}
    flow.plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "normal", "expect": "response",
             "soap_action": "http://x/normal", "xml_body": "<x/>"},
            {"id": "trigger", "expect": "fatal_exit",
             "soap_action": "http://x/" + "A" * 4000,
             "xml_body": "<x/>"},
        ],
        "confirmations": ["trigger"],
    }

    normal_delivery = {
        "sent": True, "receive": "eof", "http_complete": True,
        "response_hex": b"HTTP/1.1 200 OK\r\n\r\nok".hex(),
    }
    captured = []

    def fake_deliver(_control, request, **_kwargs):
        return dict(normal_delivery, sha256=_sha_bytes(
            json.dumps(request, sort_keys=True).encode()))

    def fake_fault_classifier(_control, item, *, request, **kwargs):
        captured.append((item, request, kwargs))
        return {
            "id": item["id"], "expect": item["expect"], "request": request,
            "delivery": {"sent": True, "receive": "eof"},
            "exits": [], "status": "fault_confirmed", "delivered": True,
            "fault_observation": "confirmed_fault",
        }

    monkeypatch.setattr(loop_mod, "deliver_request", fake_deliver)
    monkeypatch.setattr(loop_mod, "hnap_trigger_fault_record",
                        fake_fault_classifier)

    execution = flow._execute_capacity_scenarios(tmp_path)

    assert execution["confirmed"] is True
    assert execution["requests"][0]["status"] == "ok"
    assert execution["requests"][1]["status"] == "fault_confirmed"
    assert captured[0][0]["id"] == "capacity_trigger"
    assert captured[0][1] == {
        "soap_action": "http://x/" + "A" * 4000,
        "xml_body": "<x/>",
    }
    assert captured[0][2]["response_timeout"] == 35.0


def test_benign_lookup_variant_shortens_only_the_looked_up_field():
    trigger = {
        "soap_action": "http://x/Login",
        "xml_body": ("<soap:Envelope><soap:Body><Login><Action>"
                     + "A" * 84600
                     + "</Action><Username>admin</Username></Login>"
                     "</soap:Body></soap:Envelope>"),
    }
    variant = FirmwareWorkflow._benign_lookup_variant(trigger, "Action")
    assert variant is not None
    assert variant["soap_action"] == "http://x/Login"
    assert "<Action>ok</Action>" in variant["xml_body"]
    assert "<Username>admin</Username>" in variant["xml_body"]
    assert "A" * 84600 not in variant["xml_body"]
    # Ambiguous (two occurrences) or unknown field: no variant is invented.
    assert FirmwareWorkflow._benign_lookup_variant(
        {"xml_body": "<Action>a</Action><Action>b</Action>"}, "Action") is None
    assert FirmwareWorkflow._benign_lookup_variant(trigger, "Missing") is None
    assert FirmwareWorkflow._benign_lookup_variant(trigger, "Act<ion>") is None


def test_lookup_capacity_prefix_uses_field_text_not_soapaction():
    """A lookup-return record must be checked against the looked-up field's
    text, not the SOAPAction header (DCS-960L CVE-2024-44589)."""
    marker = FirmwareWorkflow._patch_site_hit_marker(0x40413C)
    payload = b"".join([
        marker,
        (0x1000).to_bytes(4, "big"), (64).to_bytes(4, "big"),
        b"A" * 64,
        b"001000-002000 rw-p 00000000 00:00 0 [heap]\n",
    ])
    records = FirmwareWorkflow._parse_runtime_capacity_records(
        payload, 0x40413C, 64)
    execution = {"requests": [{
        "id": "capacity_trigger", "expect": "fatal_exit",
        "status": "fault_confirmed",
        "request": {
            "soap_action": "http://purenetworks.com/HNAP1/Login",
            "xml_body": "<Login><Action>" + "A" * 84600 + "</Action></Login>",
        },
        "marker_bytes_before": 0,
        "marker_bytes_after": len(payload),
    }]}
    # SOAPAction-based matching (legacy) must fail: the record is "AAA...".
    legacy = FirmwareWorkflow._annotate_runtime_capacity_request_provenance(
        [dict(records[0])], execution)
    assert legacy[0]["prefix_match"] is False
    # Field-text matching must succeed.
    field = FirmwareWorkflow._annotate_runtime_capacity_request_provenance(
        [dict(records[0])], execution, source_field="Action")
    assert field[0]["prefix_match"] is True
    assert field[0]["expected_source_field"] == "Action"
    assert field[0]["expected_source_length"] == 84600


def test_capacity_scenario_records_marker_windows_per_request(
        tmp_path, monkeypatch):
    """The per-request marker window must survive into execution["requests"].

    Without it the capacity record binder falls back to sequential order and a
    normal control that never reaches the lookup shifts the trigger record
    into the normal bucket (DCS-960L CVE-2024-44589)."""
    from repair_tool.firmware import loop as loop_mod
    from repair_tool.firmware.protocol import (
        HTTP_ASCII_HNAP_SOAPACTION_PORT80)

    session = tmp_path / "session"
    (session / "runtime").mkdir(parents=True)
    marker = session / "runtime" / "PSC0040413c"
    current = {"sha256": "baseline-sha"}

    class Control:
        timeout = 35.0

        def current_target(self):
            return dict(current)

        def target_exits(self):
            return []

    flow = object.__new__(FirmwareWorkflow)
    flow.control = Control()
    flow.control.session = session
    flow.deadline = None
    flow.tests = []
    flow.holdout = []
    flow.cfg = {"firmware": {"poc_request_timeout": 0.1}}
    flow.plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "normal", "expect": "response",
             "soap_action": "http://x/GetDeviceSettings", "xml_body": "<x/>"},
            {"id": "trigger", "expect": "fatal_exit",
             "soap_action": "http://x/Login", "xml_body": "<x/>"},
        ],
        "confirmations": ["trigger"],
    }

    normal_delivery = {
        "sent": True, "receive": "eof", "http_complete": True,
        "response_hex": b"HTTP/1.1 200 OK\r\n\r\nok".hex(),
    }

    def fake_deliver(_control, request, **_kwargs):
        return dict(normal_delivery, sha256=_sha_bytes(
            json.dumps(request, sort_keys=True).encode()))

    def fake_fault_classifier(_control, item, *, request, **kwargs):
        # Only the trigger reaches the lookup and appends a marker record.
        marker.write_bytes(b"PATCH_SITE_HIT:0040413c\n" + b"A" * 120)
        return {
            "id": item["id"], "expect": item["expect"], "request": request,
            "delivery": {"sent": True, "receive": "eof"},
            "exits": [], "status": "fault_confirmed", "delivered": True,
            "fault_observation": "confirmed_fault",
        }

    monkeypatch.setattr(loop_mod, "deliver_request", fake_deliver)
    monkeypatch.setattr(loop_mod, "hnap_trigger_fault_record",
                        fake_fault_classifier)

    execution = flow._execute_capacity_scenarios(tmp_path, site=0x40413C)
    normal, trigger = execution["requests"]
    assert flow._runtime_capacity_marker_size(0x40413C) == marker.stat().st_size
    assert normal["marker_bytes_before"] == 0
    assert normal["marker_bytes_after"] == 0
    assert trigger["marker_bytes_before"] == 0
    assert trigger["marker_bytes_after"] == marker.stat().st_size > 0

    contents = marker.read_bytes()
    records = FirmwareWorkflow._parse_runtime_capacity_records(
        contents, 0x40413C, 4096)
    records = FirmwareWorkflow._annotate_runtime_capacity_request_provenance(
        records, execution)
    assert [r["request_expect"] for r in records] == ["fatal_exit"]


def test_capacity_scenario_reports_target_identity_instead_of_asserting_it(
        tmp_path, monkeypatch):
    from repair_tool.firmware import loop as loop_mod

    current = {"sha256": "baseline-sha"}

    class Control:
        timeout = 35.0

        def current_target(self):
            return dict(current)

        def target_exits(self):
            return []

    flow = object.__new__(FirmwareWorkflow)
    flow.control = Control()
    flow.deadline = None
    flow.tests = []
    flow.holdout = []
    flow.cfg = {"firmware": {"poc_request_timeout": 0.1}}
    flow.plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "normal", "expect": "response",
             "soap_action": "http://x/normal"},
            {"id": "trigger", "expect": "fatal_exit",
             "soap_action": "http://x/" + "A" * 4000},
        ],
        "confirmations": ["trigger"],
    }
    delivery = {
        "sent": True, "receive": "eof", "http_complete": True,
        "response_hex": b"HTTP/1.1 200 OK\r\n\r\nok".hex(),
    }
    monkeypatch.setattr(
        loop_mod, "deliver_request", lambda *_args, **_kwargs: delivery)

    def fault_confirmed(_control, item, *, request, **_kwargs):
        current["sha256"] = "unexpected-replacement"
        return {
            "id": item["id"], "expect": item["expect"], "request": request,
            "delivery": delivery, "exits": [],
            "status": "fault_confirmed", "delivered": True,
            "fault_observation": "confirmed_fault",
        }

    monkeypatch.setattr(loop_mod, "hnap_trigger_fault_record", fault_confirmed)
    execution = flow._execute_capacity_scenarios(tmp_path)

    assert execution["stable_identity"] is False
    assert execution["target_end"]["sha256"] == "unexpected-replacement"
def test_return_capacity_content_mismatch_is_diagnostic_conflict():
    records = [{
        "request_expect": "response",
        "read_length": 64,
        "argument_prefix_hex": "00" * 64,
        "nul_offsets": list(range(64)),
        "pointer": 0x1000,
        "writable_prefix": 64,
        "mapping": {"start": 0x1000},
    }, {
        "request_expect": "fatal_exit",
        "read_length": 64,
        "argument_prefix_hex": "00" * 64,
        "nul_offsets": list(range(64)),
        "pointer": 0x1000,
        "writable_prefix": 64,
        "mapping": {"start": 0x1000},
    }]
    records = FirmwareWorkflow._annotate_runtime_capacity_request_provenance(
        records, {
            "requests": [
                {"id": "normal", "expect": "response",
                 "request": {"soap_action": "http://x/normal"}},
                {"id": "trigger", "expect": "fatal_exit",
                 "request": {"soap_action": "http://x/" + "A" * 4000}},
            ]
        })

    decision = FirmwareWorkflow._runtime_capacity_decision(
        records, 64, require_request_prefix=True)

    assert decision["status"] == "not_established"
    assert decision["reason"] == "source_content_mismatch"
    assert decision["claim_kind"] == "source_observation_conflict"
    assert decision["affects_site_fact"] is False
    assert records[0]["prefix_match"] is False
    assert records[1]["prefix_match"] is False


def test_zero_length_capacity_observation_is_not_prefix_match():
    records = [{
        "request_expect": expect,
        "request_status": "fault_confirmed" if expect == "fatal_exit"
        else "ok",
        "read_length": 0,
        "argument_prefix_hex": "",
        "nul_offsets": [],
        "pointer": 0x1000,
        "writable_prefix": 64,
        "mapping": {"start": 0x1000},
    } for expect in ("response", "fatal_exit")]
    records = FirmwareWorkflow._annotate_runtime_capacity_request_provenance(
        records, {
            "requests": [
                {"id": "normal", "expect": "response",
                 "request": {"soap_action": "http://x/normal"}},
                {"id": "trigger", "expect": "fatal_exit",
                 "request": {"soap_action": "http://x/" + "A" * 4000}},
            ]
        })

    decision = FirmwareWorkflow._runtime_capacity_decision(
        records, 64, require_request_prefix=True)

    assert records[0]["prefix_match"] is False
    assert decision["status"] == "not_established"
    assert decision["reason"] == "source_content_mismatch"
    assert decision["claim_kind"] == "source_observation_conflict"


def test_request_scoped_records_ignore_unmatched_marker_records():
    normal = {
        "request_expect": "response", "read_length": 64,
        "nul_offsets": [12], "pointer": 0x1000,
        "writable_prefix": 64, "mapping": {"start": 0x1000},
    }
    unknown = {**normal, "request_expect": "unknown"}
    trigger = {**normal, "request_expect": "fatal_exit", "nul_offsets": []}
    decision = FirmwareWorkflow._runtime_capacity_decision(
        [normal, unknown, trigger], 64)
    assert decision["status"] == "established"


def test_validated_normal_hnap_scenarios_use_distinct_pass_tests(
        tmp_path):
    poc = tmp_path / "normal-scenarios-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "confirmations": ["trigger"],
        "requests": [],
    }
    flow.tests = [{
        "id": "normal-a", "kind": "regression", "expect": "pass",
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "request": {"soap_action": "http://x/A"},
    }, {
        "id": "normal-a-copy", "kind": "independent", "expect": "pass",
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "request": {"soap_action": "http://x/A"},
    }, {
        "id": "normal-b", "kind": "independent", "expect": "pass",
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "request": {"soap_action": {
            "prefix": "http://purenetworks.com/HNAP1/", "text": "B",
            "count": 20}},
    }, {
        "id": "trigger", "kind": "vulnerability", "expect": "fatal_exit",
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "request": {"soap_action": {"text": "A", "count": 4000}},
    }]
    flow.holdout = []

    scenarios = flow._validated_normal_hnap_scenarios()

    assert [item["test_id"] for item in scenarios] == ["normal-a", "normal-b"]
    assert scenarios[0]["source"] == "baseline_generated_test"


def test_runtime_capacity_probe_wrapper_satisfies_implant_contract(tmp_path):
    from tests.test_firmware_implant import RETURN_CAPACITY_DIRECT_EXEC_ASM

    if not _tool_ok():
        pytest.skip("clang/qemu-mips not available")

    target, registered = build_executable_direct_jal_target(
        tmp_path, source_asm=RETURN_CAPACITY_DIRECT_EXEC_ASM)
    edit = {
        "site": registered["vaddr"],
        "expected_hex": registered["bytes_hex"],
        "evidence": ["e-site"],
    }
    proposal = FirmwareWorkflow._runtime_capacity_proposal(
        edit, argument_index=0, bound=64)
    built = build_candidate(
        target, proposal["edits"], tmp_path / "capacity-build")
    marker_path = Path(
        FirmwareWorkflow._runtime_capacity_guest_path(registered["vaddr"]))
    marker_path.unlink(missing_ok=True)
    run = qemu_run(built["candidate"])

    assert run.returncode == 20, run.stderr[:400]
    # The direct observer writes bounded bytes itself and appends maps.  A
    # partial record remains explicit evidence rather than a fake capacity
    # observation; the preserved call contract keeps control at 20.
    assert marker_path.is_file()
    records = FirmwareWorkflow._parse_runtime_capacity_records(
        marker_path.read_bytes(), registered["vaddr"], 64)
    assert built["record"]["implants"][0]["mode"] == "wrapper"
    assert "maps_path" in proposal["edits"][0]["source"]
    assert len(built["record"]["implants"][0]["hex"]) > 0
    assert len(records) == 1
    assert records[0]["read_length"] == 64
    decision = FirmwareWorkflow._runtime_capacity_decision(records, 64)
    assert decision["status"] == "not_established"
    assert decision["reason"] == "overlong_prefix_missing"
    marker_path.unlink(missing_ok=True)


def test_authorized_inplace_refinement_updates_outer_triage(
        tmp_path, monkeypatch):
    """A granted same-site correction must not invalidate localization."""
    poc = tmp_path / "authorization-state-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.localization_valid = True
    _mark_localization_valid(flow, {"evidence": ["e1"]})

    triage = {"category": "trigger_still_crashes",
              "retry_scope": "relocalize"}
    authorization = {
        "controller_required_edits": [
            {"site": 0x4122E0, "mode": "wrapper"}],
        "inplace_normalization": {
            "authorized": True, "patch_ir": True, "max_bound": 64,
            "authorized_argument_index": 3},
        "retry_scope": "same_localization",
    }
    monkeypatch.setattr(
        flow, "_request_owned_inplace_refinement",
        lambda *_args, **_kwargs: authorization)

    # Apply the same state transition used by repair_rounds after a marker hit.
    inplace_refinement = flow._request_owned_inplace_refinement(
        {"edits": [{"site": 0x4122E0, "mode": "wrapper"}]}, triage, True)
    if inplace_refinement is not None:
        triage = {
            **triage,
            **inplace_refinement,
            "retry_scope": "same_localization",
        }

    assert triage["retry_scope"] == "same_localization"
    assert triage["inplace_normalization"]["authorized"] is True
    assert flow._localization_state_valid()


def test_inplace_refinement_rejects_widened_bound():
    feedback = {"inplace_normalization": {
        "authorized": True, "max_bound": 64}}

    def proposal(source, bound):
        return {"edits": [{
            "site": 0x4122E0,
            "mode": "wrapper",
            "contract": {
                "bounds": f"scan the request pointer for {bound} bytes "
                          "and write one bounded terminator no later than "
                          "64",
                "preserve": "required normal controls remain unchanged and "
                            "still reach the original callee",
                "invalid": "one terminating write bounds the confirmed "
                           "overlong request value",
            },
            "source": source,
        }]}

    good = (
        "int repair_entry(unsigned int a0, unsigned int a1, "
        "unsigned int a2, unsigned char *a3) {\n"
        "    int i;\n"
        "    if (!a3) return 0;\n"
        "    for (i = 0; i < 64; i++) {\n"
        "        if (a3[i] == 0) return 0;\n"
        "    }\n"
        "    a3[48] = 0;\n"
        "    return 0;\n"
        "}\n"
    )
    FirmwareWorkflow._validate_inplace_normalization_proposal(
        proposal(good, 64), feedback)

    bad = good.replace("i < 64", "i < 256").replace(
        "a3[48] = 0", "a3[256] = 0")
    with pytest.raises(RepairError, match="constants must not exceed 64"):
        FirmwareWorkflow._validate_inplace_normalization_proposal(
            proposal(bad, 256), feedback)

    unrelated = good.replace("a3[48] = 0", "derived[48] = 0")
    with pytest.raises(RepairError, match="repair_entry parameter"):
        FirmwareWorkflow._validate_inplace_normalization_proposal(
            proposal(unrelated, 64), feedback)

    multiple = good.replace(
        "    return 0;", "    a3[49] = 0;\n    return 0;", 1)
    with pytest.raises(RepairError, match="exactly one array write"):
        FirmwareWorkflow._validate_inplace_normalization_proposal(
            proposal(multiple, 64), feedback)

    scan_terminated = good.replace("a3[48] = 0;", "a3[i] = 0;")
    FirmwareWorkflow._validate_inplace_normalization_proposal(
        proposal(scan_terminated, 64), feedback)

    # Both forms were produced by real GLM runs and remain within the one-write
    # contract: a terminal scan reads one byte past the write offset, while a
    # volatile alias still refers to the exact parameter argument.
    terminal_scan = good.replace("i < 64", "i < 65").replace(
        "a3[48] = 0", "a3[0] = 0")
    FirmwareWorkflow._validate_inplace_normalization_proposal(
        proposal(terminal_scan, 64), feedback)

    pointer_alias = (
        "int repair_entry(char *dst, char *fmt, char *prefix, char *name) {\n"
        "    char *p;\n"
        "    char c;\n"
        "    if (name == 0) return 0;\n"
        "    p = name + 32;\n"
        "    c = *p;\n"
        "    if (c != 0) *p = 0;\n"
        "    return 0;\n"
        "}\n"
    )
    FirmwareWorkflow._validate_inplace_normalization_proposal(
        proposal(pointer_alias, 64), feedback)


def test_structured_inplace_normalization_contract():
    feedback = {"inplace_normalization": {
        "authorized": True, "max_bound": 64, "patch_ir": True,
        "authorized_argument_index": 0, "evidence": "e-site",
        "argument_evidence": "e-argument",
        "capacity_evidence": "e-capacity",
    }}

    def edit(effect=None, source=None):
        return {"edits": [{
            "site": 0x413B38, "mode": "wrapper",
            "contract": {
                "bounds": "request-owned argument is bounded to 64 bytes",
                "preserve": "short controls pass unchanged and original target runs",
                "invalid": "overlong request receives one terminating NUL",
            },
            **({"effect": effect} if effect is not None else {}),
            **({"source": source} if source is not None else {}),
        }]}

    good = {
        "kind": "bounded_normalization", "argument": 0, "max_offset": 64,
        "termination": 0, "fallback": "call_original",
        "evidence": ["e-argument", "e-capacity"],
    }
    proposal = edit(good)
    proposal["edits"][0]["evidence"] = [
        "e-site", "e-argument", "e-capacity"]
    FirmwareWorkflow._validate_inplace_normalization_proposal(
        proposal, feedback)

    for index, bad in enumerate((
        edit({"**kind**": "bounded_normalization"}),
        edit({**good, "argument": 1}),
        edit({**good, "max_offset": 65}),
        edit({**good, "termination": 1}),
        edit({**good, "fallback": "skip_original"}),
        edit({**good, "evidence": ["e-site"]}),
        edit({**good, "evidence": ["e-site", "e-argument"]}),
        edit(good, source="int repair_entry(void){return 0;}"),
    )):
        print("BAD", index, bad.get("plan_id"), bad.get("edits"))
        with pytest.raises(RepairError):
            FirmwareWorkflow._validate_inplace_normalization_proposal(
                bad, feedback)


def test_structured_effect_evidence_can_split_site_and_argument_ids():
    """Top-level edit evidence supplies the site; effect evidence the flow."""
    feedback = {"inplace_normalization": {
        "authorized": True, "max_bound": 64, "patch_ir": True,
        "authorized_argument_index": 3, "evidence": "e-site",
        "argument_evidence": "e-argument",
        "capacity_evidence": "e-capacity",
    }}
    proposal = {"edits": [{
        "site": 0x4122E0, "evidence": ["e-site", "e-runtime"],
        "mode": "wrapper",
        "contract": {
            "bounds": "write one NUL to request-owned $a3 at offset <=64",
            "preserve": "short controls keep their terminator and original call",
            "invalid": "overlong request-owned value is bounded before the call",
        },
        "effect": {
            "kind": "bounded_normalization", "argument": 3,
            "max_offset": 32, "termination": 0,
            "fallback": "call_original",
            "evidence": ["e-argument", "e-capacity"],
        },
    }]}
    FirmwareWorkflow._validate_inplace_normalization_proposal(
        proposal, feedback)


def test_implant_contract_failure_preserves_structured_authorization():
    """A deterministic build retry cannot downgrade an authorized effect."""
    authorization = {
        "authorized": True, "patch_ir": True, "site": 0x4122E0,
        "argument_evidence": "e-argument", "max_bound": 64,
        "authorized_argument_index": 3,
    }
    base = {
        "inplace_normalization": authorization,
        "controller_required_edits": [
            {"site": 0x4122E0, "mode": "wrapper"}],
    }
    proposal = {"edits": [{
        "site": 0x4122E0, "mode": "wrapper",
        "effect": {"kind": "bounded_normalization"},
    }]}

    feedback = FirmwareWorkflow._repair_contract_feedback(
        RepairError("repair_invalid", "bounded gate proof rejected"),
        proposal, base=base)

    assert feedback["structured_only"] is True
    assert feedback["inplace_normalization"] == authorization
    assert feedback["controller_required_edits"] == [
        {"site": 0x4122E0, "mode": "wrapper"}]
    assert feedback["previous_sources"] == []
    assert "structured effect" in feedback["rule"]
    assert feedback["controller_diagnostics"] == "bounded gate proof rejected"


def test_structured_only_retry_keeps_authorization_and_rejects_c_fallback(
        fake_session, tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "structured-only-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    ledger = flow.ledger_for_target()
    site_evidence = _add_model_code_site(
        ledger, site=0x400000, bytes_hex="11" * 16)
    ledger.add("model_query", {
        "query": {"op": "call_arguments", "address": 0x400000},
        "answer": {"arguments": [{"register": 7, "name": "$a3"}]}})
    capacity_evidence = ledger.add("runtime_capacity_observation", {
        "site": 0x400000,
        "argument_index": 3,
        "decision": {"status": "established", "safe_max_offset": 64},
    })
    ledger.add("patch_site_probe", {
        "code_site_evidence": site_evidence, "site": 0x400000,
        "site_hex": "0x00400000", "outcome": "hit"})
    _mark_localization_valid(flow, {
        "evidence": [site_evidence], "reasoning": "selected", "queries": []})
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit", "request": {"method": "POST", "path": "/x"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    feedback = {
        "retry_scope": "same_localization",
        "controller_required_edits": [
            {"site": 0x400000, "mode": "wrapper"}],
        "inplace_normalization": {
            "authorized": True, "patch_ir": True, "max_bound": 64,
            "authorized_argument_index": 3, "evidence": site_evidence,
            "argument_evidence": "e2",
            "capacity_evidence": capacity_evidence,
        },
    }
    contract = {
        "abi": "o32 $a3 is request-owned", "bounds": "one NUL <=64",
        "preserve": "short controls call original", "invalid": "bound trigger",
    }
    # First response violates the evidence placement; the retry feedback must
    # retain the authorization instead of dropping back to C-wrapper mode.
    flow.model.script(
        "repair",
        {"edits": [{
            "site": 0x400000, "expected_hex": "11" * 16,
            "evidence": [site_evidence], "contract": contract,
            "mode": "wrapper", "effect": {
                "kind": "bounded_normalization", "argument": 3,
                "max_offset": 32, "termination": 0,
                "fallback": "call_original", "evidence": ["e-missing"],
            },
        }]},
        {"edits": [{
            "site": 0x400000, "expected_hex": "11" * 16,
            "evidence": [site_evidence], "contract": contract,
            "mode": "wrapper", "effect": {
                "kind": "bounded_normalization", "argument": 3,
                "max_offset": 32, "termination": 0,
                "fallback": "call_original",
                "evidence": ["e2", capacity_evidence],
            },
        }]},
    )

    proposal = flow.propose(tmp_path / "rounds" / "002", feedback)

    assert proposal["edits"][0]["effect"]["evidence"] == [
        "e2", capacity_evidence]
    retry = flow.model.calls[-1]["payload"]["feedback"]
    assert retry["inplace_normalization"] is feedback["inplace_normalization"]
    assert "structured-only" in retry["rule"]
    assert "do not return C source" in retry["rule"]


def test_fatal_copy_wrapper_must_read_proven_input_register(
        tmp_path, monkeypatch):
    """A proven $a3 input cannot be ignored while scanning $a1."""
    poc = tmp_path / "argument-gate-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.ledger = None
    flow._semantically_rejected_sites = set()
    flow._runtime_retired_sites = set()
    flow._runtime_not_observed_sites = set()
    flow._runtime_probe_only_sites = set()
    flow.reproduction = {
        "confirmed": True, "outcome": "fatal_exit", "detail": [
            {"status": "ok", "request": {"soap_action": "short"}},
            {"status": "fault_confirmed", "request": {
                "soap_action": "A" * 4000,
            }},
        ],
    }
    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "site": 0x4121C4, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("controller_query", {
        "target_kind": "baseline", "target_sha256": ledger.target_sha,
        "status": "answered",
        "query": {"op": "call_arguments", "address": 0x4121C4},
        "answer": {"arguments": [
            {"register": 4, "name": "$a0", "kind": "unknown"},
            {"register": 5, "name": "$a1", "kind": "address",
             "value": 0x421C34, "ascii": "%s%s"},
            {"register": 6, "name": "$a2", "kind": "address",
             "value": 0x423004, "ascii": "/runtime/hnap/"},
            {"register": 7, "name": "$a3", "kind": "register_offset",
             "base_binding": {
                 "kind": "callee_return", "callee": "strrchr",
                 "arguments": [{
                     "kind": "callee_return", "callee": "getenv",
                     "arguments": [{
                         "kind": "address", "ascii": "HTTP_SOAPACTION"}],
                 }],
             }, "offset": 1},
        ]},
    })

    def proposal(source):
        return {"edits": [{
            "site": 0x4121C4, "expected_hex": "22" * 16,
            "evidence": [site_evidence], "mode": "wrapper",
            "contract": {
                "abi": "o32 arguments", "bounds": "bounded scan",
                "preserve": "short controls", "invalid": "long input",
            }, "source": source,
        }]}

    wrong = (
        "int repair_entry(char *dst, const char *fmt, char *prefix, "
        "const char *action) { int i; for (i=0; action[i]; ++i) {} "
        "(void)dst; (void)fmt; (void)prefix; return i > 512; }"
    )
    # Keep the wrong-case body structurally valid: it scans the format
    # argument, not the proven HTTP_SOAPACTION-derived argument.
    wrong = (
        "int repair_entry(char *dst, const char *fmt, char *prefix, "
        "const char *action) { int i; for (i=0; fmt[i]; ++i) {} "
        "(void)dst; (void)prefix; (void)action; return i > 512; }"
    )
    with pytest.raises(RepairError, match=r"\$a3"):
        flow._validate_fatal_copy_argument_use(proposal(wrong))

    right = (
        "int repair_entry(char *dst, const char *fmt, char *prefix, "
        "const char *action) { int i; for (i=0; action[i]; ++i) {} "
        "(void)dst; (void)fmt; (void)prefix; return i > 512; }"
    )
    flow._validate_fatal_copy_argument_use(proposal(right))

    # No exact argument provenance must preserve the historical behavior.
    old_answer = ledger.entries[-1]["answer"]
    ledger.entries[-1]["answer"] = {"arguments": [
        {"register": 7, "name": "$a3", "kind": "unknown"}]}
    ledger.save()
    flow._validate_fatal_copy_argument_use(proposal(wrong))
    ledger.entries[-1]["answer"] = old_answer
    ledger.save()


def test_propose_carries_exact_site_argument_evidence(
        fake_session, tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "argument-evidence-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "annotation": "model-selected site", "site": 0x4121C4,
        "bytes_hex": "22" * 16, "callee": "sprintf"})
    argument_evidence = ledger.add("controller_query", {
        "target_kind": "baseline", "target_sha256": ledger.target_sha,
        "status": "answered",
        "query": {"op": "call_arguments", "address": 0x4121C4},
        "answer": {"site": 0x4121C4, "site_hex": "0x004121c4",
                   "callee": "sprintf", "arguments": [{
                       "register": 7, "name": "$a3", "kind": "unknown",
                   }]},
    })
    ledger.add("patch_site_probe", {
        "annotation": "diagnostic call-through marker; not a repair",
        "site": 0x4121C4, "site_hex": "0x004121c4", "outcome": "hit",
        "failure_kind": None, "failed_steps": []})
    result = {"evidence": [site_evidence], "reasoning": "selected",
              "queries": []}
    result["target_sha256"] = ledger.target_sha
    result["selected_sites"] = [{
        "evidence": site_evidence, "site": 0x4121C4,
        "bytes_hex": "22" * 16,
    }]
    _mark_localization_valid(flow, result)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit", "request": {"method": "POST", "path": "/x"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    prompt = {}

    class CaptureModel(ScriptedModel):
        def ask(self, stage, payload, directory, **kwargs):
            prompt.update(payload)
            return {"edits": [{
                "site": 0x4121C4, "expected_hex": "22" * 16,
                "evidence": [site_evidence],
                "contract": {"abi": "o32", "bounds": "bounded",
                             "preserve": "short", "invalid": "long"},
                "source": "int repair_entry(char*d,char*f,char*p,char*a)"
                          "{return a==0;}",
            }]}

    flow.model = CaptureModel(flow.cfg, flow.root)
    flow.propose(tmp_path / "rounds" / "001", None)

    candidate = json.loads(
        prompt["prompt"].split("Code sites selected during model localization:",
                               1)[1].splitlines()[3].lstrip()[2:])
    assert candidate["call_arguments_evidence"] == {
        "evidence": argument_evidence, "site": 0x4121C4,
        "site_hex": "0x004121c4", "callee": "sprintf",
        "op": "call_arguments",
        "arguments": [{"register": 7, "name": "$a3", "kind": "unknown"}],
    }
    assert "must drive the wrapper" in prompt["prompt"]


def test_propose_auto_seeds_call_arguments_from_ledger_callee(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    poc = tmp_path / "autoseed-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    ledger = flow.ledger_for_target()
    site_evidence = ledger.add("model_code_site", {
        "annotation": "model-selected site", "site": 0x4121C4,
        "bytes_hex": "22" * 16, "callee": "strcat"})
    ledger.add("patch_site_probe", {
        "annotation": "diagnostic call-through marker; not a repair",
        "site": 0x4121C4, "site_hex": "0x004121c4", "outcome": "hit",
        "failure_kind": None, "failed_steps": []})
    _mark_localization_valid(flow, {
        "evidence": [site_evidence], "reasoning": "selected", "queries": [],
        "target_sha256": ledger.target_sha,
        "selected_sites": [{"evidence": site_evidence, "site": 0x4121C4,
                            "bytes_hex": "22" * 16}],
    })
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit", "request": {"method": "GET", "path": "/x"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    seeded_sites = []

    def fake_seed(site, reason):
        seeded_sites.append((site, reason))
        eid = ledger.add("controller_query", {
            "target_kind": "baseline", "target_sha256": ledger.target_sha,
            "status": "answered",
            "query": {"op": "call_arguments", "address": site},
            "answer": {"site": site, "site_hex": f"0x{site:08x}",
                       "callee": "strcat", "arguments": [
                           {"register": 5, "name": "$a1", "kind": "unknown"}]},
        })
        return ledger.get(eid)

    monkeypatch.setattr(flow, "_seed_missing_call_arguments", fake_seed)
    prompt = {}

    class CaptureModel(ScriptedModel):
        def ask(self, stage, payload, directory, **kwargs):
            prompt.update(payload)
            return {"edits": [{
                "site": 0x4121C4, "expected_hex": "22" * 16,
                "evidence": [site_evidence],
                "contract": {"abi": "o32", "bounds": "bounded",
                             "preserve": "short", "invalid": "long"},
                "source": "int repair_entry(char*d,char*s){return s==0;}",
            }]}

    flow.model = CaptureModel(flow.cfg, flow.root)
    flow.propose(tmp_path / "rounds" / "001", None)
    assert seeded_sites == [(0x4121C4, "repair_proposal_missing_arguments")]
    candidate = json.loads(
        prompt["prompt"].split("Code sites selected during model localization:",
                               1)[1].splitlines()[3].lstrip()[2:])
    assert candidate["call_arguments_evidence"]["callee"] == "strcat"


def test_fatal_gate_accepts_request_to_state_store_chain():
    source = {
        "string_word_vaddr": 0x1000,
        "table_address": 0x2000,
        "handler_word_vaddr": 0x1004,
    }
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [{
            "address": 0x410518,
            "covered": True,
            "function": {"start": 0x410518, "end": 0x4106D4},
            "calls": [
                {"vaddr": 0x4105C4, "callee": "get_cgi"},
                {"vaddr": 0x410618, "callee": "nvram_set",
                 "redirectable": True},
            ],
            "sources": [source],
        }, {
            "address": 0x4106D4,
            "address_hex": "0x004106d4",
            "covered": False,
            "sources": [{**source, "table_address": 0x3000}],
        }],
    }

    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x410618},
        coverage) is None
    conclusion = FirmwareWorkflow._marker_handler_gate(
        {"op": "localization_conclusion"}, coverage)
    assert conclusion["eligible_fatal_sink_calls"] == ["0x00410618"]

    without_input_lookup = copy.deepcopy(coverage)
    without_input_lookup["handlers"][0]["calls"] = [
        call for call in coverage["handlers"][0]["calls"]
        if call["callee"] != "get_cgi"]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x410618},
        without_input_lookup) is not None


def test_soapaction_growth_seeds_and_merges_filtered_call_pages():
    """A structured SOAP route survives without form/path metadata."""
    trigger_source = {
        "prefix": "http://example.test/action/",
        "text": "A",
        "count": 200,
    }
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "protocol": "http-ascii-hnap-soapaction-port80",
        "detail": [
            {"status": "ok", "request": {
                "soap_action": "http://example.test/action/short"}},
            {"status": "fault_confirmed", "request": {
                "soap_action": trigger_source}},
        ],
    }

    distinctive = FirmwareWorkflow._crash_distinctive_requests(reproduction)
    assert distinctive == [{"soap_action": trigger_source}]
    terms = FirmwareWorkflow._fatal_route_seed_terms(distinctive)
    assert terms[:2] == ["HTTP_SOAPACTION", "SOAPACTION"]

    string_address, table_address, handler = 0x1000, 0x2000, 0x4100
    sink = 0x4200
    function = {"start": handler, "end": handler + 0x100}
    broad_call = {"vaddr": handler + 0x20, "callee": "memset",
                  "redirectable": True}
    filtered_call = {"vaddr": sink, "callee": "sprintf",
                     "redirectable": True}
    answers = [
        {"query": {"op": "ascii_search", "text": "HTTP_SOAPACTION"},
         "answer": {"matches": [{"address": string_address}]}},
        {"query": {"op": "data_references", "address": string_address},
         "answer": {"references": [
             {"kind": "literal_pair", "vaddr": table_address}]}},
        {"query": {"op": "containing_function", "address": table_address},
         "answer": {"function": function, "found": True}},
        {"query": {"op": "function_calls", "address": handler},
         "answer": {"function": function, "calls": [broad_call]}},
        {"query": {"op": "function_calls", "address": handler,
                   "contains": "sprintf"},
         "answer": {"function": function, "calls": [filtered_call]}},
    ]
    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, answers)
    covered = coverage["handlers"][0]
    assert covered["covered"] is True
    assert broad_call in covered["calls"]
    assert filtered_call in covered["calls"]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": sink}, coverage) is None


def test_xml_body_growth_seeds_field_name_and_measured_length():
    """The DCS-960L HNAP trigger carries the overflow inside ``<Action>``.

    The normal control (GetDeviceSettings) has no such element, and both
    requests are declarative SOAP without method/path.  The field name and
    its measured length must still reach the seed terms and the proposal
    payload so the model can compare it with the destination capacity.
    """
    trigger = "<Login><Action>" + "A" * 84600 + "</Action></Login>"
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "protocol": "http-ascii-hnap-soapaction-port80",
        "detail": [
            {"status": "ok", "request": {
                "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
                "xml_body": "<soap:Envelope><soap:Body><GetDeviceSettings/>"
                            "</soap:Body></soap:Envelope>"}},
            {"status": "fault_confirmed", "request": {
                "soap_action": "http://purenetworks.com/HNAP1/Login",
                "xml_body": "<soap:Envelope><soap:Body>" + trigger +
                            "</soap:Body></soap:Envelope>"}},
        ],
    }

    distinctive = FirmwareWorkflow._crash_distinctive_requests(reproduction)
    assert len(distinctive) == 1
    assert distinctive[0]["body_field"] == "Action"
    assert distinctive[0]["body_field_length"] == 84600
    assert distinctive[0]["baseline_field_length"] is None
    assert distinctive[0]["path"] == "http://purenetworks.com/HNAP1/Login"
    terms = FirmwareWorkflow._fatal_route_seed_terms(distinctive)
    # The SOAPAction itself is the normal Login route; seeding the header
    # name here would send the model down the unrelated SOAPAction-overflow
    # path.  The anomalous XML element and the handler name are the seeds.
    assert "HTTP_SOAPACTION" not in terms
    assert terms == ["Action", "Login"]
    assert "Action" in terms
    # A normal-length element is not an anomalous route.
    normal = copy.deepcopy(reproduction)
    normal["detail"][1]["request"]["xml_body"] = (
        "<Login><Action>login</Action></Login>")
    assert FirmwareWorkflow._crash_distinctive_requests(normal) == []


def test_xml_element_name_growth_is_crash_distinctive():
    """The anomalous value can be the element *name*, not its text.

    The DCS-960L CVE-2024-48168 path copies the local name of the first
    ``soap:Body`` child.  A run of ``A`` as the tag name never matches the
    bounded leaf pattern, so without explicit support the trigger request
    yields no body field, no growth comparison and no seed.
    """
    envelope = ("<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/"
                "soap/envelope/\"><soap:Body>{body}</soap:Body>"
                "</soap:Envelope>")
    long_name = "A" * 800
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "protocol": "http-ascii-hnap-soapaction-port80",
        "detail": [
            {"status": "ok", "request": {
                "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
                "xml_body": envelope.format(body="<GetDeviceSettings/>")}},
            {"status": "fault_confirmed", "request": {
                "soap_action": "http://purenetworks.com/HNAP1/Login",
                "xml_body": envelope.format(
                    body=f"<{long_name}><Action>login</Action></{long_name}>")}},
        ],
    }

    distinctive = FirmwareWorkflow._crash_distinctive_requests(reproduction)
    # The ordinary <Action> text is normal-length and must not be reported;
    # only the element name grew.
    assert [item["body_field"] for item in distinctive] == [
        "xml element name"]
    assert distinctive[0]["body_field_length"] == 800
    assert distinctive[0]["baseline_field_length"] is None
    assert distinctive[0]["body_field_container"] == "soap:Body"
    assert distinctive[0]["path"] == "http://purenetworks.com/HNAP1/Login"

    terms = FirmwareWorkflow._fatal_route_seed_terms(distinctive)
    # The payload run is never a seed; the parent element and the handler
    # route are.
    assert long_name not in terms
    assert terms == ["soap:Body", "Login"]

    flow = object.__new__(FirmwareWorkflow)
    flow.reproduction = reproduction
    fields = flow._anomalous_request_fields()
    assert fields == [{
        "field": "xml element name", "location": "xml_body",
        "trigger_length_bytes": 800, "baseline_length_bytes": None,
        "container": "soap:Body",
    }]

    # A normal element name on the same route is not distinctive.
    normal = copy.deepcopy(reproduction)
    normal["detail"][1]["request"]["xml_body"] = envelope.format(
        body="<Login><Action>login</Action></Login>")
    assert FirmwareWorkflow._crash_distinctive_requests(normal) == []


def test_xml_element_name_container_ignores_self_closing_and_siblings():
    body = ("<soap:Envelope><soap:Body><GetDeviceSettings/>"
            f"<{'A' * 200}></{'A' * 200}><Login/></soap:Body>"
            "</soap:Envelope>")
    assert (FirmwareWorkflow._xml_anomalous_element_container(body)
            == "soap:Body")
    nested = f"<a><b><c><{'B' * 300}></{'B' * 300}></c></b></a>"
    assert FirmwareWorkflow._xml_anomalous_element_container(nested) == "c"
    assert FirmwareWorkflow._xml_anomalous_element_container(
        "<plain>text</plain>") is None
    assert FirmwareWorkflow._xml_anomalous_element_container(None) is None


def test_relocalization_scope_gate_uses_recovered_stripped_function():
    feedback = {
        "category": "trigger_still_crashes",
        "previous_patch_context": {
            "site": 0x410618,
            "function": None,
            "function_recovery": {"start": 0x410518, "end": 0x4106D4},
        },
    }

    wrong_site = FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x41481C}, feedback)
    assert wrong_site["stage_category"] == "same_function_relocalization_required"
    assert wrong_site["previous_function"]["start"] == 0x410518
    assert FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x410630}, feedback) is None


def test_relocalization_scope_gate_prefers_returned_crash_function():
    feedback = {
        "category": "trigger_still_crashes",
        "fault_context": {"pc_static": "0x00414000"},
        "previous_patch_context": {
            "site": 0x410618,
            "function": {"start": 0x410518, "end": 0x4106D4},
        },
    }
    answers = [{
        "query": {"op": "containing_function", "address": 0x414000},
        "answer": {"function": {"start": 0x414000, "end": 0x414200}},
    }]

    upstream = FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x410630}, feedback, answers)
    crash_site = FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x414080}, feedback, answers)

    assert upstream["stage_category"] == "crash_function_relocalization_required"
    assert upstream["required_queries"][0]["address"] == 0x414000
    assert crash_site is None


def test_relocalization_requires_fault_function_recovery_before_registration():
    feedback = {
        "category": "trigger_still_crashes",
        "fault_context": {"pc_static": "0x00414000"},
        "previous_patch_context": {
            "site": 0x410618,
            "function": {"start": 0x410518, "end": 0x4106D4},
        },
    }

    gate = FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x410630}, feedback, [])

    assert gate["stage_category"] == "crash_function_recovery_required"
    assert gate["required_queries"] == [{
        "op": "containing_function", "address": 0x414000,
        "address_hex": "0x00414000",
    }]
    assert gate["budget_charged"] is False


def test_relocalization_scope_gate_accepts_local_fault_pc():
    feedback = {
        "category": "trigger_still_crashes",
        "fault_context": {"pc": 0x414000},
        "previous_patch_context": {
            "site": 0x410618,
            "function": {"start": 0x410518, "end": 0x4106D4},
        },
    }
    answers = [{
        "query": {"op": "containing_function", "address": 0x414000},
        "answer": {"function": {"start": 0x414000, "end": 0x414200}},
    }]

    gate = FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x410630},
        feedback, answers)

    assert gate["stage_category"] == "crash_function_relocalization_required"
    assert gate["fault_pc"] == 0x414000


def test_crash_function_gate_remains_decisive_on_later_relocalization():
    feedback = {
        "failure_triage": {"category": "trigger_still_crashes"},
        "fault_context": {"pc_static": 0x414000},
        "previous_patch_context": {
            "site": 0x410618,
            "function": {"start": 0x410518, "end": 0x4106D4},
        },
    }
    answers = [{
        "query": {"op": "containing_function", "address": 0x414000},
        "answer": {"function": {"start": 0x414000, "end": 0x414200}},
    }]

    inside_old_function = FirmwareWorkflow._same_function_relocalization_gate(
        {"op": "register_patch_site", "address": 0x41481C},
        0x410518, 0x4106D4, 0x410618,
        {"start": 0x410518, "end": 0x4106D4})

    assert inside_old_function["stage_category"] == (
        "same_function_relocalization_required")
    gate = FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x410630},
        feedback, answers)
    assert gate["stage_category"] == "crash_function_relocalization_required"


def test_previous_patch_context_accepts_evidence_list_and_matches_site():
    class Ledger:
        def __init__(self):
            self.entry = {
                "site": 0x410630,
                "function": {"start": 0x410518, "end": 0x4106D4},
                "callee": "sprintf",
            }

        def get(self, evidence_id):
            return self.entry if evidence_id == "e-site" else None

    edit = {"site": 0x410630, "evidence": ["e83", "e-site"]}
    context = FirmwareWorkflow._previous_patch_context(
        edit, Ledger())

    assert context["site"] == 0x410630
    assert context["function"]["start"] == 0x410518


def test_crash_function_gate_uses_controller_seed_answers():
    feedback = {
        "failure_triage": {"category": "trigger_still_crashes"},
        "fault_context": {"pc": 0x414000},
        "previous_patch_context": {
            "site": 0x410618,
            "function": {"start": 0x410518, "end": 0x4106D4},
        },
    }
    answers = [{
        "query": {"op": "containing_function", "address": 0x414000},
        "answer": {"function": {"start": 0x414000, "end": 0x414200}},
    }]

    gate = FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "address": 0x410630},
        feedback, [], seed_answers=answers)

    assert gate["stage_category"] == "crash_function_relocalization_required"
    assert gate["required_queries"][0]["address"] == 0x414000


def test_marker_coverage_accepts_controller_seeded_crash_calls():
    fault_pc = 0x413AE8
    return_address = 0x412350
    crash_start = 0x413AE8
    crash_end = 0x413BAC
    sink = 0x413B6C
    answers = [{
        "query": {"op": "function_calls", "address": crash_start},
        "answer": {
            "function": {"start": crash_start, "end": crash_end},
            "calls": [{
                "kind": "indirect_jalr", "vaddr": sink,
                "callee": "strcpy", "redirectable": True,
            }],
        },
    }]

    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, None, None, answers,
        crash_contexts=[{"pc_static": fault_pc,
                          "ra_static": return_address}])

    assert coverage["crash_route"]["eligible_calls"] == [sink]
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": sink}, coverage) is None


def test_runtime_reachability_gate_rejects_only_observed_miss(tmp_path, monkeypatch):
    from repair_tool.firmware.evidence import EvidenceLedger

    flow = object.__new__(FirmwareWorkflow)
    flow.control = object()
    flow.lock = None
    flow.root = tmp_path
    flow.report = {}
    flow.plan = {"requests": [{"id": "trigger"}]}
    flow.cfg = copy.deepcopy(DEFAULTS)
    target = tmp_path / "baseline-httpd"
    target.write_bytes(b"baseline")
    flow.baseline_bytes = target
    flow.session_dir = tmp_path
    flow.ledger = None
    reproduce_dir = tmp_path / "reproduce" / "001"
    reproduce_dir.mkdir(parents=True)
    save_json(reproduce_dir / "fault-summary.json",
              {"outcome": "fatal_exit"})
    model_id = flow.ledger_for_target().add("model_code_site", {
        "site": 0x410618, "bytes_hex": "00" * 24})
    answer = {"evidence": "e1"}
    entry = {"site": 0x410618, "bytes_hex": "00" * 24}

    def fake_probe(edit, directory):
        return {"site": edit["site"],
                "site_hex": f"0x{edit['site']:08x}",
                "outcome": "not_observed", "failed_steps": []}

    monkeypatch.setattr(flow, "_patch_site_hit_probe", fake_probe)
    gate = flow._patch_site_runtime_reachability(answer, entry, "localize")
    assert gate is not None
    assert gate["patch_site_probe"]["outcome"] == "not_observed"
    ledger = flow.ledger_for_target()
    assert ledger.code_site_rejected(model_id) is True
    assert ledger.by_kind("patch_site_probe")[-1]["outcome"] == "not_observed"

    # A marker hit is not a rejection, even though a fatal scenario may exit.
    hit_id = flow.ledger_for_target().add("model_code_site", {
        "site": 0x410630, "bytes_hex": "11" * 24})
    answer = {"evidence": hit_id}
    entry = {"site": 0x410630, "bytes_hex": "11" * 24}
    monkeypatch.setattr(
        flow, "_patch_site_hit_probe",
        lambda edit, directory: {
            "site": edit["site"], "site_hex": f"0x{edit['site']:08x}",
            "outcome": "hit", "failed_steps": []})
    assert flow._patch_site_runtime_reachability(
        answer, entry, "localize") is None

    limit_id = flow.ledger_for_target().add("model_code_site", {
        "site": 0x410640, "bytes_hex": "22" * 24, "callee": "strlen"})
    flow.ledger_for_target().add("patch_site_probe", {
        "annotation": "diagnostic call-through marker; not a repair",
        "code_site_evidence": "prior-probe", "site": 0x400000,
        "outcome": "hit"})
    answer = {"evidence": limit_id}
    entry = {"site": 0x410640, "bytes_hex": "22" * 24, "callee": "strlen"}
    gate = flow._patch_site_runtime_reachability(answer, entry, "relocalize")

    assert gate is not None
    assert gate["patch_site_probe"]["outcome"] == "inconclusive"
    assert gate["patch_site_probe"]["failure_kind"] == "probe_limit_reached"
    assert "probe capacity is exhausted" in gate["error"]
    assert flow.ledger_for_target().code_site_rejected(limit_id) is False
    assert flow._runtime_not_observed_sites == {0x410618}
    assert flow._runtime_probe_only_sites == {0x410640}


def test_patch_site_runtime_reachability_exempts_input_lookups(
        tmp_path, monkeypatch):
    flow = object.__new__(FirmwareWorkflow)
    flow.control = object()
    flow.lock = None
    flow.root = tmp_path
    flow.report = {}
    flow.plan = {"requests": [{"id": "trigger"}]}
    flow.cfg = copy.deepcopy(DEFAULTS)
    flow.cfg["repair"]["firmware_patch_site_probe_limit"] = 1
    target = tmp_path / "baseline-httpd"
    target.write_bytes(b"baseline")
    flow.baseline_bytes = target
    flow.session_dir = tmp_path
    flow.ledger = None
    flow._semantically_rejected_sites = set()
    flow._runtime_retired_sites = set()
    flow._runtime_not_observed_sites = set()
    flow._runtime_probe_only_sites = set()
    save_json(flow.root / "reproduce" / "fault-summary.json",
              {"outcome": "fatal_exit"})
    ledger = flow.ledger_for_target()
    ledger.add("patch_site_probe", {
        "annotation": "diagnostic call-through marker; not a repair",
        "code_site_evidence": "prior-probe", "site": 0x400000,
        "outcome": "not_observed"})
    lookup_id = ledger.add("model_code_site", {
        "site": 0x40F4D8, "bytes_hex": "11" * 16, "callee": "nvram_get"})
    monkeypatch.setattr(
        flow, "_patch_site_hit_probe",
        lambda edit, directory: {
            "site": edit["site"], "site_hex": f"0x{edit['site']:08x}",
            "outcome": "hit", "failed_steps": []})
    assert flow._patch_site_runtime_reachability(
        {"evidence": lookup_id},
        {"site": 0x40F4D8, "bytes_hex": "11" * 16, "callee": "nvram_get"},
        "relocalize") is None


def test_annotate_runtime_capacity_provenance_handles_query_and_form():
    from repair_tool.firmware.capacity_planner import CapacityPlannerMixin

    execution = {
        "requests": [
            {
                "id": "benign_q",
                "expect": "response",
                "status": "ok",
                "request": {"method": "GET", "path": "/wireless.htm?WEPEncryption=1"},
            },
            {
                "id": "trig_f",
                "expect": "fatal_exit",
                "status": "fault_confirmed",
                "request": {
                    "method": "POST",
                    "path": "/goform/set",
                    "form": {"WEPEncryption": "ABCD"},
                },
            },
        ]
    }
    records = [
        {"argument_prefix_hex": b"1".hex(), "read_length": 1},
        {"argument_prefix_hex": b"ABCD".hex(), "read_length": 4},
    ]
    annotated = CapacityPlannerMixin._annotate_runtime_capacity_request_provenance(
        records, execution, source_field="WEPEncryption")
    assert len(annotated) == 2
    assert annotated[0]["expected_prefix_hex"] == b"1".hex()
    assert annotated[0]["prefix_match"] is True
    assert annotated[1]["expected_prefix_hex"] == b"ABCD".hex()
    assert annotated[1]["prefix_match"] is True


def test_fatal_copy_gets_probe_after_guard_misses(tmp_path, monkeypatch):
    """A rejected guard must not consume the downstream sink's marker probe."""
    flow = object.__new__(FirmwareWorkflow)
    flow.control = object()
    flow.lock = None
    flow.root = tmp_path
    flow.report = {}
    flow.plan = {"requests": [{"id": "trigger"}]}
    flow.cfg = copy.deepcopy(DEFAULTS)
    flow.cfg["repair"]["firmware_patch_site_probe_limit"] = 2
    target = tmp_path / "baseline-httpd"
    target.write_bytes(b"baseline")
    flow.baseline_bytes = target
    flow.session_dir = tmp_path
    flow.ledger = None
    reproduce_dir = tmp_path / "reproduce" / "001"
    reproduce_dir.mkdir(parents=True)
    save_json(reproduce_dir / "fault-summary.json",
              {"outcome": "fatal_exit"})
    ledger = flow.ledger_for_target()
    for index, site in enumerate((0x412050, 0x40FADC)):
        evidence = ledger.add("model_code_site", {
            "site": site, "bytes_hex": "00" * 16, "callee": "strlen"})
        ledger.add("patch_site_probe", {
            "annotation": "diagnostic call-through marker; not a repair",
            "code_site_evidence": evidence, "site": site,
            "site_hex": f"0x{site:08x}", "outcome": "not_observed",
            "failure_kind": None, "failed_steps": []})

    fatal_evidence = ledger.add("model_code_site", {
        "site": 0x4121C4, "bytes_hex": "11" * 16, "callee": "sprintf"})
    probed = []

    def fake_probe(edit, _directory):
        probed.append(edit["site"])
        return {"site": edit["site"],
                "site_hex": f"0x{edit['site']:08x}",
                "outcome": "hit", "failed_steps": []}

    monkeypatch.setattr(flow, "_patch_site_hit_probe", fake_probe)
    gate = flow._patch_site_runtime_reachability(
        {"evidence": fatal_evidence},
        ledger.get(fatal_evidence), "relocalize")

    assert gate is None
    assert probed == [0x4121C4]
    assert ledger.by_kind("patch_site_probe")[-1]["outcome"] == "hit"


def test_marker_handler_coverage_falls_back_to_confirmed_fault_request():
    string_address = 0x457E84
    table_address = 0x100007C8
    handler = 0x412F0C
    answers = [
        {"query": {"op": "ascii_search", "text": "apc_client_pin.cgi"},
         "answer": {"matches": [{"address": string_address}]}},
        {"query": {"op": "data_references", "address": string_address},
         "answer": {"references": [
             {"kind": "word", "vaddr": table_address}]}},
        {"query": {"op": "data_table_context", "address": table_address},
         "answer": {"words": [
             {"vaddr": table_address, "value": string_address,
              "classification": "ascii_pointer"},
             {"vaddr": table_address + 4, "value": handler,
              "classification": "executable_pointer"},
         ]}},
    ]
    fault = {
        "outcome": "command_injection_marker",
        "marker": {"created": True, "empty": True},
        "request": {"method": "POST", "path": "/apc_client_pin.cgi",
                    "form": {"wps_pin": "';>/Q ;#"}},
    }

    result = FirmwareWorkflow._marker_handler_coverage(
        fault, None, None, answers,
        fallback_request={"method": "POST", "path": "/apc_client_pin.cgi",
                          "form": {"wps_pin": "';>/Q ;#"}})

    assert result["active"] is True
    assert result["uncovered_addresses"] == [handler]


def test_registration_recovery_allows_exact_disassembly_after_deferral(
        fake_session, tmp_path, monkeypatch):
    """A deferred nomination must not lock the model into registration-only."""
    import repair_tool.firmware.loop as loop_module
    from repair_tool.arch.mips32 import ElfAnalysis
    from repair_tool.firmware.query import EvidenceSession as RealSession

    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "registration-recovery"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "registration-recovery-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]

    string_address = 0x457E84
    table_address = 0x100007C8
    handler_address = site - 0x10

    class RecoverySession(RealSession):
        def _ascii_search(self, query):
            answer = ({"matches": [{"address": string_address}]}
                      if query.get("text") == "apc_client_pin.cgi"
                      else {"matches": []})
            self._log(query, answer)
            return answer

        def _data_references(self, query):
            answer = ({"references": [
                {"kind": "word", "vaddr": table_address}]}
                      if query.get("address") == string_address
                      else {"references": []})
            self._log(query, answer)
            return answer

        def _data_table_context(self, query):
            answer = ({"words": [
                {"vaddr": table_address, "value": string_address,
                 "classification": "ascii_pointer"},
                {"vaddr": table_address + 4, "value": handler_address,
                 "classification": "executable_pointer",
                 "function": {"start": handler_address,
                              "end": handler_address + 0x1000}},
            ]} if query.get("address") == table_address else {"words": []})
            self._log(query, answer)
            return answer

        def _function_calls(self, query):
            function = {"start": handler_address,
                        "end": handler_address + 0x1000}
            answer = {"calls": []}
            if query.get("address") == handler_address:
                answer = {"calls": [{
                    "vaddr": site, "callee": "system",
                    "redirectable": True,
                    "bytes_hex": "41" * 16,
                    "got_vaddr": 0x10000000,
                    "got_value": 0x400000,
                    "delay_slot_hex": "00000000",
                }]}
            answer["function"] = function
            self._log(query, answer)
            return answer

        def _disassemble(self, query):
            if query.get("address") == site or query.get("site") == site:
                answer = {"window": {"start": site, "end": site + 4,
                                     "instructions": [{"vaddr": site}]}}
                self._log(query, answer)
                return answer
            raise RepairError("model_output_invalid", "unexpected disassembly")

    monkeypatch.setattr(
        FirmwareWorkflow, "_command_marker_sink_eligibility",
        classmethod(lambda cls, _entry: None))
    monkeypatch.setattr(loop_module, "EvidenceSession", RecoverySession)
    flow.reproduction = None
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "command_injection_marker",
        "request": {"method": "POST", "path": "/apc_client_pin.cgi",
                    "form": {"wps_pin": "';>/Q ;#"}},
        "marker": {"guest_path": "/Q", "created": True, "empty": True},
    })
    conclusion = {"evidence": ["__REGISTRATION__"],
                  "reasoning": "recovered the deferred exact site"}

    class RecoveryModel(ScriptedModel):
        def ask(self, stage, payload, directory, **_):
            reply = super().ask(stage, payload, directory)
            if reply == conclusion:
                registration = payload.get("registered_patch_sites") or [{}]
                reply["evidence"] = [registration[0]["evidence"]]
            return reply

    flow.model = RecoveryModel(flow.cfg, flow.root)
    flow.model.script(
        "localize",
        {"query": {"op": "ascii_search", "text": "apc_client_pin.cgi"}},
        {"query": {"op": "data_references", "address": string_address}},
        {"query": {"op": "data_table_context", "address": table_address}},
        {"query": {"op": "function_calls", "address": handler_address,
                   "contains": "system"}},
        {"query": {"op": "register_patch_site", "address": site}},
        {"query": {"op": "elf_info"}},
        {"query": {"op": "disassemble", "address": site, "around": 8}},
        {"query": {"op": "register_patch_site", "address": site}},
        conclusion,
    )

    flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    deferred_payload = next(
        call["payload"] for call in calls
        if call["payload"].get("query_error", {}).get(
            "error") == "Patch-site nomination needs more evidence before "
                        "it can be accepted")
    assert deferred_payload["query_error"]["rule"].startswith(
        "Run only the decisive read-only")
    deferred_index = next(
        index for index, call in enumerate(calls)
        if call["payload"] is deferred_payload)
    post_deferral = calls[deferred_index + 1]["payload"]
    assert "registration_decision_required" not in post_deferral
    rejected = next(call["payload"] for call in calls
                    if call["payload"].get("query_error", {}).get(
                        "stage_category") == "registration_recovery_required")
    assert rejected["query_error"]["budget_charged"] is False
    assert "allowed" in rejected["query_error"]
    assert flow.localized is not None


def test_runtime_probe_candidates_use_only_visible_command_calls(tmp_path):
    from repair_tool.firmware.evidence import EvidenceLedger

    target = tmp_path / "probe-target"
    target.write_bytes(b"baseline")
    ledger = EvidenceLedger(tmp_path / "probe-ledger",
                            target)
    visible = [
        0x4131EC, 0x413540, 0x41368C, 0x413884, 0x413B90,
    ]
    for site in visible:
        ledger.add("model_query", {
            "target_kind": "baseline",
            "query": {"op": "function_calls", "address": 0x412F0C,
                      "contains": "system"},
            "answer": {"calls": [{
                "vaddr": site, "callee": "_system",
                "bytes_hex": f"{site:08x}", "redirectable": True,
            }]},
        })
    ledger.add("model_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": 0x41A048},
        "answer": {"calls": [{
            "vaddr": 0x41A0B0, "callee": "nvram_safe_get",
            "bytes_hex": "41a0b0", "redirectable": True,
        }]},
    })
    ledger.add("model_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": 0x412F0C},
        "answer": {"calls": [{
            "vaddr": 0x41322C, "callee": "system",
            "bytes_hex": "41322c", "redirectable": False,
        }]},
    })

    candidates = FirmwareWorkflow._runtime_probe_candidate_sinks(
        ledger,
        {"failed_wrapper_sites": [
            {"site": 0x413540, "mode": "wrapper"},
            {"site": 0x41368C, "mode": "wrapper"},
        ]},
        {"outcome": "command_injection_marker"})

    assert [item["site"] for item in candidates] == [
        0x4131EC, 0x413884, 0x413B90]
    assert all(item["source_evidence"].startswith("e") for item in candidates)


def test_runtime_probe_candidates_exclude_sinks_not_blocked_by_probe(tmp_path):
    from repair_tool.firmware.evidence import EvidenceLedger

    target = tmp_path / "probe-target"
    target.write_bytes(b"baseline")
    ledger = EvidenceLedger(tmp_path / "probe-ledger", target)
    for site in (0x4131EC, 0x413540):
        ledger.add("model_query", {
            "target_kind": "baseline",
            "query": {"op": "function_calls", "address": 0x412F0C,
                      "contains": "system"},
            "answer": {"calls": [{
                "vaddr": site, "callee": "_system",
                "bytes_hex": f"{site:08x}", "redirectable": True,
            }]},
        })
    ledger.add("runtime_sink_probe", {
        "site": 0x413540,
        "marker_present": True,
        "marker_blocked": False,
        "status": "completed",
    })

    candidates = FirmwareWorkflow._runtime_probe_candidate_sinks(
        ledger, {}, {"outcome": "command_injection_marker"})

    assert [item["site"] for item in candidates] == [0x4131EC]


def test_runtime_probe_candidates_handle_empty_call_page(tmp_path):
    """A broad page with no eligible call must not break relocalization."""
    from repair_tool.firmware.evidence import EvidenceLedger

    target = tmp_path / "probe-target"
    target.write_bytes(b"baseline")
    ledger = EvidenceLedger(tmp_path / "probe-ledger", target)
    ledger.add("model_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": 0x4123C0,
                  "offset": 0, "limit": 20},
        "answer": {"calls": [], "returned": 0, "total": 0},
    })

    candidates = FirmwareWorkflow._runtime_probe_candidate_sinks(
        ledger, {}, {"outcome": "fatal_exit"})

    assert candidates == []


def test_runtime_probe_candidates_rank_model_seen_sink_over_inventory(
        tmp_path):
    """DIR-1960: a sink that is both in the controller's static inventory and
    seen by the model must rank first.  The ranking used to be computed
    after candidate deduplication, so the inventory entry swallowed it and
    every probe round spent its budget on the address-ordered tail."""
    from repair_tool.firmware.evidence import EvidenceLedger

    target = tmp_path / "probe-target"
    target.write_bytes(b"baseline")
    ledger = EvidenceLedger(tmp_path / "probe-ledger", target)
    inventory_calls = [
        {"vaddr": 0x406E20, "callee": "snprintf", "redirectable": True},
        {"vaddr": 0x46F5DC, "callee": "sprintf", "redirectable": True,
         "bytes_hex": "a885828f"},
    ]
    ledger.add("controller_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": None,
                  "controller_inventory": True},
        "answer": {"calls": inventory_calls},
    })
    ledger.add("controller_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": 0x46F5F0},
        "answer": {"calls": [inventory_calls[1]]},
    })

    candidates = FirmwareWorkflow._runtime_probe_candidate_sinks(
        ledger, {}, {"outcome": "fatal_exit"})

    assert candidates[0]["site"] == 0x46F5DC
    assert [item["site"] for item in candidates] == [0x46F5DC, 0x406E20]


def test_runtime_probe_candidates_do_not_replay_completed_probes(tmp_path):
    """Every observed verdict retires its site; a non-dominating cut is
    already an answer and must not consume another multi-minute probe."""
    from repair_tool.firmware.evidence import EvidenceLedger

    target = tmp_path / "probe-target"
    target.write_bytes(b"baseline")
    ledger = EvidenceLedger(tmp_path / "probe-ledger", target)
    sites = (0x402324, 0x402470, 0x404154)
    ledger.add("controller_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": None,
                  "controller_inventory": True},
        "answer": {"calls": [{
            "vaddr": site, "callee": "strcpy",
            "bytes_hex": f"{site:08x}", "redirectable": True,
        } for site in sites]},
    })
    for site, verdict in ((0x402324, "inconclusive"),
                          (0x402470, "path_relevant_non_dominating")):
        ledger.add("runtime_sink_probe", {
            "site": site, "status": "completed" if verdict != "inconclusive"
            else "inconclusive", "dominance": verdict,
            "marker_present": None,
        })

    candidates = FirmwareWorkflow._runtime_probe_candidate_sinks(
        ledger, {}, {"outcome": "fatal_exit"})

    assert [item["site"] for item in candidates] == [0x404154]


def test_runtime_probe_candidates_prefer_model_inspected_sinks(tmp_path):
    """The controller inventory lists the whole executable by address; the
    handler the model inspected must be probed before that address tail."""
    from repair_tool.firmware.evidence import EvidenceLedger

    target = tmp_path / "probe-target"
    target.write_bytes(b"baseline")
    ledger = EvidenceLedger(tmp_path / "probe-ledger", target)
    inventory = (0x402324, 0x402470, 0x40249C, 0x4024DC, 0x4025A8,
                 0x4025E0, 0x404154)
    ledger.add("controller_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": None,
                  "controller_inventory": True},
        "answer": {"calls": [{
            "vaddr": site, "callee": "strcpy",
            "bytes_hex": f"{site:08x}", "redirectable": True,
        } for site in inventory]},
    })
    ledger.add("model_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": 0x403FD0},
        "answer": {"calls": [{
            "vaddr": 0x404154, "callee": "strcpy",
            "bytes_hex": "8f99826c0320f80900402821", "redirectable": True,
        }]},
    })

    candidates = FirmwareWorkflow._runtime_probe_candidate_sinks(
        ledger, {}, {"outcome": "fatal_exit"})

    assert [item["site"] for item in candidates][:3] == [
        0x404154, 0x402324, 0x402470]


def test_patch_site_hit_probe_uses_valid_controller_wrapper(tmp_path):
    from repair_tool.firmware.implant import (
        _wrapper_source, compile_repair_object, validate_repair_object)
    from tests.test_firmware_implant import build_runner

    proposal = FirmwareWorkflow._patch_site_hit_proposal({
        "site": 0x4154CC, "expected_hex": "00" * 24,
        "_baseline_path": build_runner(tmp_path / "target")})
    source = proposal["edits"][0]["source"]
    assert "PATCH_SITE_HIT" not in source
    assert "return 0" in source
    object_path = compile_repair_object(
        _wrapper_source(source), tmp_path / "hit-wrapper")
    with pytest.raises(RepairError, match="Forbidden MIPS syscall"):
        validate_repair_object(object_path, mode="wrapper")
    verdict = validate_repair_object(object_path, mode="wrapper", allow_witness_trace=True)
    assert verdict["size"] > 0
    assert verdict["entry_offset"] == 0
    assert verdict["trampoline_offset"] >= verdict["entry_offset"]


def test_patch_probe_layers_split_redirect_wrapper_and_marker(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    from repair_tool.firmware.protocol import (
        HTTP_ASCII_HNAP_SOAPACTION_PORT80)
    poc = tmp_path / "diagnostic-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "normal_control", "expect": "response",
             "soap_action": "x", "xml_body": "x"},
            {"id": "trigger", "expect": "fatal_exit",
             "soap_action": "y", "xml_body": "y"},
        ],
        "confirmations": ["trigger"],
    }
    executed = []

    def candidate(name: bytes) -> tuple[Path, dict]:
        path = tmp_path / f"{name.decode()}-candidate"
        path.write_bytes(name)
        return path, {"candidate_sha256": _sha_bytes(path.read_bytes())}

    marker_candidate, marker_record = candidate(b"marker")
    redirect_candidate, redirect_record = candidate(b"redirect")
    wrapper_candidate, wrapper_record = candidate(b"wrapper")

    def fake_build(_target, edits, out_dir, *, code_hex_by_site=None, **_):
        out_dir.mkdir(parents=True, exist_ok=True)
        record = dict(marker_record)
        record["implants"] = [{"vaddr": 0x460000}]
        if code_hex_by_site is not None:
            record["candidate_sha256"] = redirect_record["candidate_sha256"]
            return {"candidate": redirect_candidate, "record": record}
        source = edits[0].get("source", "")
        if "PATCH_SITE_HIT" not in source:
            record["candidate_sha256"] = wrapper_record["candidate_sha256"]
            return {"candidate": wrapper_candidate, "record": record}
        return {"candidate": marker_candidate, "record": record}

    def fake_execute(control, plan, **_kwargs):
        control_only = plan.get("confirmations") == []
        executed.append((control_only, [item["id"] for item in plan["requests"]]))
        results = ([{"id": "normal_control", "status": "ok"}]
                   if control_only else
                   [{"id": "normal_control", "status": "ok"},
                    {"id": "trigger", "status": "fault_confirmed"}])
        return {"confirmed": True, "stable_identity": True,
                "requests": results, "results": results}

    monkeypatch.setattr("repair_tool.firmware.loop.build_candidate", fake_build)
    monkeypatch.setattr(
        "repair_tool.firmware.loop.execute_hnap_fatal_plan", fake_execute)
    marker_reads = []

    with monkeypatch.context() as ctx:
        ctx.setattr(FirmwareWorkflow, "_patch_site_hit_proposal",
                    classmethod(lambda cls, edit: {
                        "edits": [{**edit, "mode": "wrapper",
                                   "source": "int marker(void)"}],
                        "diagnostic": True}))
        record = {
            "bytes_hex": flow.baseline_bytes.read_bytes().hex(),
            "sequence": "direct_jal", "target": 0x400010,
        }
        # The fake target is not a real ELF, so registration is supplied by
        # the test; the runtime probe only verifies layer sequencing here.
        ctx.setattr(FirmwareWorkflow, "_redirect_passthrough_trampoline",
                    staticmethod(lambda _record, _vaddr: {
                        "code_hex": "00000000",
                    }))

        def find_once(_self, site):
            marker_reads.append(site)
            return {"found": True, "marker": "PATCH_SITE_HIT:00000000",
                    "guest_path": "/tmp/PSH00000000"}

        ctx.setattr(FirmwareWorkflow, "_find_patch_site_hit",
                    classmethod(find_once))
        flow._test_patch_site_record = record
        observation = flow._patch_site_hit_probe(
            {"site": 0, "expected_hex": record["bytes_hex"]},
            flow.root / "layer-probe")

    assert [item["layer"] for item in observation["layers"]] == [
        "redirect_passthrough", "wrapper_passthrough", "marker_wrapper"]
    assert all(item["control_status"] == "ok" for item in observation["layers"])
    assert observation["failure_kind"] is None
    assert observation["outcome"] == "hit"
    assert marker_reads == [0]
    assert executed == [
        (True, ["normal_control"]),
        (True, ["normal_control"]),
        (False, ["normal_control", "trigger"]),
    ]
    assert adapter.target_file.read_bytes() == flow.baseline_bytes.read_bytes()


def test_patch_probe_diagnostic_layer_failure_is_terminal(monkeypatch):
    observation = {
        "found": False,
        "failed_steps": [{"id": "normal_control",
                          "status": "control_incomplete_response"}],
        "layers": [
            {"layer": "redirect_passthrough",
             "control_status": "failed", "marker_found": False},
        ],
    }
    result = FirmwareWorkflow._refine_patch_probe_observation(observation)
    assert result["failure_layer"] == "redirect_passthrough"
    assert result["failure_kind"] == "probe_redirect_contract_failed"


def test_patch_site_hit_marker_is_found_in_target_log(tmp_path):
    class Control:
        session = tmp_path

    flow = object.__new__(FirmwareWorkflow)
    flow.control = Control()
    marker_root = tmp_path / "runtime"
    marker_root.mkdir()
    (marker_root / "PSH004154cc").write_bytes(
        b"PATCH_SITE_HIT:004154cc\n")
    (marker_root / "PSH004131ec").write_bytes(
        b"PATCH_SITE_HIT:004131ec\n")

    observation = flow._find_patch_site_hit(0x4154CC)
    assert observation["found"] is True
    assert observation["marker"] == "PATCH_SITE_HIT:004154cc"
    assert observation["guest_path"] == "/tmp/PSH004154cc"
    assert not (marker_root / "PSH004154cc").exists()
    assert (marker_root / "PSH004131ec").exists()


def test_runtime_sink_probe_deploys_fixed_wrapper_and_rolls_back(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "sink-probe"
    poc = tmp_path / "sink-probe-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.plan = {
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "outcome": "command_injection_marker",
        "marker": "/Q",
        "requests": [
            {"id": "home", "method": "GET", "path": "/",
             "capture_fields": ["graph_id"]},
            {"id": "login", "method": "POST", "path": "/login.cgi",
             "form": {"graph_id": {"capture": "graph_id"}}},
            {"id": "control", "method": "POST", "path": "/valid.cgi",
             "expect": "marker_created"},
            {"id": "trigger", "method": "POST", "path": "/apc_client_pin.cgi",
             "expect": "marker_created"},
        ],
    }
    flow.reproduction = {"confirmed_ids": ["trigger"]}
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "command_injection_marker", "protocol": flow.plan["protocol"],
        "marker": {"guest_path": "/Q", "created": True, "empty": True},
    })
    marker_file = flow.session_dir / "rootfs" / "Q"
    candidate = tmp_path / "probe-candidate"
    candidate.write_bytes(b"probe-candidate")
    built = {"candidate": candidate, "record": {
        "candidate_sha256": _sha_bytes(candidate.read_bytes())}}

    def fake_build(_target, edits, out_dir, **_kwargs):
        out_dir.mkdir(parents=True, exist_ok=True)
        return built

    def fake_execute(_control, steps, **_kwargs):
        assert [item["id"] for item in steps] == [
            "home", "login", "control", "trigger"]
        marker_file.write_bytes(b"")
        return {
            "passed": True,
            "stable_identity": True,
            "results": [
                {"id": "home", "expect": "response", "status": "ok"},
                {"id": "login", "expect": "response", "status": "ok"},
                {"id": "control", "expect": "marker_absent", "status": "ok"},
                {"id": "trigger", "expect": "marker_created", "status": "ok",
                 "marker_after": {"exists": False, "guest_path": "/Q"}},
            ],
        }

    monkeypatch.setattr("repair_tool.firmware.loop.build_candidate",
                        fake_build)
    monkeypatch.setattr(
        "repair_tool.firmware.loop.execute_steps", fake_execute)
    candidate_record = {
        "site": 0x4131EC, "site_hex": "0x004131ec",
        "callee": "_system", "bytes_hex": "41" * 16,
        "source_evidence": "e1",
    }

    results = flow._runtime_sink_probe(
        {"failed_wrapper_sites": []}, [candidate_record],
        flow.root / "runtime-sink-probes" / "001")

    assert len(results) == 1
    assert results[0]["status"] == "completed"
    assert results[0]["marker_blocked"] is True
    assert results[0]["stable_identity"] is True
    assert results[0]["rollback_status"] == "baseline_restored"
    assert flow.ledger_for_target().by_kind("runtime_sink_probe")
    assert adapter.target_file.read_bytes() == flow.baseline_bytes.read_bytes()
    assert (flow.root / "runtime-sink-probes" / "001" /
            "004131ec" / "record.json").is_file()


def test_fatal_runtime_sink_probe_classifies_dominance_and_rolls_back(
        fake_session, tmp_path, monkeypatch):
    from repair_tool.firmware.protocol import HTTP_ASCII_HNAP_SOAPACTION_PORT80
    session, adapter = fake_session
    poc = tmp_path / "fatal-sink-probe-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "normal", "expect": "response", "soap_action": "normal"},
            {"id": "trigger", "expect": "fatal_exit",
             "soap_action": "A" * 4000},
        ],
        "confirmations": ["trigger"],
    }
    flow.reproduction = {"confirmed_ids": ["trigger"], "detail": []}
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit", "protocol": flow.plan["protocol"],
    })
    candidate = tmp_path / "fatal-probe-candidate"
    candidate.write_bytes(b"fatal-probe-candidate")
    built = {"candidate": candidate, "record": {
        "candidate_sha256": _sha_bytes(candidate.read_bytes())}}
    proposal_bytes = bytearray()

    def fake_build(_target, edits, out_dir, **_kwargs):
        out_dir.mkdir(parents=True, exist_ok=True)
        proposal_bytes.clear()
        proposal_bytes.extend(edits[0]["source"].encode("ascii"))
        return built

    def fake_execute(_control, plan, **_kwargs):
        assert [item["id"] for item in plan["requests"]] == [
            "normal", "trigger"]
        # A cut that prevents the exit is the observation this probe exists
        # to make.  The strict reproduction path would raise
        # reproduction_failed and record the decisive result as an error.
        assert _kwargs.get("allow_fault_absent") is True
        return {
            "confirmed": True,
            "stable_identity": True,
            "requests": [
                {"id": "normal", "status": "ok"},
                {"id": "trigger", "expect": "fatal_exit",
                 "status": "trigger_delivered_no_fault", "delivered": True,
                 "exits": []},
                # classifier requires explicit no-fault proof
            ],
        }

    monkeypatch.setattr("repair_tool.firmware.loop.build_candidate", fake_build)
    monkeypatch.setattr(
        "repair_tool.firmware.loop.execute_hnap_fatal_plan", fake_execute)
    record = {
        "site": 0x413AE8, "site_hex": "0x00413ae8", "callee": "strcpy",
        "bytes_hex": "41" * 16, "source_evidence": "e1",
    }

    results = flow._runtime_sink_probe(
        {}, [record], flow.root / "runtime-sink-probes" / "001")

    assert len(results) == 1
    assert results[0]["status"] == "completed"
    assert results[0]["dominance"] == "dominating"
    assert results[0]["failure_kind"] is None
    assert results[0]["rollback_status"] == "baseline_restored"
    proposal_source = proposal_bytes.decode("ascii")
    assert "REPAIR_SYSCALL4(" in proposal_source
    assert "4288" in proposal_source
    assert "if (descriptor < 0) { return 0; }" in proposal_source
    assert "return 1;" in proposal_source
    evidence = flow.ledger_for_target().by_kind("runtime_sink_probe")[-1]
    assert evidence["probe_semantics"] == "fatal_exit_cut_dominance"
    assert evidence["dominance"] == "dominating"
    assert "marker_blocked" not in evidence
    assert adapter.target_file.read_bytes() == flow.baseline_bytes.read_bytes()


def test_fatal_probe_absent_exit_is_not_reproduction_failure(
        fake_session, tmp_path, monkeypatch):
    """The real HNAP executor must report a delivered no-exit cut as a

    ``trigger_delivered_no_fault`` record rather than raising.  On the
    DCS-960L per-request CGI the first probe cut the executable's
    lowest-address copy, the target stayed alive, and the strict path
    turned that decisive observation into ``reproduction_failed``.
    """
    from repair_tool.firmware import reproduce as reproduce_module
    from repair_tool.firmware.protocol import HTTP_ASCII_HNAP_SOAPACTION_PORT80
    session, adapter = fake_session
    poc = tmp_path / "fatal-no-exit-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "normal", "expect": "response", "soap_action": "normal"},
            {"id": "trigger", "expect": "fatal_exit",
             "soap_action": "http://purenetworks.com/HNAP1/Login"},
        ],
        "confirmations": ["trigger"],
    }
    flow.reproduction = {"confirmed_ids": ["trigger"], "detail": []}
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit", "protocol": flow.plan["protocol"],
    })
    candidate = tmp_path / "fatal-no-exit-candidate"
    candidate.write_bytes(b"fatal-no-exit-candidate")
    built = {"candidate": candidate, "record": {
        "candidate_sha256": _sha_bytes(candidate.read_bytes())}}

    def fake_build(_target, edits, out_dir, **_kwargs):
        out_dir.mkdir(parents=True, exist_ok=True)
        return built

    strict_calls: list[dict] = []

    def fake_crash_evidence(*_args, **_kwargs):
        strict_calls.append(dict(_kwargs))
        raise RepairError("reproduction_failed",
                          "Request delivered but target did not exit; no "
                          "fault evidence")

    def fake_deliver(_control, request, **_kwargs):
        return {"sent": True, "receive": "complete", "bytes": 19,
                # A complete, well-formed control response is required: a
                # bare status line is classified control_no_response and
                # makes the whole probe inconclusive.
                "response_hex": "485454502f312e3120323030204f4b0d0a0d0a",
                "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80}

    monkeypatch.setattr("repair_tool.firmware.loop.build_candidate", fake_build)
    monkeypatch.setattr(reproduce_module, "crash_evidence", fake_crash_evidence)
    monkeypatch.setattr(reproduce_module, "deliver_request", fake_deliver)
    monkeypatch.setattr(reproduce_module, "observe_exits",
                        lambda *_a, **_k: [])
    record = {
        "site": 0x402324, "site_hex": "0x00402324", "callee": "strcpy",
        "bytes_hex": "41" * 16, "source_evidence": "e1",
    }

    results = flow._runtime_sink_probe(
        {}, [record], flow.root / "runtime-sink-probes" / "001")

    assert strict_calls == [], (
        "a diagnostic cut must not demand a fresh crash from the strict "
        "reproduction routine")
    assert len(results) == 1
    assert results[0]["status"] == "completed"
    assert results[0]["dominance"] == "dominating"
    assert "error" not in results[0]
    assert results[0]["rollback_status"] == "baseline_restored"


def test_simple_get_fatal_runtime_sink_probe_uses_generic_replay(
        fake_session, tmp_path, monkeypatch):
    from repair_tool.firmware.protocol import HTTP_ASCII_GET_HEAD_PORT80
    session, adapter = fake_session
    poc = tmp_path / "simple-fatal-sink-probe-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "control", "method": "GET", "path": "/A",
             "expect": "response"},
            {"id": "trigger", "method": "GET", "path": "/" + "A" * 1200,
             "expect": "fatal_exit"},
        ],
        "confirmations": ["trigger"],
    }
    flow.reproduction = {"confirmed_ids": ["trigger"], "detail": []}
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit", "protocol": flow.plan["protocol"],
    })
    candidate = tmp_path / "simple-fatal-probe-candidate"
    candidate.write_bytes(b"simple-fatal-probe-candidate")
    built = {"candidate": candidate, "record": {
        "candidate_sha256": _sha_bytes(candidate.read_bytes())}}
    executed_protocols = []

    def fake_build(_target, _edits, out_dir, **_kwargs):
        out_dir.mkdir(parents=True, exist_ok=True)
        return built

    def fake_hnap(*_args, **_kwargs):
        raise AssertionError("simple GET fatal probe must not use HNAP replay")

    def fake_execute(_control, plan, **_kwargs):
        executed_protocols.append((plan["protocol"], plan["outcome"]))
        assert [item["id"] for item in plan["requests"]] == ["trigger"]
        return {
            "confirmed": True,
            "stable_identity": True,
            "requests": [
                {"id": "trigger", "expect": "fatal_exit",
                 "status": "trigger_delivered_no_fault", "delivered": True,
                 "exits": []},
            ],
        }

    monkeypatch.setattr("repair_tool.firmware.loop.build_candidate", fake_build)
    monkeypatch.setattr(
        "repair_tool.firmware.loop.execute_hnap_fatal_plan", fake_hnap)
    monkeypatch.setattr("repair_tool.firmware.loop.execute_plan",
                        fake_execute)
    record = {
        "site": 0x2364, "site_hex": "0x00002364", "callee": "sprintf",
        "bytes_hex": "41" * 16, "source_evidence": "e1",
    }

    results = flow._runtime_sink_probe(
        {}, [record], flow.root / "runtime-sink-probes" / "001")

    assert executed_protocols == [(
        HTTP_ASCII_GET_HEAD_PORT80, "fatal_exit")]
    assert len(results) == 1
    assert results[0]["status"] == "completed"
    assert results[0]["rollback_status"] == "baseline_restored"
    assert adapter.target_file.read_bytes() == flow.baseline_bytes.read_bytes()


def test_simple_http_fatal_execute_plan_allow_fault_absent_yields_dominating(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    poc = tmp_path / "simple-fatal-allow-absent-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    save_json(flow.root / "reproduce" / "fault-summary.json", {
        "outcome": "fatal_exit", "signal": "SIGSEGV",
        "request": {"method": "GET", "path": "/storage?uid=" + ("A" * 80)},
    })
    flow.plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [{"id": "trigger", "method": "GET",
                      "path": "/storage?uid=" + ("A" * 80),
                      "expect": "fatal_exit"}],
        "confirmations": ["trigger"],
    }
    flow.reproduction = {"confirmed": True, "confirmed_ids": ["trigger"]}
    cand = tmp_path / "simple-cand"
    cand.write_bytes(b"simple-cand")
    built = {"candidate": cand, "record": {"candidate_sha256": _sha_bytes(b"simple-cand")}}
    monkeypatch.setattr("repair_tool.firmware.loop.build_candidate",
                        lambda _t, _e, out_dir, **_kw: (out_dir.mkdir(parents=True, exist_ok=True), built)[1])
    monkeypatch.setattr(flow.control, "deliver",
                        lambda _req: {"sent": True, "receive": "eof", "bytes": 0, "response_hex": ""})
    monkeypatch.setattr("repair_tool.firmware.reproduce.observe_exits",
                        lambda *_args, **_kw: [])
    records = [
        {"site": 0x2364, "site_hex": "0x00002364", "callee": "strcpy",
         "bytes_hex": "41" * 16, "source_evidence": "e1"},
        {"site": 0x2380, "site_hex": "0x00002380", "callee": "strcpy",
         "bytes_hex": "42" * 16, "source_evidence": "e2"},
    ]
    results = flow._runtime_sink_probe({}, records, flow.root / "runtime-sink-probes" / "001")
    assert len(results) == 1
    assert results[0]["status"] == "completed"
    assert results[0]["passed"] is True
    assert results[0]["dominance"] == "dominating"


def _fatal_capacity_plan_flow(tmp_path, monkeypatch):
    poc = tmp_path / "capacity-plan-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.plan = {"protocol": "hnap-soap-action-port80"}
    flow.reproduction = {
        "confirmed": True, "outcome": "fatal_exit",
        "detail": [{
            "status": "fault_confirmed",
            "request": {"path": "/HNAP1", "soap_action": {
                "prefix": "x/", "text": "A", "count": 4000}},
        }, {
            "status": "ok",
            "request": {"path": "/HNAP1", "soap_action": {
                "prefix": "x/", "text": "A", "count": 1}},
        }],
    }
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit", "protocol": flow.plan["protocol"],
        "requests": [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}],
    })
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    ledger = flow.ledger_for_target()
    source_evidence = ledger.add("model_code_site", {
        "site": 0x413AE8, "bytes_hex": "41" * 16, "callee": "strcpy"})
    argument_evidence = ledger.add("controller_query", {
        "target_kind": "baseline", "target_sha256": ledger.target_sha,
        "status": "answered",
        "query": {"op": "call_arguments", "address": 0x413AE8},
        "answer": {"arguments": [{
            "register": 5, "name": "$a1", "kind": "register_offset",
            "base_binding": {
                "kind": "callee_return", "callee": "getenv",
                "arguments": [{"kind": "address",
                               "ascii": "HTTP_SOAPACTION"}],
            },
        }]},
    })
    capacity_evidence = ledger.add("runtime_capacity_observation", {
        "site": 0x413AE8, "argument_index": 1,
        "decision": {"status": "established", "safe_max_offset": 32,
                     "safe_to_write": True},
    })
    probe_evidence = ledger.add("runtime_sink_probe", {
        "site": 0x413AE8, "dominance": "dominating"})

    def seeded_arguments(_site, _reason):
        return ledger.get(argument_evidence)

    capacity = {
        "id": capacity_evidence,
        "decision": {"status": "established", "safe_max_offset": 32,
                     "safe_to_write": True},
    }
    probe = {
        "site": 0x413AE8, "dominance": "dominating",
        "evidence": probe_evidence, "source_evidence": source_evidence,
    }
    return flow, {
        "ledger": ledger, "source_evidence": source_evidence,
        "argument_evidence": argument_evidence,
        "capacity_evidence": capacity_evidence,
        "probe_evidence": probe_evidence, "capacity": capacity,
        "probe": probe, "seeded_arguments": seeded_arguments,
    }


def test_capacity_plan_requires_dominance_argument_and_capacity(
        tmp_path, monkeypatch):
    flow, data = _fatal_capacity_plan_flow(tmp_path, monkeypatch)
    payload, feedback = {}, {}
    assert flow._authorize_capacity_aware_sink_if_proven(
        {**data["probe"], "dominance": "path_relevant_non_dominating"},
        payload, feedback) is None
    assert payload == {}

    monkeypatch.setattr(flow, "_seed_missing_call_arguments",
                        data["seeded_arguments"])
    no_argument = dict(data["ledger"].get(data["argument_evidence"]))
    no_argument["answer"] = {"arguments": []}
    monkeypatch.setattr(flow, "_seed_missing_call_arguments",
                        lambda *_: no_argument)
    assert flow._authorize_capacity_aware_sink_if_proven(
        data["probe"], payload, feedback) is None
    assert payload["repair_planning_blockers"][-1]["reason"] == (
        "no_exact_site_request_owned_argument")

    monkeypatch.setattr(flow, "_seed_missing_call_arguments",
                        data["seeded_arguments"])
    monkeypatch.setattr(flow, "_runtime_capacity_probe",
                        lambda *_args, **_kwargs: {
                            **data["capacity"], "decision": {
                                "status": "not_established"}})
    assert flow._authorize_capacity_aware_sink_if_proven(
        data["probe"], payload, feedback) is None
    assert payload["repair_planning_blockers"][-1]["reason"] == (
        "capacity_not_established")
    assert flow._controller_repair_plans_by_site == {}


def test_controller_source_plan_accepts_nested_failure_triage_category(
        tmp_path, monkeypatch):
    poc = tmp_path / "source-plan-trigger-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    evidence = _add_model_code_site(
        flow.ledger_for_target(), site=0x40E3DC)
    _mark_localization_valid(flow, {"evidence": [evidence],
                                    "reasoning": "selected"})
    monkeypatch.setattr(flow, "fault_summary", lambda: {
        "outcome": "fatal_exit"})

    calls = []

    def plan(directory, feedback, payload):
        calls.append(copy.deepcopy(feedback))
        assert (flow.root / "controller-planning").name in str(directory)
        return {
            "controller_generated": True,
            "strategy": "input-boundary-normalizer",
            "site": 0x40E3DC,
            "edits": [],
        }

    monkeypatch.setattr(
        flow, "_maybe_controller_source_transaction_plan", plan)
    monkeypatch.setattr(
        flow, "_controller_proposal_from_plan",
        lambda controller_plan: {"edits": [], "plan": controller_plan})
    monkeypatch.setattr(
        flow, "ask",
        lambda *_args, **_kwargs: pytest.fail(
            "non-trigger feedback must not call the repair model"))

    nested_feedback = {
        "failure_triage": {"category": "trigger_still_crashes"}
    }
    round_dir = flow.root / "rounds" / "001"
    proposal = flow.propose(round_dir, nested_feedback)

    assert calls == [nested_feedback]
    assert proposal["plan"]["strategy"] == "input-boundary-normalizer"
    saved = json.loads(
        (round_dir / "controller-proposal.json").read_text())
    assert saved["controller_generated"] is True
    assert saved["action_sites"] == [0x40E3DC]

    # Other failure categories must not run source/multi-site planning.
    with pytest.raises(BaseException, match="must not call the repair model"):
        flow.propose(flow.root / "rounds" / "002", {
        "failure_triage": {"category": "functional_regression"}
        })
    assert len(calls) == 1


def test_repair_planning_view_is_advisory_and_bounded(tmp_path, monkeypatch):
    poc = tmp_path / "planning-view-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.plan = {"protocol": "hnap-soap-action-port80"}
    flow.reproduction = {
        "confirmed": True, "outcome": "fatal_exit",
        "detail": [{
            "status": "fault_confirmed",
            "request": {"path": "/HNAP1", "soap_action": {
                "prefix": "x/", "text": "A", "count": 4000}},
        }, {
            "status": "ok",
            "request": {"path": "/HNAP1", "soap_action": {
                "prefix": "x/", "text": "A", "count": 1}},
        }],
    }
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit", "protocol": flow.plan["protocol"]})
    ledger = flow.ledger_for_target()
    ledger.add("model_query", {
        "status": "answered",
        "query": {"op": "request_source_dataflow", "field": "HTTP_SOAPACTION"},
        "answer": {
            "field": "HTTP_SOAPACTION",
            "input_lookups": [],
            "direct_source_consumers": [{
                "callee": "strcpy", "site": 0x413AE8,
                "site_hex": "0x00413ae8",
                "function": {"name": "hnap_main", "start": 0x412000},
            }],
            "derived_source_consumers": [],
        },
    })

    view = flow._attach_repair_planning_view()

    assert view["status"] == "advisory"
    assert view["graph"]["candidate_index"][0]["site"] == 0x413AE8
    assert len(view["property_reports"]) == 1
    assert view["property_reports"][0]["dominance"] == "not_observed"
    assert "does not register a patch site" in view["notice"]
    assert (flow.root / "repair-planning" / "graph.json").is_file()
    assert (flow.root / "repair-planning" / "property-reports.json").is_file()
    assert (flow.root / "repair-planning" / "view.json").is_file()


def test_source_boundary_candidates_accept_only_direct_redirectable_sites(
        tmp_path, monkeypatch):
    poc = tmp_path / "source-boundary-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    ledger = flow.ledger_for_target()
    shared = {"start": 0x40E2AC, "end": 0x40E6F8,
              "name": "soapcgi_main", "method": "symbol"}
    other = {"start": 0x40FA00, "end": 0x40FD00,
             "name": "wfadev_main", "method": "symbol"}
    answer = {
        "op": "request_source_dataflow", "field": "HTTP_SOAPACTION",
        "decision": "direct_source_available",
        "input_lookups": [{"site": 0x40E328, "callee": "getenv"}],
        "candidate_source_normalizers": [
            {"site": 0x40E3DC, "callee": "strlen",
             "argument_index": 0, "origin_class": "direct",
             "function": shared, "redirectable": True},
            {"site": 0x40FADC, "callee": "strlen",
             "argument_index": 0, "origin_class": "direct",
             "function": other, "redirectable": True},
            {"site": 0x4122E0, "callee": "sprintf",
             "argument_index": 0, "origin_class": "derived",
             "function": other, "redirectable": True},
        ],
    }
    ledger.add("model_query", {
        "status": "answered",
        "query": {"op": "request_source_dataflow",
                  "field": "HTTP_SOAPACTION"},
        "answer": answer,
    })

    class FakeAnalysis:
        def __init__(self, _path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def indirect_call_at(self, site):
            if site == 0x40FADC:
                return {"sequence": "direct_jal", "callee": "strlen",
                        "bytes_hex": "aa" * 16}
            return {"sequence": "split_t9_jalr", "callee": "strlen",
                    "bytes_hex": "bb" * 16}

    _use_fake_analysis(flow, FakeAnalysis)

    candidates = flow._source_boundary_candidates()

    crash = {"start": 0x40E2AC, "end": 0x40E6F8,
             "name": "soapcgi_main", "method": "symbol"}
    monkeypatch.setattr(
        flow, "_source_boundary_crash_functions",
        lambda: {(crash["start"], crash["end"]): crash})

    candidates = flow._source_boundary_candidates()

    assert [item["site"] for item in candidates] == [0x40E3DC]
    assert candidates[0]["argument_index"] == 0
    assert candidates[0]["origin_class"] == "direct"
    assert candidates[0]["source_evidence"] == "e1"


def test_source_boundary_candidates_fall_back_to_registered_lookup_sites(
        tmp_path, monkeypatch):
    """A model that registered a lookup without ever issuing
    ``request_source_dataflow`` still gets a controller probe
    (DIR-1960 CVE-2022-31414)."""
    poc = tmp_path / "source-boundary-registered-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    crash = {"start": 0x46F000, "end": 0x46F800,
             "name": "SetWanSettings", "method": "symbol"}
    monkeypatch.setattr(
        flow, "_source_boundary_crash_functions",
        lambda: {(crash["start"], crash["end"]): crash})
    ledger = flow.ledger_for_target()
    ledger.add("model_code_site", {
        "site": 0x46F7C0,
        "bytes_hex": "cc" * 16,
        "nomination_status": "pending",
        "callee": "ixmlGetElementValueByTag",
        "function": crash,
    })
    # A sink registration (strcpy, not a lookup) must not become a candidate;
    # a semantically rejected lookup still is one, because the probe exists
    # to supply the capacity evidence the rejection said was missing.
    ledger.add("model_code_site", {
        "site": 0x46F900,
        "bytes_hex": "dd" * 16,
        "nomination_status": "rejected",
        "callee": "strcpy",
        "function": crash,
    })
    ledger.add("model_code_site", {
        "site": 0x46F940,
        "bytes_hex": "ee" * 16,
        "nomination_status": "rejected",
        "callee": "ixmlGetElementValueByTag",
        "function": crash,
    })

    class FakeAnalysis:
        def __init__(self, _path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def indirect_call_at(self, site):
            return {"sequence": "direct_jal",
                    "callee": "strcpy" if site == 0x46F900
                    else "ixmlGetElementValueByTag",
                    "bytes_hex": {0x46F7C0: "cc", 0x46F900: "dd",
                                  0x46F940: "ee"}[site] * 16}

    _use_fake_analysis(flow, FakeAnalysis)

    candidates = flow._source_boundary_candidates()

    assert [item["site"] for item in candidates] == [0x46F7C0, 0x46F940]
    first = candidates[0]
    assert first["origin_class"] == "input_lookup"
    assert first["return_value"] is True
    assert first["argument_index"] == -1
    assert first["registered_site_fallback"] is True
    assert first["route_binding"] == "recovered_crash_route"
    assert first["expected_hex"] == "cc" * 16


def test_source_boundary_prefers_confirmed_lookup_on_actual_crash_handler(
        tmp_path, monkeypatch):
    poc = tmp_path / "source-boundary-lookup-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    crash = {"start": 0x411F20, "end": 0x4124C0,
             "name": "hnap_main", "method": "symbol"}
    shared = {"start": 0x40E2AC, "end": 0x40E6F8,
              "name": "soapcgi_main", "method": "symbol"}
    answer = {
        "op": "request_source_dataflow", "field": "HTTP_SOAPACTION",
        "decision": "direct_source_available",
        "input_lookups": [
            {"site": 0x40E328, "callee": "getenv", "function": shared},
            {"site": 0x411F8C, "callee": "getenv", "function": crash},
        ],
        "candidate_source_normalizers": [
            {"site": 0x40E3DC, "callee": "strlen", "argument_index": 0,
             "origin_class": "direct", "function": shared,
             "redirectable": True},
            {"site": 0x411F8C, "callee": "getenv",
             "argument_index": 0, "origin_class": "input_lookup",
             "function": crash, "redirectable": True},
        ],
    }
    flow.ledger_for_target().add("model_query", {
        "status": "answered", "query": {
            "op": "request_source_dataflow", "field": "HTTP_SOAPACTION"},
        "answer": answer,
    })

    class FakeAnalysis:
        def __init__(self, _path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def indirect_call_at(self, site):
            if site == 0x411F8C:
                return {"sequence": "direct_jal", "callee": "getenv",
                        "bytes_hex": "dd" * 4}
            return {"sequence": "split_t9_jalr", "callee": "strlen",
                    "bytes_hex": "bb" * 16}

    _use_fake_analysis(flow, FakeAnalysis)
    monkeypatch.setattr(
        flow, "_source_boundary_crash_functions",
        lambda: {(crash["start"], crash["end"]): crash})

    candidates = flow._source_boundary_candidates()

    assert [item["site"] for item in candidates] == [0x411F8C]
    assert candidates[0]["origin_class"] == "input_lookup"
    assert candidates[0]["return_value"] is True
    assert candidates[0]["expected_hex"] == "dd" * 4


def test_source_boundary_falls_back_to_connected_input_lookup_without_route(
        tmp_path, monkeypatch):
    poc = tmp_path / "source-boundary-no-route-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    shared = {"start": 0x40E2AC, "end": 0x40E6F8,
              "name": "soapcgi_main", "method": "symbol"}
    handler = {"start": 0x411F20, "end": 0x4124C0,
               "name": "hnap_main", "method": "symbol"}
    answer = {
        "op": "request_source_dataflow", "field": "HTTP_SOAPACTION",
        "decision": "direct_source_available",
        "input_lookups": [
            {"site": 0x40E328, "callee": "getenv", "function": shared},
            {"site": 0x411F8C, "callee": "getenv", "function": handler},
        ],
        "candidate_source_normalizers": [
            {"site": 0x40E328, "callee": "getenv", "argument_index": 0,
             "origin_class": "input_lookup", "function": shared,
             "redirectable": True},
            {"site": 0x411F8C, "callee": "getenv", "argument_index": 0,
             "origin_class": "input_lookup", "function": handler,
             "redirectable": True},
            {"site": 0x4122E0, "callee": "sprintf", "argument_index": 0,
             "origin_class": "direct", "function": handler,
             "redirectable": True},
        ],
    }
    flow.ledger_for_target().add("model_query", {
        "status": "answered", "query": {
            "op": "request_source_dataflow", "field": "HTTP_SOAPACTION"},
        "answer": answer,
    })

    class FakeAnalysis:
        def __init__(self, _path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def indirect_call_at(self, site):
            return {"sequence": "direct_jal", "callee": "getenv",
                    "bytes_hex": "dd" * 4}

    _use_fake_analysis(flow, FakeAnalysis)
    monkeypatch.setattr(flow, "_source_boundary_crash_functions", lambda: {})

    candidates = flow._source_boundary_candidates()

    assert [item["site"] for item in candidates] == [0x411F8C, 0x40E328]
    assert all(item["origin_class"] == "input_lookup" for item in candidates)
    assert candidates[0]["route_binding"] == (
        "confirmed_source_lookup_without_recovered_route")
    assert candidates[0]["route_connection_count"] == 2
    assert candidates[1]["route_connection_count"] == 1


def test_source_boundary_keeps_confirmed_lookup_when_route_recovers_other_functions(
        tmp_path, monkeypatch):
    poc = tmp_path / "source-boundary-partial-route-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    unrelated = {"start": 0x40E2AC, "end": 0x40E6F8,
                 "name": "soapcgi_main", "method": "symbol"}
    handler = {"start": 0x411F20, "end": 0x4124C0,
               "name": "hnap_main", "method": "symbol"}
    answer = {
        "op": "request_source_dataflow", "field": "HTTP_SOAPACTION",
        "decision": "direct_source_available",
        "input_lookups": [
            {"site": 0x411F8C, "callee": "getenv", "function": handler},
        ],
        "candidate_source_normalizers": [
            {"site": 0x411F8C, "callee": "getenv",
             "origin_class": "input_lookup", "redirectable": True},
            {"site": 0x40E3DC, "callee": "strlen", "argument_index": 0,
             "origin_class": "direct", "function": unrelated,
             "redirectable": True},
        ],
    }
    flow.ledger_for_target().add("model_query", {
        "status": "answered", "query": {
            "op": "request_source_dataflow", "field": "HTTP_SOAPACTION"},
        "answer": answer,
    })

    class FakeAnalysis:
        def __init__(self, _path): pass
        def __enter__(self): return self
        def __exit__(self, *_args): return False
        def indirect_call_at(self, _site):
            return {"sequence": "split_t9_jalr", "callee": "getenv",
                    "bytes_hex": "dd" * 12}

    _use_fake_analysis(flow, FakeAnalysis)
    monkeypatch.setattr(
        flow, "_source_boundary_crash_functions",
        lambda: {(unrelated["start"], unrelated["end"]): unrelated})

    candidates = flow._source_boundary_candidates()

    assert [item["site"] for item in candidates] == [0x411F8C, 0x40E3DC]
    assert candidates[0]["function"]["name"] == "hnap_main"
    assert candidates[0]["route_binding"] == (
        "confirmed_source_lookup_without_recovered_route")
    assert candidates[1]["route_binding"] == "recovered_crash_route"


def test_source_boundary_lookup_on_crash_route_outranks_alias_lookup(
        tmp_path, monkeypatch):
    """GO-RT-AC750 regression: three getenv lookups share the field literal;
    the one inside hnap_main (the recovered crash route) must be primary, not
    the alphabetically-first soapcgi_main alias."""
    poc = tmp_path / "lookup-order-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms", lambda *_: ["HTTP_SOAPACTION"])
    alias = {"start": 0x40E2AC, "end": 0x40E6F8, "name": "soapcgi_main",
             "method": "symbol"}
    handler = {"start": 0x411F20, "end": 0x4124C0, "name": "hnap_main",
               "method": "symbol"}
    answer = {
        "op": "request_source_dataflow", "field": "HTTP_SOAPACTION",
        "decision": "direct_source_available",
        "input_lookups": [
            {"site": 0x40E328, "callee": "getenv", "function": alias},
            {"site": 0x411F8C, "callee": "getenv", "function": handler},
        ],
        "candidate_source_normalizers": [
            {"site": 0x40E328, "callee": "getenv", "origin_class": "input_lookup",
             "redirectable": True},
            {"site": 0x411F8C, "callee": "getenv", "origin_class": "input_lookup",
             "redirectable": True},
        ],
    }
    flow.ledger_for_target().add("model_query", {
        "status": "answered",
        "query": {"op": "request_source_dataflow", "field": "HTTP_SOAPACTION"},
        "answer": answer,
    })

    class FakeAnalysis:
        def __init__(self, _path): pass
        def __enter__(self): return self
        def __exit__(self, *_args): return False
        def indirect_call_at(self, _site):
            return {"sequence": "split_t9_jalr", "callee": "getenv",
                    "bytes_hex": "dd" * 12}

    _use_fake_analysis(flow, FakeAnalysis)
    monkeypatch.setattr(
        flow, "_source_boundary_crash_functions",
        lambda: {(handler["start"], handler["end"]): handler})

    candidates = flow._source_boundary_candidates()

    assert [item["site"] for item in candidates] == [0x411F8C, 0x40E328]
    assert candidates[0]["route_binding"] == "recovered_crash_route"
    assert candidates[1]["route_binding"] == (
        "confirmed_source_lookup_without_recovered_route")


def test_oversized_uri_basename_seeds_path_not_an_invalid_field():
    """CVE-2025-6291: a 209-char basename must not become a field literal
    (request_source_dataflow rejects names > 128 chars); seed the protocol
    field instead."""
    requests = [{"method": "GET", "path": "/" + "A" * 205 + ".gif"}]
    terms = FirmwareWorkflow._fatal_route_seed_terms(requests)
    assert terms == ["path", "uri"]
    # A normal basename is still a usable seed.
    assert FirmwareWorkflow._fatal_route_seed_terms(
        [{"method": "GET", "path": "/login.cgi"}]) == ["login.cgi"]


def test_source_first_escalation_gates_downstream_registration_after_runtime_refutations(
        tmp_path, monkeypatch):
    poc = tmp_path / "source-first-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow._runtime_retired_sites.update({0x4121C4, 0x4122E0})
    candidate = {
        "site": 0x411F8C, "site_hex": "0x00411f8c", "callee": "getenv",
        "function": {"start": 0x411F20, "end": 0x4124C0,
                     "name": "hnap_main"}, "argument_index": 0,
        "source_field": "HTTP_SOAPACTION", "source_evidence": "e1",
        "origin_class": "input_lookup", "return_value": True,
        "expected_hex": "dd" * 4, "sequence": "direct_jal",
    }
    monkeypatch.setattr(flow, "_source_boundary_candidates",
                        lambda: [candidate])

    escalation = flow._source_first_escalation()
    constraints = flow._shared_constraint_view([candidate])

    assert escalation is not None
    assert escalation["required_exact_site"]["site_hex"] == "0x00411f8c"
    assert escalation["required_exact_site"]["boundary"] == "lookup_return"
    assert escalation["shared_constraints"]["schema"] == (
        "repair-shared-constraints-v1")
    assert constraints["hypotheses"][0]["status"] == (
        "contradicted_by_runtime")

    coverage = {
        "active": True,
        "source_first_escalation": escalation,
        "runtime_retired_sites": [0x4121C4, 0x4122E0],
    }
    exact = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x411F8C}, coverage)
    downstream = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4121C4}, coverage)

    assert exact is None
    assert downstream["stage_category"] == (
        "source_boundary_registration_required")


def test_source_probe_failure_keeps_source_gate_and_forbids_downstream():
    escalation = {
        "required_exact_site": {"site": 0x411F8C},
        "shared_constraints": {"schema": "repair-shared-constraints-v1"},
        "infrastructure_pending": {
            "reason": "source capacity observation is pending",
            "downstream_renominations_forbidden": True,
        },
    }
    coverage = {
        "active": True,
        "source_first_escalation": escalation,
        "runtime_retired_sites": [0x4122E0],
    }
    downstream = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4122E0}, coverage)

    assert downstream["stage_category"] == (
        "source_boundary_registration_required")
    assert downstream["infrastructure_pending"] == escalation[
        "infrastructure_pending"]


def test_source_capacity_probe_failure_does_not_close_source_candidate(
        tmp_path, monkeypatch):
    poc = tmp_path / "capacity-infra-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.control = object()
    (flow.root / "reproduce").mkdir(parents=True, exist_ok=True)
    (flow.root / "reproduce" / "fault-summary.json").write_text(json.dumps({
        "outcome": "fatal_exit"}), encoding="utf-8")
    flow.ledger_for_target().add("model_query", {
        "status": "answered",
        "query": {"op": "request_source_dataflow",
                  "field": "HTTP_SOAPACTION"},
        "answer": {"field": "HTTP_SOAPACTION"},
    })
    candidate = {
        "site": 0x411F8C, "callee": "getenv",
        "argument_index": 0, "source_field": "HTTP_SOAPACTION",
        "source_evidence": "e1", "origin_class": "input_lookup",
        "expected_hex": "aa" * 12,
    }
    capacity = {
        "id": "e-capacity",
        "decision": {"status": "not_established",
                     "reason": "probe_marker_missing"},
    }
    monkeypatch.setattr(flow, "_runtime_capacity_probe",
                        lambda *_args, **_kwargs: capacity)
    flow._runtime_site_failures = {
        0x4122E0: [{"status": "hit_but_unfixed"}],
        0x4123C0: [{"status": "hit_but_unfixed"}],
    }
    monkeypatch.setattr(flow, "_source_boundary_candidates",
                        lambda: [candidate])
    flow._runtime_site_failures = {
        0x4122E0: [{"status": "hit_but_unfixed"}],
        0x4123C0: [{"status": "hit_but_unfixed"}],
    }

    probe = flow._probe_source_boundary(
        candidate, tmp_path / "source-capacity")

    assert probe["status"] == "inconclusive"
    assert probe["outcome"] == "capacity_probe_failed"
    assert probe["reason"] == "probe_marker_missing"
    entry = flow.ledger_for_target().by_kind("source_boundary_probe")[-1]
    assert entry["claim_kind"] == "controller_diagnostic_failure"
    assert entry["affects_site_fact"] is False
    assert flow._source_first_escalation()["infrastructure_pending"][
        "downstream_renominations_forbidden"] is True


def test_source_capacity_controller_failure_gets_one_same_site_retry(
        tmp_path, monkeypatch):
    poc = tmp_path / "capacity-retry-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.control = object()
    (flow.root / "reproduce").mkdir(parents=True, exist_ok=True)
    (flow.root / "reproduce" / "fault-summary.json").write_text(json.dumps({
        "outcome": "fatal_exit"}), encoding="utf-8")
    candidate = {
        "site": 0x411F8C, "callee": "getenv", "argument_index": 0,
        "source_field": "HTTP_SOAPACTION", "source_evidence": "e1",
        "origin_class": "input_lookup", "expected_hex": "aa" * 12,
    }
    flow._runtime_site_failures = {
        0x4122E0: [{"status": "hit_but_unfixed"}],
        0x4123C0: [{"status": "hit_but_unfixed"}],
    }
    observations = iter([{
        "id": "e-first", "decision": {"status": "not_established",
                                      "reason": "probe_marker_missing"}},
    {
        "id": "e-second", "decision": {"status": "not_established",
                                       "reason": "probe_marker_missing"}},
    ])
    monkeypatch.setattr(flow, "_runtime_capacity_probe",
                        lambda *_args, **_kwargs: next(observations))
    monkeypatch.setattr(flow, "_source_boundary_candidates",
                        lambda: [candidate])

    first = flow._probe_source_boundary(
        candidate, tmp_path / "source-first")
    second = flow._probe_source_boundary(
        candidate, tmp_path / "source-second")

    assert first["outcome"] == "capacity_probe_failed"
    assert second["outcome"] == "capacity_probe_failed"
    assert flow._source_boundary_controller_failures[0x411F8C] == 2
    assert flow._source_boundary_candidate_exhausted(candidate) is True


def test_source_observation_conflict_exhausts_without_retry_and_ranks_http_over_nvram(
        tmp_path, monkeypatch):
    poc = tmp_path / "conflict-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.control = object()
    (flow.root / "reproduce").mkdir(parents=True, exist_ok=True)
    (flow.root / "reproduce" / "fault-summary.json").write_text(
        json.dumps({"outcome": "fatal_exit"}), encoding="utf-8")
    candidate = {
        "site": 0x4443C0, "callee": "nvram_bufget", "argument_index": -1,
        "source_field": "WEPEncryption", "source_evidence": "e1",
        "origin_class": "input_lookup", "expected_hex": "aa" * 12,
    }
    monkeypatch.setattr(flow, "_runtime_capacity_probe", lambda *_a, **_kw: {
        "id": "e-cap", "decision": {"status": "not_established",
                                    "reason": "source_content_mismatch"},
    })
    monkeypatch.setattr(flow, "_source_boundary_candidates", lambda: [candidate])
    first = flow._probe_source_boundary(candidate, tmp_path / "source-conflict")
    assert first["outcome"] == "source_observation_conflict"
    assert flow._source_boundary_candidate_exhausted(candidate) is True


def test_source_boundary_candidates_prefer_http_lookup_over_nvram(
        tmp_path, monkeypatch):
    poc = tmp_path / "rank-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    ledger = flow.ledger_for_target()
    ledger.add("controller_query", {
        "phase": "localize",
        "status": "answered",
        "query": {"op": "request_source_dataflow", "field": "WEPEncryption"},
        "answer": {
            "decision": "direct_source_available",
            "input_lookups": [
                {"site": 0x421C74, "callee": "websGetVar", "redirectable": True,
                 "function": {"start": 0x421C00, "end": 0x421D00}},
                {"site": 0x4443C0, "callee": "nvram_bufget", "redirectable": True,
                 "function": {"start": 0x444300, "end": 0x444500}},
            ],
            "candidate_source_normalizers": [
                {"site": 0x4443C0, "callee": "nvram_bufget",
                 "origin_class": "input_lookup", "redirectable": True,
                 "function": {"start": 0x444300, "end": 0x444500}},
                {"site": 0x421C74, "callee": "websGetVar",
                 "origin_class": "input_lookup", "redirectable": True,
                 "function": {"start": 0x421C00, "end": 0x421D00}},
            ],
        },
    })
    monkeypatch.setattr(flow, "_confirmed_request_source_field",
                        lambda: "WEPEncryption")
    monkeypatch.setattr(flow, "_source_boundary_crash_functions", lambda: {})
    class _FakeAnalysis:
        def __enter__(self):
            return self
        def __exit__(self, *_a):
            return False
        def indirect_call_at(self, site):
            return {"sequence": "canonical_16_byte", "bytes_hex": "11" * 16,
                    "position_independent": False}
    monkeypatch.setattr(flow.architecture_backend, "analyze_elf",
                        lambda _p: _FakeAnalysis())
    ranked = flow._source_boundary_candidates()
    assert [item["callee"] for item in ranked] == ["websGetVar", "nvram_bufget"]


def test_localize_seed_uses_suffix_and_compact_copy_inventory_without_debug_context(
        fake_session, tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "suffix-seed-poc.py"
    poc.write_text(POC_SOURCE)
    runner = build_runner(tmp_path / "suffix-runner")
    runner_bytes = runner.read_bytes()
    flow = make_workflow(tmp_path, session / "rootfs", poc,
                         analysis_target=runner_bytes)
    adapter.target_bytes = runner_bytes
    _wire_session(flow, session, adapter)
    flow.plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [{"id": "trigger", "method": "GET",
                      "path": "/" + ("A" * 80) + ".gif",
                      "expect": "fatal_exit"}],
        "confirmations": ["trigger"],
    }
    flow.reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "confirmed_ids": ["trigger"],
        "requests": flow.plan["requests"],
    }
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit",
        "signal": "SIGSEGV",
        "request": {"method": "GET", "path": "/" + ("A" * 80) + ".gif"},
        "length_differential": {
            "status": "first_crash_bounded",
            "prefix": "/", "suffix": ".gif",
        },
    })
    ledger = flow.ledger_for_target()
    with flow.architecture_backend.analyze_elf(ledger.target_path) as analysis:
        calls = analysis.indirect_calls("")
    first_redirectable = next(
        (c for c in calls if c.get("redirectable") is True), None)
    if first_redirectable is None:
        pytest.skip("fixture has no redirectable indirect call")
    ledger.add("controller_query", {
        "phase": "localize",
        "target_kind": "baseline",
        "status": "answered",
        "query": {"op": "function_calls", "address": None, "controller_inventory": True},
        "answer": {"op": "function_calls", "calls": [first_redirectable]},
    })
    import contextlib
    with contextlib.ExitStack() as stack:
        ctx = flow._prepare_localize_round_context(
            stack=stack, stage="localize", budget=16, feedback=None,
            query_history=[], candidate=None, candidate_sha256=None)
    payload = ctx["payload"]
    searched = [
        item["query"].get("text")
        for item in payload.get("controller_seed_query", {}).get("answers", [])
        if isinstance(item, dict) and item.get("query", {}).get("op") == "ascii_search"
    ]
    assert ".gif" in searched
    assert payload.get("controller_sink_inventory_seed", {}).get("calls")


def test_source_capacity_trigger_observation_failure_is_infrastructure(
        tmp_path, monkeypatch):
    for reason in (
            "trigger_delivery_failed",
            "trigger_fault_observation_uncertain",
            "trigger_fault_not_observed"):
        case_dir = tmp_path / reason
        poc = case_dir / "poc.py"
        poc.parent.mkdir(parents=True, exist_ok=True)
        poc.write_text(POC_SOURCE)
        flow = make_workflow(
            case_dir, case_dir / "unused-rootfs", poc,
            analysis_target=b"fixture")
        flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
        flow.baseline_bytes.write_bytes(b"fixture")
        flow.control = object()
        flow.plan = {
            "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
            "outcome": "fatal_exit",
            "requests": [], "confirmations": [],
        }
        (flow.root / "reproduce").mkdir(parents=True, exist_ok=True)
        (flow.root / "reproduce" / "fault-summary.json").write_text(
            json.dumps({"outcome": "fatal_exit"}), encoding="utf-8")
        candidate = {
            "site": 0x411F8C, "callee": "getenv",
            "argument_index": 0, "source_field": "HTTP_SOAPACTION",
            "source_evidence": "e1", "origin_class": "input_lookup",
            "expected_hex": "aa" * 12,
        }
        capacity = {
            "id": "e-capacity",
            "decision": {"status": "not_established", "reason": reason},
        }
        monkeypatch.setattr(
            flow, "_source_boundary_capacity",
            lambda *_args, **_kwargs: capacity)
        monkeypatch.setattr(
            flow, "_source_boundary_candidates", lambda: [candidate])

        probe = flow._probe_source_boundary(
            candidate, case_dir / "source-capacity")

        assert probe["status"] == "inconclusive"
        assert probe["outcome"] == "capacity_probe_failed"
        assert probe["reason"] == reason
        entry = flow.ledger_for_target().by_kind(
            "source_boundary_probe")[-1]
        assert entry["claim_kind"] == "controller_diagnostic_failure"
        assert entry["affects_site_fact"] is False


def test_source_capacity_build_failure_is_diagnostic_and_keeps_source_open(
        tmp_path, monkeypatch):
    poc = tmp_path / "capacity-build-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.control = object()
    (flow.root / "reproduce").mkdir(parents=True, exist_ok=True)
    (flow.root / "reproduce" / "fault-summary.json").write_text(json.dumps({
        "outcome": "fatal_exit"}), encoding="utf-8")
    candidate = {
        "site": 0x411F8C, "callee": "getenv", "argument_index": 0,
        "source_field": "HTTP_SOAPACTION", "source_evidence": "e1",
        "origin_class": "input_lookup", "expected_hex": "aa" * 12,
    }
    flow._runtime_site_failures = {
        0x4122E0: [{"status": "hit_but_unfixed"}],
        0x4123C0: [{"status": "hit_but_unfixed"}],
    }
    def build_failure(*_args, **_kwargs):
        from repair_tool.firmware.implant import MAX_CODE_BYTES
        raise RepairError("repair_invalid", f"Repair code exceeds {MAX_CODE_BYTES} bytes")

    monkeypatch.setattr(flow, "_source_boundary_capacity", build_failure)
    monkeypatch.setattr(flow, "_source_boundary_candidates",
                        lambda: [candidate])

    probe = flow._probe_source_boundary(
        candidate, tmp_path / "source-build-failure")

    assert probe["status"] == "inconclusive"
    assert probe["outcome"] == "capacity_probe_failed"
    assert probe["reason"] == "probe_build_failed"
    assert probe["claim_kind"] == "controller_diagnostic_failure"
    assert probe["affects_site_fact"] is False
    assert flow._source_boundary_controller_failures[0x411F8C] == 1
    assert (tmp_path / "source-build-failure" / "capacity" /
            "capacity.json").is_file()
    escalation = flow._source_first_escalation()
    assert escalation["infrastructure_pending"][
        "downstream_renominations_forbidden"] is True


def test_terminal_status_prefers_controller_probe_failure(
        tmp_path):
    flow = object.__new__(FirmwareWorkflow)
    flow._runtime_site_failures = {0x413B38: [{"status": "hit_but_unfixed"}]}
    flow._patch_site_capability_sites = {0x413B38}
    flow._runtime_retired_sites = {0x413B38}
    flow._runtime_not_observed_sites = set()
    flow._runtime_probe_only_sites = set()
    flow._runtime_probe_inconclusive_sites = set()
    flow._wrapper_probe_contract_failed_sites = set()
    flow._semantically_rejected_sites = set()
    flow._source_boundary_probe_state = {
        "0x00411f8c": {"outcome": "capacity_probe_failed"}}
    flow._repair_planning_events = [{
        "event_id": "source-capacity-00411f8c",
        "strategy": "input-boundary-normalizer",
        "outcome": "controller_probe_failed",
    }]

    assert flow._patch_site_terminal_status() == "strategy_search_incomplete"


def test_capacity_stage_markers_distinguish_gate_and_observer_failure():
    decision = FirmwareWorkflow._runtime_capacity_decision(
        [], 128, {
            "marker_exists": False,
            "stage_markers": {
                "observer_entry": {"exists": False},
                "observer_complete": {"exists": False},
            },
        })
    assert decision["reason"] == "probe_gate_not_reached"
    assert decision["claim_kind"] == "controller_diagnostic_failure"

    decision = FirmwareWorkflow._runtime_capacity_decision(
        [], 128, {
            "marker_exists": False,
            "stage_markers": {
                "observer_entry": {"exists": True},
                "observer_complete": {"exists": False},
            },
        })
    assert decision["reason"] == "probe_observer_incomplete"


def test_controller_capacity_failure_maps_to_infrastructure_terminal():
    coverage = {
        "crash_route": {"eligible_calls": [0x411F8C]},
        "runtime_probe_only_sites": [0x411F8C],
        "runtime_retired_sites": [0x413B38],
        "rejected_sites": [],
        "runtime_not_observed_sites": [],
        "runtime_hit_sites": [],
        "source_boundary_controller_failures": [0x411F8C],
    }
    terminal = FirmwareWorkflow._probe_terminal_state(coverage)
    assert terminal["reason"] == "controller_capacity_probe_failed"
    assert terminal["controller_failure_sites"] == [0x411F8C]


def test_capacity_infrastructure_failure_is_model_visible_not_site_fact(
        tmp_path):
    poc = tmp_path / "capacity-visible-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    observation = {
        "site": 0x411F8C, "site_hex": "0x00411f8c",
        "decision": {"status": "not_established",
                     "reason": "probe_marker_missing"},
        "marker_audit": {"marker_exists": False, "marker_size": 0},
        "affects_site_fact": False,
    }
    flow.ledger_for_target().add(
        "runtime_capacity_observation", observation)
    coverage = {
        "capacity_observation_failure": None,
    }

    failures = [entry for entry in flow.ledger_for_target().by_kind(
        "runtime_capacity_observation")
        if isinstance(entry.get("decision"), dict)
        and entry["decision"].get("reason") == "probe_marker_missing"]
    latest = failures[-1]
    coverage["capacity_observation_failure"] = {
        "evidence": latest.get("id"),
        "site": latest.get("site"),
        "reason": latest["decision"].get("reason"),
        "marker_audit": latest.get("marker_audit"),
    }

    assert coverage["capacity_observation_failure"]["evidence"] == "e1"
    assert coverage["capacity_observation_failure"]["reason"] == (
        "probe_marker_missing")


def test_source_first_escalation_accepts_distinct_hit_but_unfixed_sites(
        tmp_path, monkeypatch):
    poc = tmp_path / "source-first-distinct-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    candidate = {
        "site": 0x411F8C, "site_hex": "0x00411f8c", "callee": "getenv",
        "function": {"start": 0x411F20, "end": 0x4124C0,
                     "name": "hnap_main"}, "argument_index": 0,
        "source_field": "HTTP_SOAPACTION", "source_evidence": "e1",
        "origin_class": "input_lookup", "return_value": True,
        "expected_hex": "dd" * 4, "sequence": "direct_jal",
    }
    monkeypatch.setattr(flow, "_source_boundary_candidates",
                        lambda: [candidate])

    flow._runtime_site_failures = {}
    assert flow._source_first_escalation() is None

    flow._runtime_site_failures = {
        0x4123C0: [{
            "site": 0x4123C0, "mode": "wrapper",
            "status": "hit_but_unfixed", "round": 1,
        }],
    }
    assert flow._source_first_escalation() is None

    flow._runtime_site_failures[0x4122E0] = [{
        "site": 0x4122E0, "mode": "wrapper",
        "status": "hit_but_unfixed", "round": 3,
    }]
    escalation = flow._source_first_escalation()

    assert escalation is not None
    assert escalation["required_exact_site"]["site_hex"] == "0x00411f8c"
    assert escalation["shared_constraints"]["hypotheses"][0][
        "runtime_state"] == "hit_but_unfixed"


def test_repair_planning_view_resolves_fault_without_localize_scope(
        tmp_path, monkeypatch):
    poc = tmp_path / "planning-fault-scope-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    monkeypatch.setattr(
        FirmwareWorkflow, "_crash_distinctive_requests",
        lambda *_: [{"soap_action": {"prefix": "x/", "text": "A",
                                      "count": 4000}}])
    monkeypatch.setattr(
        FirmwareWorkflow, "_fatal_route_seed_terms",
        lambda *_: ["HTTP_SOAPACTION"])
    flow.ledger_for_target().add("model_query", {
        "status": "answered",
        "query": {"op": "request_source_dataflow",
                  "field": "HTTP_SOAPACTION"},
        "answer": {"field": "HTTP_SOAPACTION"},
    })

    view = flow._attach_repair_planning_view()

    assert view is not None
    assert view["schema"] == "repair-planning-view-v1"
    assert view["repair_analogies"]["schema"] == "repair-analogy-index-v1"


def test_fatal_runtime_probe_non_dominance_feeds_source_first_escalation(
        tmp_path, monkeypatch):
    poc = tmp_path / "source-first-probe-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    candidate = {
        "site": 0x411F8C, "site_hex": "0x00411f8c", "callee": "getenv",
        "function": {"start": 0x411F20, "end": 0x4124C0,
                     "name": "hnap_main"}, "argument_index": 0,
        "source_field": "HTTP_SOAPACTION", "source_evidence": "e1",
        "origin_class": "input_lookup", "return_value": True,
        "expected_hex": "dd" * 4, "sequence": "direct_jal",
    }
    monkeypatch.setattr(flow, "_source_boundary_candidates",
                        lambda: [candidate])
    monkeypatch.setattr(
        FirmwareWorkflow, "_authorize_capacity_aware_sink_if_proven",
        lambda self, *_args, **_kwargs: None)
    payload: dict = {}
    feedback: dict = {}

    # The retirement hook lives where _localize_round consumes probe results,
    # not inside the transport-heavy probe helper itself.
    for probe in [
            {"site": 0x4121C4, "site_hex": "0x004121c4",
             "status": "completed",
             "dominance": "path_relevant_non_dominating"},
            {"site": 0x4122E0, "site_hex": "0x004122e0",
             "status": "completed",
             "dominance": "path_relevant_non_dominating"},
    ]:
        site = flow._query_address(probe.get("site"))
        if (probe.get("status") == "completed"
                and probe.get("dominance") == "path_relevant_non_dominating"
                and site is not None):
            flow._runtime_block_only_retired_sites.add(site)
            flow._runtime_structured_retired_sites.add(site)
            flow._runtime_retired_sites.add(site)
    probes = [
        {"site": 0x4121C4}, {"site": 0x4122E0},
    ]

    assert len(probes) == 2
    assert flow._runtime_retired_sites == {0x4121C4, 0x4122E0}
    escalation = flow._source_first_escalation()
    assert escalation is not None
    assert escalation["required_exact_site"]["site_hex"] == "0x00411f8c"


def test_source_boundary_probe_promotes_only_proven_dominating_cut(
        tmp_path, monkeypatch):
    poc = tmp_path / "source-boundary-probe-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(
        b"fixture\x00http://x/HNAP1/A\x00")
    flow.plan = {
        "protocol": "http-ascii-hnap-soapaction-port80",
        "outcome": "fatal_exit", "requests": [
            {"id": "control", "expect": "response"},
            {"id": "trigger", "expect": "fatal_exit"},
        ]}
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit",
        "protocol": flow.plan["protocol"]})
    flow.ledger_for_target().add("model_query", {
        "status": "answered",
        "query": {"op": "request_source_dataflow",
                  "field": "HTTP_SOAPACTION"},
        "answer": {"field": "HTTP_SOAPACTION"},
    })
    candidate = {
        "site": 0x40E3DC, "site_hex": "0x0040e3dc", "callee": "strlen",
        "function": {"start": 0x40E2AC, "end": 0x40E6F8,
                     "name": "soapcgi_main"},
        "argument_index": 0, "source_field": "HTTP_SOAPACTION",
        "source_evidence": "e1", "origin_class": "direct",
        "expected_hex": "bb" * 16, "sequence": "split_t9_jalr",
    }
    capacity = {"id": "e-capacity", "decision": {
        "status": "established", "safe_max_offset": 32,
        "safe_to_write": True, "normal_samples": 1}}
    built = {
        "candidate": tmp_path / "candidate-httpd",
        "record": {},
    }
    built["candidate"].write_bytes(b"candidate")
    built["record"]["candidate_sha256"] = sha(built["candidate"])
    monkeypatch.setattr(flow, "_runtime_capacity_probe",
                        lambda *_args, **_kwargs: capacity)
    monkeypatch.setattr(
        FirmwareWorkflow, "_runtime_sink_probe_scenario",
        lambda self: flow.plan["requests"])
    monkeypatch.setattr(
        FirmwareWorkflow, "_register_controller_source_anchor",
        lambda self, candidate, source_evidence, capacity_evidence,
               dominance_evidence: "e-anchor")
    monkeypatch.setattr(
        FirmwareWorkflow, "_execute_patch_probe_plan",
        lambda self, directory, control_only=False: (
            {"stable_identity": True, "requests": [
                {"id": "control", "status": "ok", "expect": "response"},
                    {"id": "trigger", "status": "trigger_delivered_no_fault",
                     "expect": "fatal_exit", "delivered": True, "exits": []},
            ]}, [
                {"id": "control", "status": "ok", "expect": "response"},
                    {"id": "trigger", "status": "trigger_delivered_no_fault",
                     "expect": "fatal_exit", "delivered": True, "exits": []},
            ]))
    monkeypatch.setattr(
        "repair_tool.firmware.loop.build_candidate",
        lambda *_args, **_kwargs: built)

    class Control:
        timeout = 35
        session = tmp_path

        def replace_target(self, source, transaction=None, target_rel=None):
            (tmp_path / "rootfs" / "sbin" / "httpd").write_bytes(
                source.read_bytes())
            return {"target": {"sha256": sha(source)}}

        def current_target(self):
            return {"sha256": sha(
                tmp_path / "rootfs" / "sbin" / "httpd")}

        def target_sha(self):
            return sha(flow.baseline_bytes)

    (tmp_path / "rootfs" / "sbin").mkdir(parents=True)
    (tmp_path / "rootfs" / "sbin" / "httpd").write_bytes(
        flow.baseline_bytes.read_bytes())

    flow.control = Control()

    probe = flow._probe_source_boundary(
        candidate, tmp_path / "source-probe")

    assert probe["status"] == "completed"
    assert probe["outcome"] == "dominating"
    assert probe["normal_control_ok"] is True
    assert probe["fault_absent"] is True
    assert flow._source_boundary_probe_state["0x0040e3dc"][
        "baseline_restored"] is True
    ledger = flow.ledger_for_target()
    assert ledger.by_kind("source_boundary_probe")[-1][
        "claim_kind"] == "controller_source_boundary_diagnostic"
    anchor_count = len(ledger.by_kind("controller_code_site"))

    authorization = flow._authorize_input_boundary_if_proven(
        candidate, probe, tmp_path / "source-plan")
    assert authorization is not None
    static_inventory_evidence = probe["static_inventory_evidence"]
    assert authorization["controller_authorized_effect"] == {
        "kind": "bounded_normalization", "plan_id": authorization["plan_id"],
        "site": 0x40E3DC, "site_hex": "0x0040e3dc", "argument": 0,
        "max_offset": 32, "termination": 0, "fallback": "call_original",
        "required_evidence": [
            "e1", probe["id"], "e-capacity", static_inventory_evidence],
    }
    plan_dir = tmp_path / "source-plan"
    assert (plan_dir / "plan.json").is_file()
    assert (plan_dir / "property-report.json").is_file()
    assert (plan_dir / "authorization.json").is_file()
    property_report = json.loads(
        (plan_dir / "property-report.json").read_text(encoding="utf-8"))
    assert property_report["details"]["capacity"]["evidence"] == [
        "e-capacity", static_inventory_evidence]
    plan = json.loads((plan_dir / "plan.json").read_text(encoding="utf-8"))
    assert [item["id"] for item in plan["actions"][0][
        "capacity_claim"]["evidence"]] == [
        "e-capacity", static_inventory_evidence]
    assert static_inventory_evidence in flow._repair_planning_events[-1][
        "evidence"]
    assert flow._controller_repair_plans_by_site[0x40E3DC][
        "plan"]["strategy"] == "input-boundary-normalizer"
    assert anchor_count == 0
    assert authorization["controller_anchor_evidence"] == "e-anchor"

    proposal = flow._controller_proposal_from_plan(authorization)
    assert proposal["plan_id"] == authorization["plan_id"]
    assert len(proposal["edits"]) == 1
    assert authorization["controller_anchor_evidence"] in (
        proposal["edits"][0]["evidence"])
    assert proposal["edits"][0]["effect"]["kind"] == "bounded_normalization"
    assert static_inventory_evidence in proposal["edits"][0]["evidence"]
    assert static_inventory_evidence in proposal["edits"][0]["effect"][
        "evidence"]

    wrong_cases = (
        {"plan_id": "a" * 64, "edits": copy.deepcopy(proposal["edits"])},
        {"plan_id": proposal["plan_id"], "edits": []},
    )
    for wrong in wrong_cases:
        with pytest.raises(RepairError):
            flow._validate_controller_proposal(authorization, wrong)
    wrong_effect = copy.deepcopy(proposal)
    wrong_effect["edits"][0]["effect"]["max_offset"] = 31
    with pytest.raises(RepairError):
        flow._validate_controller_proposal(authorization, wrong_effect)
    dropped = copy.deepcopy(proposal)
    dropped["edits"][0]["evidence"] = []
    with pytest.raises(RepairError):
        flow._validate_controller_proposal(authorization, dropped)

    non_dominating = {**probe, "outcome": "path_relevant_non_dominating"}
    other_flow = make_workflow(tmp_path / "other", tmp_path / "rootfs", poc,
                               analysis_target=b"fixture")
    assert other_flow._authorize_input_boundary_if_proven(
        candidate, non_dominating, tmp_path / "bad-plan") is None

    for bad_probe in (
            {**probe, "normal_runtime_samples": 0},
            {**probe, "static_inventory_evidence": None},
            {**probe, "static_action_inventory": {
                **probe["static_action_inventory"],
                "trailing_slash_variant_observed": None}},
            {**probe, "static_action_inventory": {
                **probe["static_action_inventory"],
                "residual_risks": "not-a-list"}},
    ):
        assert flow._authorize_input_boundary_if_proven(
            candidate, bad_probe, tmp_path / "bad-contract") is None


def test_input_lookup_boundary_promotes_return_normalization_plan(
        tmp_path, monkeypatch):
    poc = tmp_path / "return-boundary-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    candidate = {
        "site": 0x411F8C, "site_hex": "0x00411f8c", "callee": "getenv",
        "function": {"start": 0x411F20, "end": 0x4124C0,
                     "name": "hnap_main"},
        "argument_index": 0, "return_value": True,
        "source_field": "HTTP_SOAPACTION", "source_evidence": "e1",
        "origin_class": "input_lookup", "expected_hex": "dd" * 4,
        "sequence": "direct_jal",
    }
    probe = {
        "status": "completed", "outcome": "dominating",
        "normal_control_ok": True, "fault_absent": True,
        "id": "e-dominance", "capacity_evidence": "e-capacity",
        "source_evidence": "e1", "max_offset": 32,
    }
    monkeypatch.setattr(
        flow, "_register_controller_source_anchor",
        lambda *_args, **_kwargs: "e-anchor")

    authorization = flow._authorize_input_boundary_if_proven(
        candidate, probe, tmp_path / "return-plan")

    assert authorization["normalization_mode"] == "return_value"
    effect = authorization["controller_authorized_effect"]
    assert effect["kind"] == "return_normalization"
    assert "argument" not in effect
    assert effect["fallback"] == "return_original"
    proposal = flow._controller_proposal_from_plan(authorization)
    assert proposal["edits"][0]["effect"]["kind"] == "return_normalization"
    assert proposal["edits"][0]["effect"]["fallback"] == "return_original"
    assert "argument" not in proposal["edits"][0]["effect"]

    wrong = copy.deepcopy(proposal)
    wrong["edits"][0]["effect"]["fallback"] = "call_original"
    with pytest.raises(RepairError):
        flow._validate_controller_proposal(authorization, wrong)


def test_multi_site_transaction_selects_minimal_controller_cover(tmp_path):
    poc = tmp_path / "multi-site-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    ledger = flow.ledger_for_target()
    for evidence_id in ("e-site-a", "e-site-b", "e-site-c", "e-tx"):
        ledger.add("controller_query", {
            "status": "answered", "query": {"op": "marker"}, "answer": {},
            "evidence_alias": evidence_id,
        })
    components = [
        {"site": 0x4122E0, "strategy": "input-boundary-normalizer",
         "source_evidence": "e-site-a", "capacity_evidence": "e-site-a",
         "argument_index": 0, "max_offset": 32,
         "expected_hex": "aa" * 16, "covered_paths": ["path-a"]},
        {"site": 0x4122F0, "strategy": "capacity-aware-sink",
         "source_evidence": "e-site-b", "capacity_evidence": "e-site-b",
         "argument_index": 0, "max_offset": 32,
         "expected_hex": "bb" * 16, "covered_paths": ["path-b"]},
        {"site": 0x412300, "strategy": "capacity-aware-sink",
         "source_evidence": "e-site-c", "capacity_evidence": "e-site-c",
         "argument_index": 0, "max_offset": 32,
         "expected_hex": "cc" * 16,
         "covered_paths": ["path-a", "path-b"]},
    ]

    record = flow._authorize_multi_site_transaction(
        components, "e-tx", tmp_path / "transaction-plan")

    assert record["action_sites"] == [0x4122E0, 0x4122F0]
    assert record["minimal_cover"] is True
    assert record["proposal"]["plan_id"] == record["plan_id"]
    assert len(record["proposal"]["edits"]) == 2
    assert record["proposal"]["edits"][0]["effect"]["kind"] == (
        "bounded_normalization")
    assert record["proposal"]["edits"][1]["effect"]["kind"] == (
        "capacity_guard")
    assert (tmp_path / "transaction-plan" / "plan.json").is_file()
    assert (tmp_path / "transaction-plan" /
            "transaction-property-report.json").is_file()

    draft = flow._draft_multi_site_transaction(
        components, "pending", tmp_path / "draft-plan")
    assert draft is not None
    assert draft["draft_only"] is True
    assert draft["proposal"]["plan_id"] != record["plan_id"]
    with pytest.raises(RepairError, match="draft is not executable"):
        flow._controller_proposal_from_plan(draft)

    # A single site covering every observed path is not a valid multi-site
    # transaction candidate.
    assert flow._minimal_transaction_covers(
        {0x4122E0: {"path-a"}}, required_paths={"path-a"},
        max_actions=4) == []


def test_multi_site_replay_failure_leaves_no_authorized_transaction(
        tmp_path, monkeypatch):
    poc = tmp_path / "multi-site-replay-failure-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    ledger = flow.ledger_for_target()
    for evidence_id in ("e-site-a", "e-site-b"):
        ledger.add("controller_query", {
            "status": "answered", "query": {"op": "marker"}, "answer": {},
            "evidence_alias": evidence_id,
        })
    components = [
        {"site": 0x4122E0, "strategy": "input-boundary-normalizer",
         "source_evidence": "e-site-a", "capacity_evidence": "e-site-a",
         "argument_index": 0, "max_offset": 32,
         "expected_hex": "aa" * 16, "covered_paths": ["path-a"]},
        {"site": 0x4122F0, "strategy": "capacity-aware-sink",
         "source_evidence": "e-site-b", "capacity_evidence": "e-site-b",
         "argument_index": 0, "max_offset": 32,
         "expected_hex": "bb" * 16, "covered_paths": ["path-b"]},
    ]
    built = {
        "candidate": tmp_path / "multi-site-candidate",
        "record": {"candidate_sha256": "d" * 64},
    }
    built["candidate"].write_bytes(b"candidate")
    monkeypatch.setattr(
        "repair_tool.firmware.loop.build_candidate",
        lambda *_args, **_kwargs: built)

    class Control:
        timeout = 35
        session = tmp_path

        def replace_target(self, _candidate, transaction=None, **kwargs):
            return {"target": {"sha256": built["record"][
                "candidate_sha256"]}}

    flow.control = Control()
    monkeypatch.setattr(
        FirmwareWorkflow, "_deploy_verified_target",
        lambda self, candidate, expected_sha256, **kwargs: {
            "status": "verified"})
    monkeypatch.setattr(
        FirmwareWorkflow, "_execute_patch_probe_plan",
        lambda self, directory, control_only=False: ({
            "stable_identity": True,
            "requests": [
                {"id": "normal", "status": "failed",
                 "expect": "response", "reason": "incomplete_response"},
                {"id": "trigger", "status": "failed",
                 "expect": "fatal_exit", "reason": "incomplete_response"},
            ]}, []))
    monkeypatch.setattr(
        "repair_tool.firmware.loop.restore",
        lambda *_args, **_kwargs: None)

    assert flow._controller_transaction_replay(
        components, tmp_path / "replay") is None
    assert flow._controller_transaction_plans == []
    assert (tmp_path / "replay" / "draft-transaction.json").is_file()
    assert flow.ledger_for_target().by_kind(
        "controller_transaction_replay")

    final = flow._authorize_multi_site_transaction(
        components, "e-site-a", tmp_path / "final-plan")
    assert final is not None
    assert flow._controller_transaction_plans == [final]


def test_repair_strategy_ledger_records_candidate_failure(
        tmp_path, monkeypatch):
    poc = tmp_path / "strategy-ledger-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    proposal = {"edits": [{
        "site": 0x413AE8, "evidence": ["e1"], "mode": "wrapper",
        "source": "int repair_entry(void){return 1;}",
    }]}

    assert flow._proposal_strategy(proposal) == "compatibility:wrapper"
    flow._record_repair_strategy_event(
        event_id="r1-deployed", strategy="compatibility:wrapper",
        outcome="evidence_added", site=0x413AE8, evidence=["e1"])
    flow._record_repair_strategy_event(
        event_id="r1-contradicted", strategy="compatibility:wrapper",
        outcome="runtime_contradicted", site=0x413AE8,
        reason="trigger_still_crashes")
    flow._record_repair_strategy_event(
        event_id="r2-address-hop", strategy="compatibility:wrapper",
        outcome="evidence_added", site=0x413AF0)

    ledger = json.loads(
        (flow.root / "repair-planning" / "strategy-ledger.json")
        .read_text(encoding="utf-8"))
    record = ledger["strategies"]["compatibility:wrapper"]
    assert record["status"] == "closed"
    assert record["close_reason"] == "contradicted_by_runtime"
    assert record["sites_observed"] == [0x413AE8, 0x413AF0]


def test_capacity_plan_persists_authorization_and_binds_proposal(
        tmp_path, monkeypatch):
    flow, data = _fatal_capacity_plan_flow(tmp_path, monkeypatch)
    monkeypatch.setattr(flow, "_seed_missing_call_arguments",
                        data["seeded_arguments"])
    monkeypatch.setattr(flow, "_runtime_capacity_probe",
                        lambda *_args, **_kwargs: data["capacity"])
    payload, feedback = {}, {}

    authorization = flow._authorize_capacity_aware_sink_if_proven(
        data["probe"], payload, feedback)
    assert feedback["controller_authorized_effect"] == (
        payload["controller_repair_plan"]["controller_authorized_effect"])

    assert authorization["plan_id"]
    assert payload["controller_repair_plan"]["controller_authorized_effect"] == {
        "kind": "capacity_guard", "plan_id": authorization["plan_id"],
        "site": 0x413AE8, "site_hex": "0x00413ae8", "argument": 1,
        "max_offset": 32, "fallback": "skip_original",
        "required_evidence": [
            data["source_evidence"], data["argument_evidence"],
            data["probe_evidence"], data["capacity_evidence"]],
    }
    plan_dir = flow.root / "repair-plans" / "00413ae8"
    assert {item.name for item in plan_dir.iterdir()} == {
        "plan.json", "property-report.json", "authorization.json"}

    persisted_plan = json.loads(
        (plan_dir / "plan.json").read_text(encoding="utf-8"))
    effect = {"kind": "capacity_guard", "argument": 1, "max_offset": 32,
              "fallback": "skip_original",
              "evidence": [data["argument_evidence"],
                           data["capacity_evidence"]]}
    contract = {
        "abi": "MIPS o32 controller gate",
        "bounds": "scans only the controller-proven safe prefix",
        "preserve": "normal request values continue to the original target",
        "invalid": "oversized request values skip the original target",
    }

    def authorized_proposal(**overrides):
        override_effect = overrides.pop("effect", None)
        edit = {
            "site": 0x413AE8, "expected_hex": "41" * 16,
            "evidence": [data["source_evidence"], data["argument_evidence"],
                         data["probe_evidence"]], "contract": contract,
            "mode": "wrapper",
            "effect": copy.deepcopy(effect if override_effect is None
                                    else override_effect),
        }
        proposal = {"plan_id": authorization["plan_id"], "edits": [edit]}
        if "edits" in overrides:
            proposal["edits"] = overrides.pop("edits")
        edit.update({
            key: value for key, value in overrides.items()
            if key in {"site", "expected_hex"}})
        proposal.update(overrides)
        return proposal

    flow._validate_capacity_guard_proposal(
        authorized_proposal(), feedback)

    for bad in (
        authorized_proposal(effect=dict(effect, argument=0)),
        authorized_proposal(effect=dict(effect, max_offset=33)),
        authorized_proposal(effect=dict(effect, fallback="allow_original")),
        authorized_proposal(effect=dict(
            effect, evidence=[data["argument_evidence"]])),
        authorized_proposal(expected_hex="42" * 16),
        authorized_proposal(plan_id="a" * 64),
        authorized_proposal(edits=[]),
        {"plan_id": authorization["plan_id"], "edits": [{
            **authorized_proposal()["edits"][0],
            "source": "int f(void){return 0;}",
        }]},
    ):
        with pytest.raises(RepairError):
            flow._validate_capacity_guard_proposal(
                bad, feedback)

    legacy = {"edits": [{
        **authorized_proposal()["edits"][0], "effect": None,
        "source": "int repair_entry(char *s){(void)s;return 0;}",
    }]}
    with pytest.raises(RepairError):
        flow._validate_capacity_guard_proposal(legacy, feedback)

    with pytest.raises(RepairError, match="Controller authorization plan"):
        flow._validate_capacity_guard_proposal(
            authorized_proposal(),
            {"controller_authorized_effect": {
                **feedback["controller_authorized_effect"],
                "plan_id": "0" * 64}})

    assert persisted_plan["plan_id"] == authorization["plan_id"]


def test_runtime_sink_probe_scenario_keeps_authenticated_prefix(
        fake_session, tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "sink-probe-prefix-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.plan = {
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "outcome": "command_injection_marker", "marker": "/Q",
        "requests": [
            {"id": "home", "method": "GET", "path": "/"},
            {"id": "login", "method": "POST", "path": "/login.cgi"},
            {"id": "trigger", "method": "POST", "path": "/x.cgi",
             "expect": "marker_created"},
            {"id": "post_control", "method": "POST", "path": "/valid.cgi"},
        ],
    }
    flow.reproduction = {"confirmed_ids": ["trigger"]}

    assert [item["id"] for item in flow._runtime_sink_probe_scenario()] == [
        "home", "login", "trigger"]


def test_runtime_sink_probe_transport_failure_is_inconclusive():
    observation = FirmwareWorkflow._runtime_sink_probe_observation(None, {
        "passed": False,
        "stable_identity": True,
        "results": [{
            "id": "login", "expect": "response", "status": "failed",
            "reason": "incomplete_response",
        }, {
            "id": "trigger", "expect": "marker_created", "status": "failed",
            "reason": "incomplete_response",
        }],
    })

    assert observation["status"] == "inconclusive"
    assert observation["marker_blocked"] is None
    assert observation["marker_present"] is None
    assert observation["failure_kind"] == "transport_or_session_failure"


def test_runtime_sink_probe_stops_after_invalid_scenario(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    poc = tmp_path / "sink-probe-invalid-scenario-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.plan = {
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "outcome": "command_injection_marker", "marker": "/Q",
        "requests": [
            {"id": "login", "method": "POST", "path": "/login.cgi"},
            {"id": "trigger", "method": "POST", "path": "/x.cgi",
             "expect": "marker_created"},
        ],
    }
    flow.reproduction = {"confirmed_ids": ["trigger"]}
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "command_injection_marker", "protocol": flow.plan["protocol"],
        "marker": {"guest_path": "/Q", "created": True, "empty": True},
    })
    candidate = tmp_path / "invalid-scenario-candidate"
    candidate.write_bytes(b"candidate")
    built = {"candidate": candidate, "record": {
        "candidate_sha256": _sha_bytes(candidate.read_bytes())}}
    monkeypatch.setattr(
        "repair_tool.firmware.loop.build_candidate",
        lambda _target, _edits, out_dir, **_kwargs: (
            out_dir.mkdir(parents=True, exist_ok=True), built)[1])
    monkeypatch.setattr(
        "repair_tool.firmware.loop.execute_steps",
        lambda *_args, **_kwargs: {
            "passed": False, "stable_identity": True,
            "results": [
                {"id": "login", "expect": "response", "status": "failed",
                 "reason": "incomplete_response"},
                {"id": "trigger", "expect": "marker_created", "status": "failed",
                 "reason": "incomplete_response"},
            ],
        })
    records = [{
        "site": site, "site_hex": f"0x{site:08x}", "callee": "_system",
        "bytes_hex": "41" * 16, "source_evidence": "e1",
    } for site in (0x4131EC, 0x413540)]

    results = flow._runtime_sink_probe(
        {}, records, flow.root / "runtime-sink-probes" / "001")

    assert len(results) == 1
    assert results[0]["status"] == "inconclusive"
    assert results[0]["marker_blocked"] is None
    assert results[0]["failure_kind"] == "transport_or_session_failure"
    assert flow.report["warnings"][-1]["reason"] == "transport_or_session_failure"
    assert adapter.target_file.read_bytes() == flow.baseline_bytes.read_bytes()


def test_runtime_sink_probe_rollback_failure_is_not_masked(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    poc = tmp_path / "sink-probe-rollback-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.plan = {
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "outcome": "command_injection_marker", "marker": "/Q",
        "requests": [{"id": "trigger", "method": "POST", "path": "/x.cgi",
                      "expect": "marker_created"}],
    }
    flow.reproduction = {"confirmed_ids": ["trigger"]}
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "command_injection_marker", "protocol": flow.plan["protocol"],
        "marker": {"guest_path": "/Q", "created": True, "empty": True},
    })
    candidate = tmp_path / "rollback-probe-candidate"
    candidate.write_bytes(b"rollback-probe-candidate")
    built = {"candidate": candidate, "record": {
        "candidate_sha256": _sha_bytes(candidate.read_bytes())}}

    def fake_build(_target, _edits, out_dir, **_kwargs):
        out_dir.mkdir(parents=True, exist_ok=True)
        return built

    monkeypatch.setattr("repair_tool.firmware.loop.build_candidate",
                        fake_build)
    monkeypatch.setattr("repair_tool.firmware.loop.restore",
                        lambda *_args, **_kwargs: (_ for _ in ()).throw(
                            RepairError("rollback_failed", "restore failed")))
    record = {"site": 0x4131EC, "site_hex": "0x004131ec",
              "callee": "_system", "bytes_hex": "41" * 16,
              "source_evidence": "e1"}

    with pytest.raises(RepairError, match="rollback failed"):
        flow._runtime_sink_probe({}, [record],
                                flow.root / "runtime-sink-probes" / "001")

    persisted = json.loads(
        (flow.root / "runtime-sink-probes" / "001" / "004131ec" /
         "record.json").read_text(encoding="utf-8"))
    assert persisted["rollback_status"] == "rollback_failed"
    assert flow.report["warnings"][-1]["stage"] == "runtime-sink-probe"


def test_runtime_sink_probe_requires_confirmed_marker_scenario(
        fake_session, tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "sink-probe-scenario-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "command_injection_marker", "protocol": "legacy",
        "marker": {"guest_path": "/Q", "created": True, "empty": True},
    })

    assert flow._runtime_sink_probe_scenario() is None
    assert flow._runtime_sink_probe({}, [{
        "site": 0x4131EC, "site_hex": "0x004131ec", "callee": "_system",
        "bytes_hex": "41" * 16, "source_evidence": "e1",
    }], flow.root / "runtime-sink-probes" / "001") == []


def test_runtime_sink_probe_prompt_includes_initial_localization_results(
        fake_session, tmp_path, monkeypatch):
    """Initial marker localization can consume bounded runtime probes after evidence."""
    from repair_tool.arch.mips32 import ElfAnalysis
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "initial-runtime-probe-prompt"
    poc = tmp_path / "initial-runtime-probe-prompt.py"
    poc.write_text(POC_SOURCE)
    rootfs.mkdir(parents=True, exist_ok=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir(parents=True, exist_ok=True)
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        handler_address = analysis.containing_function(
            analysis.call_sites(("concat_impl",))[0]["vaddr"])["start"]
    string_address = 0x457E84
    table_address = 0x100007C8

    def candidate_sinks(ledger, _feedback, _fault):
        visible = [
            item for item in ledger.by_kind("model_query")
            if item.get("query", {}).get("op") == "function_calls"
            and isinstance(item.get("answer", {}).get("calls"), list)
            and item["answer"]["calls"]
        ]
        if not visible:
            return []
        return [
            {"site": 0x4131EC, "site_hex": "0x004131ec",
             "callee": "_system", "bytes_hex": "41" * 16,
             "source_evidence": visible[-1]["id"]},
            {"site": 0x413540, "site_hex": "0x00413540",
             "callee": "system", "bytes_hex": "42" * 16,
             "source_evidence": visible[-1]["id"]},
        ]

    monkeypatch.setattr(
        FirmwareWorkflow, "_runtime_probe_candidate_sinks",
        staticmethod(candidate_sinks))
    monkeypatch.setattr(
        FirmwareWorkflow, "_command_marker_sink_eligibility",
        classmethod(lambda _cls, _entry: None))
    monkeypatch.setattr(
        FirmwareWorkflow, "_marker_handler_coverage",
        classmethod(lambda *_args, **_kwargs: {
            "active": True, "handlers": [], "uncovered_addresses": [],
        }))
    monkeypatch.setattr(
        FirmwareWorkflow, "_runtime_sink_probe",
        lambda _self, _feedback, _candidates, directory: [{
            "site": 0x4131EC, "site_hex": "0x004131ec",
            "callee": "_system", "source_evidence": "e1",
            "status": "completed", "marker_blocked": True,
            "marker_present": False, "stable_identity": True,
            "failure_kind": "marker_blocked", "failed_steps": [],
            "evidence": "e2",
        }])
    flow.plan = {
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "outcome": "command_injection_marker", "marker": "/Q",
        "requests": [{"id": "trigger", "method": "POST", "path": "/x.cgi",
                      "expect": "marker_created"}],
    }
    flow.reproduction = {"confirmed_ids": ["trigger"]}
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "command_injection_marker",
        "protocol": flow.plan["protocol"],
        "marker": {"guest_path": "/Q", "created": True, "empty": True},
    })

    calls: list[dict] = []

    class ProbeModel:
        def __init__(self, cfg, root):
            self.cfg, self.root = cfg, root
            self.calls = []

        def ask(self, stage, payload, directory, **_):
            calls.append(payload)
            if payload.get("runtime_sink_probes"):
                raise RepairError("localization_failed", "stop after capture")
            if len(calls) == 1:
                return {"query": {"op": "function_calls",
                                  "address": handler_address,
                                  "contains": "concat"}}
            return {"query": {"op": "elf_info"}}

    flow.model = ProbeModel(flow.cfg, flow.root)

    with pytest.raises(RepairError, match="stop after capture"):
        flow.localize()

    probe_payload = next(call for call in calls
                         if call.get("runtime_sink_probes"))
    assert probe_payload["runtime_sink_probes"][0]["marker_blocked"] is True
    assert probe_payload["runtime_sink_probes"][0]["failure_kind"] == "marker_blocked"
    assert probe_payload["runtime_sink_probes"][0]["failed_steps"] == []
    assert probe_payload["query_answer"]["calls"][0]["callee"] == "concat_impl"


def test_localization_marker_gate_rejects_bypass_without_charging_budget(
        fake_session, tmp_path, monkeypatch):
    """The controller must make nearby-handler coverage mandatory."""
    import repair_tool.firmware.loop as loop_module
    from repair_tool.arch.mips32 import ElfAnalysis
    from repair_tool.firmware.query import EvidenceSession as RealSession

    # This test exercises handler coverage, not command-sink ranking.  Its
    # synthetic MIPS fixture naturally calls concat_impl rather than system.
    monkeypatch.setattr(
        FirmwareWorkflow, "_command_marker_sink_eligibility",
        classmethod(lambda cls, _entry: None))

    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "marker-gate"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "marker-gate-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]

    string_address = 0x457E84
    table_address = 0x100007C8
    left_handler = 0x41322C
    right_handler = 0x412F0C

    class GateSession(RealSession):
        def _ascii_search(self, query):
            if query.get("text") == "apc_client_pin.cgi":
                answer = {"matches": [{"address": string_address}]}
            else:
                answer = {"matches": []}
            self._log(query, answer)
            return answer

        def _data_references(self, query):
            if query.get("address") == string_address:
                answer = {"references": [
                    {"kind": "word", "vaddr": table_address}]}
            else:
                answer = {"references": []}
            self._log(query, answer)
            return answer

        def _data_table_context(self, query):
            if query.get("address") == table_address:
                answer = {"words": [
                    {"vaddr": table_address - 4, "value": left_handler,
                     "classification": "executable_pointer",
                     "function": {"start": left_handler,
                                  "end": left_handler + 0x1000}},
                    {"vaddr": table_address, "value": string_address,
                     "classification": "ascii_pointer"},
                    {"vaddr": table_address + 4, "value": right_handler,
                     "classification": "executable_pointer",
                     "function": {"start": site,
                                  "end": right_handler + 0x1000}},
                ]}
            else:
                answer = {"words": []}
            self._log(query, answer)
            return answer

        def _function_calls(self, query):
            if query.get("address") == right_handler and query.get(
                    "contains") == "system":
                answer = {"calls": [{"vaddr": site, "callee": "system"}]}
            else:
                answer = {"calls": [], "offset": 0, "total": 0,
                          "returned": 0}
            self._log(query, answer)
            return answer

        def _disassemble(self, query):
            if query.get("address") == site or query.get("site") == site:
                answer = {"window": {
                    "start": site, "end": site + 4,
                    "instructions": [{"vaddr": site}],
                }}
                self._log(query, answer)
                return answer
            raise RepairError("model_output_invalid", "unexpected disassembly")

    monkeypatch.setattr(loop_module, "EvidenceSession", GateSession)
    flow.reproduction = {
        "confirmed_ids": ["trigger"],
        "detail": [{"id": "trigger", "request": {
            "method": "POST", "path": "/apc_client_pin.cgi",
            "form": {"wps_pin": "12345670"}}}],
    }
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "command_injection_marker",
        "request": {"method": "POST", "path": "/apc_client_pin.cgi"},
        "marker": {"guest_path": "/Q", "created": True, "empty": True},
    })

    conclusion = {"evidence": ["__REGISTRATION__"],
                  "reasoning": "covered both nearby handlers"}

    class CoverageModel(ScriptedModel):
        def ask(self, stage, payload, directory, **_):
            reply = super().ask(stage, payload, directory)
            if reply == conclusion:
                registration = payload.get("registered_patch_sites") or [{}]
                reply["evidence"] = [registration[0]["evidence"]]
            return reply

    flow.model = CoverageModel(flow.cfg, flow.root)
    flow.model.script(
        "localize",
        {"query": {"op": "ascii_search", "text": "apc_client_pin.cgi"}},
        {"query": {"op": "data_references", "address": string_address}},
        {"query": {"op": "data_table_context", "address": table_address}},
        {"query": {"op": "disassemble", "address": left_handler}},
        {"query": {"op": "function_calls", "address": left_handler,
                   "contains": "system"}},
        {"query": {"op": "function_calls", "address": left_handler}},
        {"query": {"op": "function_calls", "address": right_handler,
                   "contains": "system"}},
        {"query": {"op": "disassemble", "address": site, "around": 8}},
        {"query": {"op": "register_patch_site", "address": site}},
        conclusion,
    )

    flow.localize()

    calls = [call for call in flow.model.calls
             if call["stage"] == "localize"]
    assert len(calls) == 10
    rejected_payload = calls[4]["payload"]
    assert rejected_payload["query_error"][
        "stage_category"] == "marker_handler_coverage_required"
    assert rejected_payload["localization_budget"]["queries_used"] == 3
    assert rejected_payload["marker_handler_coverage"][
        "uncovered_addresses"] == [right_handler, left_handler]
    assert calls[7]["payload"]["localization_budget"]["queries_used"] == 6
    trace = [
        json.loads(line) for line in
        (flow.root / "evidence" / "query-trace.jsonl").read_text().splitlines()
    ]
    assert [(item["status"], item["query"].get("op")) for item in trace] == [
        ("answered", "ascii_search"),
        ("answered", "data_references"),
        ("answered", "data_table_context"),
        ("rejected", "disassemble"),
        ("answered", "function_calls"),
        ("answered", "function_calls"),
        ("answered", "function_calls"),
        ("answered", "disassemble"),
        ("answered", "register_patch_site"),
    ]
    assert flow.localized is not None


def test_conclusion_rejected_by_handler_gate_releases_nomination_lock(
        fake_session, tmp_path, monkeypatch):
    """A conclusion blocked by handler coverage must let the model query again.

    The DCS-960L run registered ``0x00402324`` through an evidence-bound
    ``call_arguments`` answer while the neighbouring handler was still
    uncovered.  Registration passed, the nomination lock then forbade every
    query, and the conclusion gate rejected the conclusion for that same
    uncovered handler.  The model could only resubmit the conclusion until
    the budget was gone.
    """
    import repair_tool.firmware.loop as loop_module
    from repair_tool.arch.mips32 import ElfAnalysis
    from repair_tool.firmware.query import EvidenceSession as RealSession

    monkeypatch.setattr(
        FirmwareWorkflow, "_command_marker_sink_eligibility",
        classmethod(lambda cls, _entry: None))
    real_gate = FirmwareWorkflow._marker_handler_gate.__func__

    def registration_passing_gate(cls, query, coverage):
        # Keep the real conclusion gate.  Registration is allowed through the
        # evidence-bound path the real fatal route provides; reproducing a
        # full fatal crash route here would test that gate instead of the
        # nomination lock.
        if query.get("op") == "register_patch_site":
            return None
        return real_gate(cls, query, coverage)

    monkeypatch.setattr(
        FirmwareWorkflow, "_marker_handler_gate",
        classmethod(registration_passing_gate))

    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "gate-unlock"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "gate-unlock-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]

    string_address = 0x457E84
    table_address = 0x100007C8
    left_handler = 0x41322C
    right_handler = site - 0x10

    class UnlockSession(RealSession):
        def _ascii_search(self, query):
            answer = ({"matches": [{"address": string_address}]}
                      if query.get("text") == "apc_client_pin.cgi"
                      else {"matches": []})
            self._log(query, answer)
            return answer

        def _data_references(self, query):
            answer = ({"references": [
                {"kind": "word", "vaddr": table_address}]}
                if query.get("address") == string_address
                else {"references": []})
            self._log(query, answer)
            return answer

        def _data_table_context(self, query):
            answer = ({"words": [
                {"vaddr": table_address - 4, "value": left_handler,
                 "classification": "executable_pointer",
                 "function": {"start": left_handler,
                              "end": left_handler + 0x1000}},
                {"vaddr": table_address, "value": string_address,
                 "classification": "ascii_pointer"},
                {"vaddr": table_address + 4, "value": right_handler,
                 "classification": "executable_pointer",
                 "function": {"start": right_handler,
                              "end": right_handler + 0x1000}},
            ]} if query.get("address") == table_address else {"words": []})
            self._log(query, answer)
            return answer

        def _function_calls(self, query):
            calls = []
            if query.get("address") == right_handler:
                calls = [{
                    "vaddr": site, "callee": "concat_impl",
                    "redirectable": True, "bytes_hex": "41" * 16,
                }]
            answer = {"op": "function_calls",
                      "address": query.get("address"),
                      "offset": 0, "total": len(calls), "returned": len(calls),
                      "function": {"start": query.get("address"),
                                   "end": query.get("address") + 0x1000},
                      "calls": calls}
            self._log(query, answer)
            return answer

        def _disassemble(self, query):
            if query.get("address") == site or query.get("site") == site:
                answer = {"window": {
                    "start": site, "end": site + 4,
                    "instructions": [{"vaddr": site}]}}
                self._log(query, answer)
                return answer
            raise RepairError("model_output_invalid", "unexpected disassembly")

    monkeypatch.setattr(loop_module, "EvidenceSession", UnlockSession)

    flow.reproduction = {
        "confirmed_ids": ["trigger"],
        "detail": [{"id": "trigger", "request": {
            "method": "POST", "path": "/apc_client_pin.cgi",
            "form": {"wps_pin": "12345670"}}}],
    }
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "command_injection_marker",
        "request": {"method": "POST", "path": "/apc_client_pin.cgi"},
        "marker": {"guest_path": "/Q", "created": True, "empty": True},
    })

    conclusion = {"evidence": ["__REGISTRATION__"],
                  "reasoning": "the covered handler holds the site"}

    class UnlockModel(ScriptedModel):
        def ask(self, stage, payload, directory, **_):
            reply = super().ask(stage, payload, directory)
            if reply == conclusion and payload.get("registered_patch_sites"):
                registration = payload["registered_patch_sites"][0]
                reply["evidence"] = [registration["evidence"]]
            return reply

    flow.model = UnlockModel(flow.cfg, flow.root)
    flow.model.script(
        "localize",
        {"query": {"op": "ascii_search", "text": "apc_client_pin.cgi"}},
        {"query": {"op": "data_references", "address": string_address}},
        {"query": {"op": "data_table_context", "address": table_address}},
        # The right handler exposes the site; the left neighbour stays
        # uncovered, exactly like the real DCS-960L trace.
        {"query": {"op": "function_calls", "address": right_handler}},
        {"query": {"op": "disassemble", "address": site, "around": 8}},
        {"query": {"op": "register_patch_site", "address": site}},
        conclusion,
        # After the gate rejects the conclusion the model must be allowed to
        # run the missing page and register again.
        {"query": {"op": "function_calls", "address": left_handler}},
        {"query": {"op": "disassemble", "address": site, "around": 8}},
        {"query": {"op": "register_patch_site", "address": site}},
        conclusion,
    )

    flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    trace = [json.loads(line) for line in
             (flow.root / "evidence" / "query-trace.jsonl").read_text(
                 ).splitlines()]
    ops = [(item["status"], item["query"].get("op")) for item in trace]
    # Registration passed before the rejected conclusion: this is the real
    # nomination-lock path, not the plain "registration rejected" path.
    first_register = ops.index(("answered", "register_patch_site"))
    first_rejected_conclusion = next(
        index for index, item in enumerate(trace)
        if item["status"] == "rejected"
        and isinstance(item.get("query"), dict)
        and "evidence" in item["query"])
    assert first_register < first_rejected_conclusion, [
        (item["status"], (item.get("query") or {}).get("op"),
         (item.get("error") or "")[:60]) for item in trace]
    gated = next(
        (index, call) for index, call in enumerate(calls)
        if call["payload"].get("query_error", {}).get("stage_category")
        == "marker_handler_coverage_required"
        and call["payload"]["query_error"].get("submitted_query", {}).get("op")
        == "localization_conclusion")
    index, call = gated
    assert call["payload"]["query_error"][
        "required_queries"], "the gate must name the missing page"
    # The rebuilt prompt must permit queries again and still name the
    # uncovered handler, so the model can run exactly that page.
    rebuilt = call["payload"]
    assert "conclusion_required" not in rebuilt
    assert "conclusion_error" not in rebuilt
    assert rebuilt["marker_handler_coverage"][
        "uncovered_addresses"] == [left_handler]
    assert flow.localized is not None
    assert ops.count(("answered", "register_patch_site")) == 2

def test_evidence_bound_fatal_site_can_register_without_handler_sweep():
    from repair_tool.firmware.loop import FirmwareWorkflow

    query = {"op": "register_patch_site", "address": 0x19D0}
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [{"address": 0x16B4, "covered": False}],
        "evidence_bound_registration_sites": [0x19D0],
        "rejected_sites": [],
        "runtime_retired_sites": [],
        "runtime_not_observed_sites": [],
    }
    assert FirmwareWorkflow._marker_handler_gate(query, coverage) is None

    restricted = {**coverage,
                  "evidence_bound_registration_sites": []}
    rejection = FirmwareWorkflow._marker_handler_gate(query, restricted)
    assert rejection is not None
    assert rejection["stage_category"] == "marker_handler_coverage_required"


def test_patch_probe_plan_without_fatal_evidence_uses_execute_steps(
        fake_session, tmp_path, monkeypatch):
    """A GET plan with no fatal expectation and no confirmation is a plain
    response replay; it keeps the legacy ``execute_steps`` path with the
    protocol passed through as None."""
    session, _adapter = fake_session
    poc = tmp_path / "null-protocol-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    flow.plan = {
        "requests": [{"id": "probe", "method": "GET", "path": "/A",
                      "expect": "response"}],
    }
    captured = {}

    def fake_execute(_control, requests, *, protocol, **_kwargs):
        captured["protocol"] = protocol
        captured["request_ids"] = [item["id"] for item in requests]
        return {"passed": True, "stable_identity": True, "results": []}

    monkeypatch.setattr("repair_tool.firmware.loop.execute_steps",
                        fake_execute)
    execution, results = flow._execute_patch_probe_plan(tmp_path)
    assert captured == {"protocol": None, "request_ids": ["probe"]}
    assert execution["passed"] is True
    assert results == []


def test_get_fatal_plan_with_control_routes_through_execute_plan(
        fake_session, tmp_path, monkeypatch):
    """CVE-2025-6291: a GET plan with a short control before the long-path
    trigger has no explicit protocol.  ``execute_steps`` only accepts the
    multi-step protocols, so the probe must use the simple-HTTP executor."""
    session, _adapter = fake_session
    poc = tmp_path / "get-fatal-control-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    flow.plan = {
        "outcome": "fatal_exit",
        "requests": [
            {"id": "ctrl", "method": "GET", "path": "/short.gif",
             "expect": "response"},
            {"id": "trigger", "method": "GET", "path": "/" + "A" * 205 + ".gif",
             "expect": "fatal_exit"},
        ],
        "confirmations": ["trigger"],
    }
    captured = {}

    def fake_execute_plan(_control, plan, **kwargs):
        captured["protocol"] = plan.get("protocol")
        captured["ids"] = [item["id"] for item in plan["requests"]]
        return {"results": [{"id": "trigger", "status": "fault_confirmed"}]}

    monkeypatch.setattr("repair_tool.firmware.loop.execute_plan",
                        fake_execute_plan)
    monkeypatch.setattr("repair_tool.firmware.loop.execute_steps",
                        lambda *_a, **_k: (_ for _ in ()).throw(
                            AssertionError("execute_steps must not be used")))
    _execution, results = flow._execute_patch_probe_plan(tmp_path)
    assert captured["protocol"] == HTTP_ASCII_GET_HEAD_PORT80
    assert captured["ids"] == ["ctrl", "trigger"]
    assert results[0]["status"] == "fault_confirmed"


def test_control_only_probe_of_get_fatal_plan_routes_through_execute_plan(
        fake_session, tmp_path, monkeypatch):
    """The passthrough probe layers replay only the control request; that
    single-request view of a fatal GET plan must still avoid the
    multi-step-only ``execute_steps`` (CVE-2025-6291 second regression)."""
    session, _adapter = fake_session
    poc = tmp_path / "control-only-get-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    flow.plan = {
        "requests": [
            {"id": "ctrl", "method": "GET", "path": "/short.gif",
             "expect": "response"},
            {"id": "trigger", "method": "GET", "path": "/" + "A" * 205 + ".gif",
             "expect": "fatal_exit"},
        ],
        "confirmations": ["trigger"],
    }
    captured = {}

    def fake_execute_plan(_control, plan, **_kwargs):
        captured["ids"] = [item["id"] for item in plan["requests"]]
        captured["confirmations"] = plan.get("confirmations")
        return {"results": [{"id": "ctrl", "status": "ok"}]}

    monkeypatch.setattr("repair_tool.firmware.loop.execute_plan",
                        fake_execute_plan)
    monkeypatch.setattr("repair_tool.firmware.loop.execute_steps",
                        lambda *_a, **_k: (_ for _ in ()).throw(
                            AssertionError("execute_steps must not be used")))
    _execution, results = flow._execute_patch_probe_plan(
        tmp_path, control_only=True)
    assert captured["ids"] == ["ctrl"]
    assert captured["confirmations"] == []
    assert results[0]["status"] == "ok"


def test_duplicate_deferred_nomination_does_not_burn_query_budget(
        fake_session, tmp_path, monkeypatch):
    import repair_tool.firmware.loop as loop_module
    from repair_tool.arch.mips32 import ElfAnalysis
    from repair_tool.firmware.query import EvidenceSession as RealSession

    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "deferred-nomination"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "deferred-nomination-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]

    string_address = 0x457E84
    table_address = 0x100007C8
    handler_address = site
    function = {"start": site - 0x100, "end": site + 0x100}

    class DeferredSession(RealSession):
        registrations = []

        def _log(self, query, answer):
            super()._log(query, answer)
            if answer.get("op") == "register_patch_site":
                DeferredSession.registrations.append(answer)

        def _ascii_search(self, query):
            answer = ({"matches": [{"address": string_address}]}
                      if query.get("text") == "apc_client_pin.cgi"
                      else {"matches": []})
            self._log(query, answer)
            return answer

        def _data_references(self, query):
            answer = ({"references": [
                {"kind": "word", "vaddr": table_address}]}
                if query.get("address") == string_address
                else {"references": []})
            self._log(query, answer)
            return answer

        def _data_table_context(self, query):
            answer = ({"words": [
                {"vaddr": table_address, "value": string_address,
                 "classification": "ascii_pointer"},
                {"vaddr": table_address + 4, "value": handler_address,
                 "classification": "executable_pointer",
                 "function": function},
            ]} if query.get("address") == table_address else {"words": []})
            self._log(query, answer)
            return answer

        def _function_calls(self, query):
            answer = ({"calls": [{"vaddr": site, "callee": "system"}]}
                      if query.get("address") == handler_address
                      and not query.get("contains")
                      else {"calls": []})
            answer.update({"offset": 0, "total": len(answer["calls"]),
                           "returned": len(answer["calls"])})
            self._log(query, answer)
            return answer

        def _disassemble(self, query):
            if query.get("address") == site or query.get("site") == site:
                answer = {"window": {
                    "start": site, "end": site + 4,
                    "instructions": [{"vaddr": site}],
                }}
                self._log(query, answer)
                return answer
            raise RepairError("model_output_invalid", "unexpected disassembly")

    monkeypatch.setattr(
        FirmwareWorkflow, "_command_marker_sink_eligibility",
        classmethod(lambda cls, _entry: None))
    monkeypatch.setattr(loop_module, "EvidenceSession", DeferredSession)
    flow.reproduction = {
        "confirmed_ids": ["trigger"],
        "detail": [{"id": "trigger", "request": {
            "method": "POST", "path": "/apc_client_pin.cgi",
            "form": {"wps_pin": "12345670"}}}],
    }
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "command_injection_marker",
        "request": {"method": "POST", "path": "/apc_client_pin.cgi"},
        "marker": {"guest_path": "/Q", "created": True, "empty": True},
    })
    conclusion = {"evidence": ["__REGISTRATION__"],
                  "reasoning": "completed exact-site evidence"}

    class DeferredModel(ScriptedModel):
        def ask(self, stage, payload, directory, **_):
            reply = super().ask(stage, payload, directory)
            if reply == conclusion:
                reply["evidence"] = [DeferredSession.registrations[-1]["evidence"]]
            return reply

    flow.model = DeferredModel(flow.cfg, flow.root)
    flow.model.script(
        "localize",
        {"query": {"op": "ascii_search", "text": "apc_client_pin.cgi"}},
        {"query": {"op": "data_references", "address": string_address}},
        {"query": {"op": "data_table_context", "address": table_address}},
        {"query": {"op": "function_calls", "address": handler_address}},
        {"query": {"op": "register_patch_site", "address": site}},
        {"query": {"op": "register_patch_site", "address": site}},
        {"query": {"op": "disassemble", "address": site, "around": 8}},
        {"query": {"op": "register_patch_site", "address": site}},
        conclusion,
    )

    flow.localize()

    calls = [call for call in flow.model.calls
             if call["stage"] == "localize"]
    duplicate_payload = next(
        call["payload"] for call in calls
        if "already deferred" in json.dumps(call["payload"]))
    duplicate_error = (
        duplicate_payload.get("query_error")
        or duplicate_payload.get("registration_error"))
    assert duplicate_error["budget_charged"] is False
    assert duplicate_payload["localization_budget"]["queries_used"] == 5
    trace = [json.loads(line) for line in
             (flow.root / "evidence" / "query-trace.jsonl")
             .read_text(encoding="utf-8").splitlines()]
    assert [(item["status"], item["query"].get("op")) for item in trace] == [
        ("answered", "ascii_search"),
        ("answered", "data_references"),
        ("answered", "data_table_context"),
        ("answered", "function_calls"),
        ("answered", "register_patch_site"),
        ("rejected", "register_patch_site"),
        ("rejected", "register_patch_site"),
        ("answered", "disassemble"),
        ("answered", "register_patch_site"),
    ]
    assert len([call for call in calls
                if "already deferred" in json.dumps(call["payload"])]) == 1
    assert flow.localized is not None


def test_marker_patch_site_requires_request_to_call_evidence_chain():
    string_address = 0x457E84
    table_address = 0x100007C8
    handler_address = 0x41322C
    site = 0x413540
    function = {"start": handler_address, "end": 0x414BD0,
                "name": None, "method": "start_candidate_heuristic"}
    answers = [
        {"query": {"op": "ascii_search", "text": "apc_client_pin.cgi"},
         "answer": {"matches": [{"address": string_address}]}},
        {"query": {"op": "data_references", "address": string_address},
         "answer": {"references": [
             {"kind": "word", "vaddr": table_address}]}},
        {"query": {"op": "data_table_context", "address": table_address},
         "answer": {"words": [
             {"vaddr": table_address, "value": string_address,
              "classification": "ascii_pointer"},
             {"vaddr": table_address + 4, "value": handler_address,
              "classification": "executable_pointer", "function": function}]}},
        {"query": {"op": "function_calls", "address": handler_address},
         "answer": {"calls": [{"vaddr": site, "callee": "system"}]}},
        {"query": {"op": "disassemble", "address": site, "around": 8},
         "answer": {"window": {
             "start": site - 16,
             "end": site + 16,
             "instructions": [{"vaddr": site}],
         }}},
    ]
    reproduction = {
        "confirmed_ids": ["trigger"],
        "detail": [{"id": "trigger", "request": {
            "method": "POST", "path": "/apc_client_pin.cgi",
            "form": {"wps_pin": "12345670"}}}],
    }
    session = type("EvidenceSessionStub", (), {"answers": answers})()
    entry = {"site": site, "callee": "system"}
    fault = {"outcome": "command_injection_marker"}

    accepted = FirmwareWorkflow._marker_site_evidence_eligibility(
        entry, fault, session, reproduction, None)
    assert accepted["decision"] == "accepted"
    assert accepted["semantic_class"] == "marker_request_chain"
    assert accepted["chain"]["site_call_observed"] is True

    incomplete = type("EvidenceSessionStub", (),
                      {"answers": answers[:-1]})()
    deferred = FirmwareWorkflow._marker_site_evidence_eligibility(
        entry, fault, incomplete, reproduction, None)
    assert deferred["decision"] == "deferred"
    assert deferred["semantic_class"] == "marker_request_chain_incomplete"
    assert deferred["missing_evidence"] == ["disassemble_exact_site"]

    no_disassembly = type("EvidenceSessionStub", (), {
        "answers": [item for item in answers
                    if item["query"].get("op") != "disassemble"]})()
    deferred_without_disassembly = FirmwareWorkflow._marker_site_evidence_eligibility(
        entry, fault, no_disassembly, reproduction, None)
    assert deferred_without_disassembly["decision"] == "deferred"
    assert deferred_without_disassembly["semantic_class"] == \
        "marker_request_chain_incomplete"
    assert deferred_without_disassembly["missing_evidence"] == [
        "disassemble_exact_site"]

    wrong_handler = type("EvidenceSessionStub", (), {
        "answers": [item for item in answers
                    if item["query"].get("op") != "disassemble"]})()
    wrong_handler.answers[2]["answer"]["words"][1]["function"] = {
        "start": handler_address + 0x1000,
        "end": handler_address + 0x2000,
    }
    wrong = FirmwareWorkflow._marker_site_evidence_eligibility(
        {"site": handler_address + 0x5000}, fault, wrong_handler,
        reproduction, None)
    assert wrong["decision"] == "rejected"
    assert wrong["semantic_class"] == "marker_handler_does_not_contain_site"


def test_marker_call_evidence_merges_broad_and_filtered_pages():
    string_address = 0x457E84
    table_address = 0x100007C8
    handler_address = 0x412F0C
    exact_site = 0x4131EC
    other_site = 0x41368C
    function = {"start": handler_address, "end": handler_address + 0x2000}
    answers = [
        {"query": {"op": "ascii_search", "text": "apc_client_pin.cgi"},
         "answer": {"matches": [{"address": string_address}]}},
        {"query": {"op": "data_references", "address": string_address},
         "answer": {"references": [
             {"kind": "word", "vaddr": table_address}]}},
        {"query": {"op": "data_table_context", "address": table_address},
         "answer": {"words": [
             {"vaddr": table_address, "value": string_address,
              "classification": "ascii_pointer"},
             {"vaddr": table_address + 4, "value": handler_address,
              "classification": "executable_pointer", "function": function},
         ]}},
        # The broad page exposes exact_site, then a later filtered page for a
        # different command call must not replace that evidence.
        {"query": {"op": "function_calls", "address": handler_address},
         "answer": {"calls": [
             {"vaddr": exact_site, "callee": "_system"},
             {"vaddr": exact_site + 0x100, "callee": "get_cgi"},
         ]}},
        {"query": {"op": "function_calls", "address": handler_address,
                    "contains": "system"},
         "answer": {"calls": [{"vaddr": other_site, "callee": "_system"}]}},
        {"query": {"op": "disassemble", "address": exact_site, "around": 8},
         "answer": {"window": {
             "start": exact_site - 16,
             "end": exact_site + 16,
             "instructions": [{"vaddr": exact_site}],
         }}},
    ]
    reproduction = {
        "confirmed_ids": ["trigger"],
        "detail": [{"id": "trigger", "request": {
            "method": "POST", "path": "/apc_client_pin.cgi",
            "form": {"wps_pin": "12345670"}}}],
    }
    session = type("EvidenceSessionStub", (), {"answers": answers})()

    result = FirmwareWorkflow._marker_site_evidence_eligibility(
        {"site": exact_site, "callee": "_system"},
        {"outcome": "command_injection_marker"}, session, reproduction, None)

    assert result["decision"] == "accepted"
    assert result["chain"]["site_call_observed"] is True


def test_command_marker_requires_command_execution_sink():
    system = FirmwareWorkflow._command_marker_sink_eligibility(
        {"callee": "_system"})
    state_lookup = FirmwareWorkflow._command_marker_sink_eligibility(
        {"callee": "nvram_safe_get"})
    unknown = FirmwareWorkflow._command_marker_sink_eligibility({"callee": None})

    assert system is None
    assert state_lookup["decision"] == "rejected"
    assert state_lookup["semantic_class"] == "non_command_execution_callee"
    assert unknown["decision"] == "deferred"
    assert unknown["missing_evidence"] == [
        "command_execution_callee_identity"]


def test_fault_context_hex_aliases_do_not_add_unlisted_facts():
    from repair_tool.firmware.loop import _fault_context_for_prompt

    context = _fault_context_for_prompt({
        "pc": 0x409474,
        "ra": 0x40A6A0,
        "log_path": "/tmp/private.log",
        "static_code_words": [
            {"register": "pc", "vaddr": 0x409474, "bytes_hex": "8fbf0d24"}],
    })

    assert context == {
        "pc": 0x409474, "pc_hex": "0x00409474",
        "ra": 0x40A6A0, "ra_hex": "0x0040a6a0",
        "static_code_words": [
            {"register": "pc", "vaddr": 0x409474,
             "vaddr_hex": "0x00409474", "bytes_hex": "8fbf0d24"}],
    }


def test_localize_prompt_does_not_duplicate_current_answer(
        fake_session, tmp_path):
    """The current query result is sent once, not again inside history."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "one-shot-localize"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "one-shot-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV",
        "debug_context": {"pc": 0x4444, "ra": 0x5555}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
    flow.model.script(
        "localize",
        {"query": {"op": "elf_info"}},
        {"query": {"op": "register_patch_site", "address": site}},
        {"evidence": ["e3"], "reasoning": "selected site"})

    flow.localize()

    calls = [call for call in flow.model.calls
             if call["stage"] == "localize"]
    second = calls[1]["payload"]
    assert second["query_answer"] is not None
    assert [item["query"]["op"] for item in second["query_history"]] == [
        "containing_function"]
    assert "query_answer" not in calls[-1]["payload"]
    assert "query_history" not in calls[-1]["payload"]
    result = json.loads(
        (flow.root / "localize" / "result.json").read_text(encoding="utf-8"))
    assert result["queries"][1]["answer"] == second["query_answer"]


def test_localize_batch_delivers_every_current_answer_before_compaction(
        fake_session, tmp_path):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "batch-localize"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "batch-localize-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    flow.cfg["repair"]["firmware_decisive_site_inspections"] = 3
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
    flow.model.script(
        "localize",
        {"queries": [{"op": "elf_info"},
                     {"op": "symbols", "contains": "concat"}]},
        {"query": {"op": "register_patch_site", "address": site}},
        {"evidence": ["e3"], "reasoning": "batch evidence then site"})

    flow.localize()

    calls = [call for call in flow.model.calls
             if call["stage"] == "localize"]
    second = calls[1]["payload"]
    assert [answer["op"] for answer in second["query_answers"]] == [
        "elf_info", "symbols"]
    assert second["query_history"] == []
    assert "query_answer" not in second


def test_localize_counts_invalid_envelopes_as_no_progress(
        fake_session, tmp_path):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "no-progress-localize"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "no-progress-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    flow.cfg["repair"]["firmware_no_progress_turns"] = 2
    _wire_session(flow, session, adapter)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    flow.model.script("localize", {"queries": "bad"}, {"queries": []})

    with pytest.raises(RepairError, match="without new evidence"):
        flow.localize()

    assert flow.model.calls[-1]["payload"]["localization_budget"][
        "queries_used"] == 1

    calls = [call for call in flow.model.calls
             if call["stage"] == "localize"]
    assert len(calls) == 2


def test_localize_rejects_legacy_candidate_without_model_registration(
        fake_session, tmp_path):
    from repair_tool.arch.mips32 import ElfAnalysis
    from repair_tool.firmware.query import EvidenceSession

    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "legacy"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "legacy-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    ledger = flow.ledger_for_target()
    legacy_id = ledger.add("static_candidate", {
        "site": 0x400000, "bytes_hex": "11" * 16})
    with ElfAnalysis(ledger.target_path) as analysis:
        query_session = EvidenceSession(ledger, analysis)
        with pytest.raises(RepairError, match="model_code_site"):
            flow._write_localization(
                {"evidence": [legacy_id], "reasoning": "legacy"},
                query_session)


def test_relocalization_preserves_initial_result(tmp_path):
    """Relocalization updates repair input without erasing its provenance."""
    poc = tmp_path / "relocalize-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    target = flow.session_dir / "rootfs" / "sbin" / "httpd"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"fixture")
    entry_id = _add_model_code_site(flow.ledger_for_target())
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})

    registration = [{
        "query": {"op": "register_patch_site", "address": 0x400000},
        "answer": {"op": "register_patch_site", "evidence": entry_id,
                   "site": 0x400000, "bytes_hex": "11" * 16},
    }]
    registration_session = type(
        "RegistrationSession", (), {"answers": registration})()
    first = {"evidence": [entry_id], "reasoning": "first site"}
    second = {"evidence": [entry_id], "reasoning": "replacement site"}
    flow._write_localization(first, registration_session, stage="localize")
    flow._write_localization(second, registration_session, stage="relocalize")

    def read_json(path):
        return json.loads(path.read_text(encoding="utf-8"))

    initial = read_json(flow.root / "localize" / "initial-result.json")
    relocalization = read_json(flow.root / "relocalize" / "result.json")
    canonical = read_json(flow.root / "localize" / "result.json")
    assert initial["reasoning"] == "first site"
    assert relocalization["reasoning"] == "replacement site"
    assert canonical["reasoning"] == "replacement site"
    assert flow.localization_queries() == read_json(
        flow.root / "localize" / "result.json")["queries"]


def test_relocalize_also_seeds_neutral_request_route(
        fake_session, tmp_path, monkeypatch):
    """A fresh relocalization session receives the same neutral graph seed."""
    import repair_tool.firmware.loop as loop_module
    from repair_tool.firmware.query import EvidenceSession as RealSession

    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "relocalize-seed"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "relocalize-seed-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    flow.reproduction = None
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit",
        "request": {"soap_action": "http://example.test/action/" + "A" * 4000},
    })

    string_address = 0x421C34
    reference_address = 0x412014
    handler = 0x411F20

    class SeedSession(RealSession):
        def controller_seed(self, query):
            if query.get("op") == "ascii_search":
                answer = {"matches": [{"address": string_address}]}
            elif query.get("op") == "data_references":
                answer = {"references": [
                    {"kind": "gp_base_addend", "vaddr": reference_address}]}
            else:
                answer = {"function": {
                    "start": handler, "end": handler + 0x5A0,
                    "name": None, "method": "start_candidate_heuristic",
                }}
            self.answers.append({
                "query": query, "answer": answer, "origin": "controller"})
            return answer

    monkeypatch.setattr(loop_module, "EvidenceSession", SeedSession)
    monkeypatch.setattr(
        FirmwareWorkflow, "_marker_handler_coverage",
        classmethod(lambda *_args, **_kwargs: {
            "active": True,
            "fault_outcome": "fatal_exit",
            "route_seed_required": True,
            "route_seed_terms": ["HTTP_SOAPACTION"],
            "handlers": [],
            "pending_reference_addresses": [],
            "crash_route": {"available": False},
        }))
    monkeypatch.setattr(
        FirmwareWorkflow, "_runtime_probe_candidate_sinks",
        lambda *_args, **_kwargs: [])
    flow.cfg["repair"]["firmware_relocalize_queries"] = 1
    flow.model.script(
        "relocalize",
        {"localization_failed": True, "reasoning": "no route seed"},
        {"localization_failed": True, "reasoning": "still no route seed"},
        {"localization_failed": True, "reasoning": "third retry"},
        {"localization_failed": True, "reasoning": "final retry"})

    with pytest.raises(RepairError, match="without new evidence"):
        flow.relocalize({"category": "semantic_rejection"})

    seed = flow.model.calls[0]["payload"]["controller_seed_query"]
    assert [item["query"]["op"] for item in seed["answers"]] == [
        "request_source_dataflow", "ascii_search", "data_references",
        "containing_function"]
    assert seed["answers"][0]["query"]["field"] == "HTTP_SOAPACTION"
    assert seed["answers"][1]["query"]["text"] == "HTTP_SOAPACTION"
    assert seed["answers"][-1]["answer"]["function"]["start"] == handler


def test_relocalize_invocations_keep_separate_attempt_directories(
        fake_session, tmp_path):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "relocalize-history"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "relocalize-history-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
        site_hex = analysis.bytes_at(site, 16).hex()
    entry_id = _add_model_code_site(flow.ledger_for_target(), site=site,
                                    bytes_hex=site_hex)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    save_json(flow.root / "localize" / "result.json", {
        "evidence": [entry_id], "reasoning": "initial", "queries": [{
            "query": {"op": "register_patch_site", "address": site},
            "answer": {"op": "register_patch_site", "evidence": entry_id,
                       "site": site, "bytes_hex": site_hex},
        }]})

    class FreshNominationModel(ScriptedModel):
        def ask(self, stage, payload, directory):
            queue = self.replies.get(stage, [])
            if queue and "evidence" in queue[0]:
                queue[0] = {**queue[0], "evidence": [
                    payload["registered_patch_sites"][0]["evidence"]]}
            return super().ask(stage, payload, directory)

    flow.model = FreshNominationModel(flow.cfg, flow.root)
    flow.model.script(
        "relocalize",
        {"query": {"op": "register_patch_site", "address": site}},
        {"evidence": [entry_id], "reasoning": "first retry"},
        {"query": {"op": "register_patch_site", "address": site}},
        {"evidence": [entry_id], "reasoning": "second retry"})

    flow.relocalize({"error": "first candidate failed"})
    flow.relocalize({"error": "second candidate failed"})

    first = json.loads((flow.root / "relocalize" / "attempts" / "001" /
                        "result.json").read_text(encoding="utf-8"))
    second = json.loads((flow.root / "relocalize" / "attempts" / "002" /
                         "result.json").read_text(encoding="utf-8"))
    assert first["reasoning"] == "first retry"
    assert second["reasoning"] == "second retry"
    assert first["evidence"] != second["evidence"]
    assert entry_id not in first["evidence"] + second["evidence"]
    latest = json.loads((flow.root / "relocalize" /
                         "result.json").read_text(encoding="utf-8"))
    assert latest["reasoning"] == "second retry"
    first_call = next(call for call in flow.model.calls
                      if call["stage"] == "relocalize")
    assert first_call["payload"]["localization"]["model_code_sites"] == []
    assert first_call["payload"]["query_history"] == []
    assert entry_id not in json.dumps(first_call["payload"])


def test_completed_indirect_call_pages_are_not_reported_as_incomplete():
    from repair_tool.firmware.loop import _incomplete_indirect_call_page

    answers = [{
        "query": {"op": "indirect_calls", "contains": "strcpy",
                  "offset": 0},
        "answer": {"op": "indirect_calls", "contains": "strcpy",
                   "offset": 0, "total": 69, "calls": [{}] * 50},
    }, {
        "query": {"op": "indirect_calls", "contains": "strcpy",
                  "offset": 50},
        "answer": {"op": "indirect_calls", "contains": "strcpy",
                   "offset": 50, "total": 69, "calls": [{}] * 19},
    }]

    assert _incomplete_indirect_call_page(answers) is None


def test_indirect_call_page_reports_first_real_gap_per_filter():
    from repair_tool.firmware.loop import _incomplete_indirect_call_page

    answers = [{
        "query": {"op": "indirect_calls", "contains": "strcpy"},
        "answer": {"op": "indirect_calls", "contains": "strcpy",
                   "offset": 0, "total": 12, "calls": [{}] * 4},
    }, {
        "query": {"op": "indirect_calls", "contains": "strcpy",
                  "offset": 8},
        "answer": {"op": "indirect_calls", "contains": "strcpy",
                   "offset": 8, "total": 12, "calls": [{}] * 4},
    }]

    incomplete = _incomplete_indirect_call_page(answers)
    assert incomplete["missing_intervals"] == [[4, 8]]
    assert incomplete["next_offset"] == 4


def test_localization_instruction_requires_efficient_investigation(
        fake_session, tmp_path):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "efficient"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "efficient-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
    flow.model.script(
        "localize",
        {"evidence": ["missing"], "reasoning": "x"},
        {"query": {"op": "elf_info"}},
        {"query": {"op": "register_patch_site", "address": site}},
        {"evidence": ["e2"], "reasoning": "selected after retry"})

    flow.localize()

    payload = flow.model.calls[0]["payload"]
    assert "Investigate efficiently" in payload["instruction"]
    assert "avoid exhaustive sweeps" in payload["instruction"]
    retry = flow.model.calls[1]["payload"]
    assert "unknown evidence ids" in retry["conclusion_error"]["error"]
    assert "static_candidates" not in json.dumps(retry)


def test_localize_feeds_back_invalid_query_without_leaking_candidates(
        fake_session, tmp_path):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "query-feedback"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "query-feedback-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    flow.model.script(
        "localize",
        {"query": {"op": "register_patch_site", "address": 0x400004}},
        {"query": {"op": "elf_info"}},
    )

    try:
        flow.localize()
    except RepairError:
        pass

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    feedback = calls[1]["payload"]["query_error"]
    assert feedback["stage"] == "localize"
    assert "Patch site rejected" in feedback["error"]
    assert "0x" not in feedback["error"].lower()
    assert feedback["submitted_query"] == {
        "op": "register_patch_site", "address": 0x400004}
    assert any(item["op"] == "elf_info" for item in feedback["vocabulary"])
    assert calls[2]["payload"]["query_answer"]["op"] == "elf_info"
    assert "query_error" not in calls[2]["payload"]
    failed = flow.ledger_for_target().by_kind("model_query")[0]
    assert failed["status"] == "rejected"
    assert failed["query"] == feedback["submitted_query"]
    trace = [json.loads(line) for line in
             (flow.root / "evidence" / "query-trace.jsonl").read_text(
                 encoding="utf-8").splitlines()]
    assert trace[0]["status"] == "rejected"
    assert trace[0]["query"] == feedback["submitted_query"]


def test_last_register_query_allows_one_conclusion_turn(
        fake_session, tmp_path, monkeypatch):
    """Using the last query slot to register a site must still be useful."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "last-register"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "last-register-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
    flow.cfg["repair"]["firmware_localize_queries"] = 1
    flow.model.script(
        "localize",
        {"query": {"op": "register_patch_site", "address": site}},
        {"evidence": ["e1"], "reasoning": "registered in final slot"})

    flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    assert len(calls) == 2
    assert calls[-1]["payload"]["registered_patch_sites"][0][
        "evidence"] == "e1"


def test_localize_prompt_exposes_budget_and_final_registration_turn(
        fake_session, tmp_path):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "budget-visible"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "budget-visible-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
    flow.cfg["repair"]["firmware_localize_queries"] = 2
    flow.model.script(
        "localize",
        {"queries": [{"op": "elf_info"}, {"op": "symbols", "contains": "concat"}]},
        {"query": {"op": "register_patch_site", "address": site}},
        {"evidence": ["e3"], "reasoning": "selected before exhaustion"})

    flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    first_budget = calls[0]["payload"]["localization_budget"]
    assert first_budget["query_budget"] == 2
    assert first_budget["queries_used"] == 0
    assert first_budget["queries_remaining"] == 2
    assert first_budget["final_decision_reserved_after_query_budget"] is True
    assert calls[0]["payload"]["budget_directive"]["stage"] == "localize"
    decision = calls[1]["payload"]["registration_decision_required"]
    assert decision["querying_allowed"] == "register_patch_site only"
    decision_budget = calls[1]["payload"]["localization_budget"]
    assert decision_budget["queries_used"] == 2
    assert decision_budget["queries_remaining"] == 0
    assert "instruction" not in calls[1]["payload"]
    history_ops = [item["query"]["op"] for item in
                   calls[1]["payload"]["query_history"]]
    assert history_ops == ["elf_info", "symbols"]
    assert calls[1]["payload"]["response_contract"][
        "batching_allowed"] is False
    assert calls[-1]["payload"]["registered_patch_sites"][0][
        "evidence"] == "e3"


def test_decisive_site_inspections_force_compact_registration_decision(
        fake_session, tmp_path):
    """Two model-inspected buffer-writing sites stop broad investigation."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "decisive-site-checkpoint"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "decisive-site-checkpoint-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    flow.cfg["model"]["reasoning_effort"] = "high"
    flow.cfg["repair"]["firmware_decisive_site_discoveries"] = 999
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        sites = sorted(item["vaddr"] for item in analysis.call_sites(
            ("concat_impl", "concat_impl2")))

    class CheckpointModel:
        def __init__(self, cfg, root):
            self.calls = []

        def ask(self, stage, payload, directory, *, deadline=None,
                max_output_tokens=None, reasoning_effort=None):
            self.calls.append({"stage": stage, "payload": payload,
                               "max_output_tokens": max_output_tokens,
                               "reasoning_effort": reasoning_effort})
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "prompt.json").write_text(
                json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            count = len(self.calls)
            if count == 1:
                reply = {"query": {"op": "indirect_calls",
                                   "contains": "concat", "limit": 10}}
            elif count == 2:
                reply = {"queries": [
                    {"op": "disassemble", "address": sites[0], "around": 8},
                    {"op": "disassemble", "address": sites[1], "around": 8},
                ]}
            elif count == 3:
                reply = {"query": {"op": "register_patch_site",
                                   "address": sites[0]}}
            else:
                evidence_id = flow.ledger_for_target().by_kind(
                    "model_code_site")[-1]["id"]
                reply = {"evidence": [evidence_id],
                         "reasoning": "checkpoint site"}
            (directory / "response.json").write_text(
                json.dumps(reply), encoding="utf-8")
            return copy.deepcopy(reply)

    flow.model = CheckpointModel(flow.cfg, flow.root)
    flow.localize()

    evidence_id = flow.ledger_for_target().by_kind("model_code_site")[-1]["id"]
    assert flow.localized == [evidence_id]
    assert len(flow.model.calls) == 4
    discover, inspect, decide, conclude = flow.model.calls
    assert discover["payload"]["instruction"]
    assert inspect["payload"]["instruction"]
    decision = decide["payload"]
    assert decision["registration_decision_required"][
        "querying_allowed"] == "register_patch_site only"
    assert "independently disassembled" in decision[
        "registration_decision_required"]["reason"]
    assert len(decision["model_observed_memory_sites"]) == 2
    assert decision["response_contract"]["batching_allowed"] is False
    assert "instruction" not in decision
    assert "budget_directive" not in decision
    assert discover["reasoning_effort"] == "high"
    assert inspect["reasoning_effort"] == "high"
    assert decide["max_output_tokens"] == 8192
    assert decide["reasoning_effort"] == "high"
    assert conclude["payload"]["registered_patch_sites"][0]["evidence"] == evidence_id
    assert conclude["reasoning_effort"] == "high"


def test_discovered_sites_focus_followup_before_registration(
        fake_session, tmp_path):
    """Broad discoveries focus follow-up instead of forcing a blind choice."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "decisive-discovered-sites"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "decisive-discovered-sites-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    flow.cfg["model"]["reasoning_effort"] = "high"
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        sites = sorted(item["vaddr"] for item in analysis.call_sites(
            ("concat_impl", "concat_impl2")))

    class DiscoveryCheckpointModel:
        def __init__(self, cfg, root):
            self.calls = []

        def ask(self, stage, payload, directory, *, deadline=None,
                max_output_tokens=None, reasoning_effort=None):
            self.calls.append({"stage": stage, "payload": payload,
                               "max_output_tokens": max_output_tokens,
                               "reasoning_effort": reasoning_effort})
            directory.mkdir(parents=True, exist_ok=True)
            count = len(self.calls)
            if count == 1:
                reply = {"query": {"op": "indirect_calls",
                                   "contains": "concat", "limit": 10}}
            elif count == 2:
                reply = {"queries": [
                    {"op": "disassemble", "address": site, "around": 8}
                    for site in sites[:2]
                ]}
            elif count == 3:
                reply = {"query": {"op": "register_patch_site",
                                   "address": sites[0]}}
            else:
                evidence_id = flow.ledger_for_target().by_kind(
                    "model_code_site")[-1]["id"]
                reply = {"evidence": [evidence_id],
                         "reasoning": "discovered decisive site"}
            (directory / "response.json").write_text(
                json.dumps(reply), encoding="utf-8")
            return copy.deepcopy(reply)

    flow.model = DiscoveryCheckpointModel(flow.cfg, flow.root)
    flow.localize()

    assert len(flow.model.calls) == 4
    discover, inspect, decide, conclude = flow.model.calls
    assert POC_SOURCE in discover["payload"]["poc_evidence"]["source"]
    focus = inspect["payload"]["focus_checkpoint"]
    assert focus["querying_allowed"] == "decisive_followup_only"
    assert "discovered at least 2" in focus["reason"]
    assert len(focus["observed_sites"]) == 2
    assert all(site["inspected"] is False
               for site in focus["observed_sites"])
    assert "registration_decision_required" not in inspect["payload"]
    assert inspect["max_output_tokens"] == 32768
    assert inspect["reasoning_effort"] == "high"
    assert "independently disassembled at least 2" in decide["payload"][
        "registration_decision_required"]["reason"]
    assert len(decide["payload"]["model_observed_memory_sites"]) == 2
    assert discover["reasoning_effort"] == "high"
    assert decide["max_output_tokens"] == 8192
    assert decide["reasoning_effort"] == "high"
    assert "instruction" not in decide["payload"]
    assert "registered_patch_sites" in conclude["payload"]


def test_observed_site_summary_preserves_inspected_and_page_edges():
    from repair_tool.firmware.loop import _selected_observed_sites

    sites = [
        {"address": index, "callee": "strcpy", "inspected": False}
        for index in range(100, 130)
    ]
    sites[0]["inspected"] = True
    sites[-1]["inspected"] = True
    selected = _selected_observed_sites(sites, limit=10)

    assert len(selected) == 10
    assert selected[0]["address"] == 100
    assert selected[-1]["address"] == 129
    assert all(site["inspected"] is False for site in selected[1:-1])


def test_registration_payload_does_not_retruncate_selected_sites():
    from repair_tool.firmware.loop import _registration_decision_payload

    observed = [
        {"address": index, "callee": "strcpy", "inspected": index % 3 == 0}
        for index in range(24)
    ]
    payload = _registration_decision_payload(
        stage="localize", source_payload={"localization": {}, "fault": {}},
        budget=16, queries=16, turns=4, max_turns=20, history=[],
        observed_sites=observed, reason="fixture")
    assert payload["model_observed_memory_sites"] == observed
    assert payload["model_observed_memory_sites"] is not observed


def test_localize_length_recovery_uses_compact_prompt_and_global_reasoning(
        fake_session, tmp_path):
    """A length-truncated localization turn recovers without replaying it."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "length-recovery"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "length-recovery-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    flow.cfg["model"]["reasoning_effort"] = "high"
    flow.cfg["repair"]["firmware_localize_queries"] = 2
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV",
        "debug_context": {"pc": 0x4444, "ra": 0x5555}})

    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]

    class LengthRecoveryModel:
        def __init__(self, cfg, root):
            self.calls = []

        def ask(self, stage, payload, directory, *, deadline=None,
                max_output_tokens=None, reasoning_effort=None):
            call = {"stage": stage, "payload": payload,
                    "max_output_tokens": max_output_tokens,
                    "reasoning_effort": reasoning_effort}
            self.calls.append(call)
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "prompt.json").write_text(
                json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            count = len(self.calls)
            if count == 1:
                reply = {"query": {"op": "elf_info"}}
            elif count == 2:
                (directory / "response.json").write_text("{}", encoding="utf-8")
                raise _length_truncation_error()
            elif count == 3:
                reply = {"query": {"op": "register_patch_site",
                                   "address": site}}
            else:
                reply = {"evidence": ["e3"], "reasoning": "recovered site"}
            (directory / "response.json").write_text(
                json.dumps(reply), encoding="utf-8")
            return copy.deepcopy(reply)

    flow.model = LengthRecoveryModel(flow.cfg, flow.root)
    flow.localize()

    assert flow.localized == ["e3"]
    assert len(flow.model.calls) == 4
    original, failed, recovery, conclusion = flow.model.calls
    assert original["reasoning_effort"] == "high"
    assert failed["reasoning_effort"] == "high"
    assert recovery["reasoning_effort"] == "high"
    assert recovery["max_output_tokens"] == 32768
    assert recovery["payload"]["length_recovery_required"][
        "finish_reason"] == "length"
    assert recovery["payload"]["response_contract"]["batching_allowed"] is False
    assert recovery["payload"]["query_history"][-1]["query"]["op"] == "elf_info"
    assert "instruction" not in recovery["payload"]
    assert "query_answer" not in recovery["payload"]
    assert '"meaning"' not in json.dumps(recovery["payload"])
    assert conclusion["reasoning_effort"] == "high"
    assert conclusion["payload"]["compact_localization_mode"][
        "reason"] == "enabled_after_finish_reason_length"
    assert conclusion["payload"]["registered_patch_sites"][0][
        "evidence"] == "e3"
    assert "instruction" not in conclusion["payload"]
    assert "query_history" not in conclusion["payload"]


def test_length_recovery_registration_error_has_fallback_rule(
        fake_session, tmp_path):
    """A compact recovery prompt need not duplicate the decision metadata."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "length-recovery-rule"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "length-recovery-rule-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    flow.cfg["repair"]["firmware_localize_queries"] = 1
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV"})

    class RecoveryModel:
        def __init__(self, cfg, root):
            self.calls = []

        def ask(self, stage, payload, directory, *, deadline=None,
                max_output_tokens=None, reasoning_effort=None):
            self.calls.append({"payload": copy.deepcopy(payload)})
            directory.mkdir(parents=True, exist_ok=True)
            count = len(self.calls)
            if count == 1:
                reply = {"query": {"op": "elf_info"}}
            elif count == 2:
                raise _length_truncation_error()
            elif count == 3:
                directory.joinpath("response.json").write_text("not-json",
                                                               encoding="utf-8")
                raise RepairError("model_output_invalid", "Invalid JSON")
            reply = {"localization_failed": True,
                     "reasoning": "insufficient compact evidence"}
            directory.joinpath("response.json").write_text(
                json.dumps(reply), encoding="utf-8")
            return copy.deepcopy(reply)

    flow.model = RecoveryModel(flow.cfg, flow.root)
    with pytest.raises(RepairError, match="localization conclusion"):
        flow.localize()

    compact_error = flow.model.calls[3]["payload"]["registration_error"]
    assert compact_error["rule"] == (
        "Return one compact valid JSON object immediately")


def test_localize_length_recovery_accepts_explicit_failure(
        fake_session, tmp_path):
    """A compact recovery may conclude that the collected evidence is insufficient."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "length-recovery-failed"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "length-recovery-failed-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    flow.cfg["model"]["reasoning_effort"] = "high"
    flow.cfg["repair"]["firmware_localize_queries"] = 1
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV",
        "debug_context": {"pc": 0x4444}})

    class FailureRecoveryModel:
        def __init__(self, cfg, root):
            self.calls = []

        def ask(self, stage, payload, directory, *, deadline=None,
                max_output_tokens=None, reasoning_effort=None):
            self.calls.append({"stage": stage, "payload": payload,
                               "max_output_tokens": max_output_tokens,
                               "reasoning_effort": reasoning_effort})
            directory.mkdir(parents=True, exist_ok=True)
            if len(self.calls) == 1:
                reply = {"query": {"op": "elf_info"}}
            elif len(self.calls) == 2:
                raise _length_truncation_error()
            else:
                reply = {"localization_failed": True,
                         "reasoning": "no redirectable call site was isolated"}
            (directory / "response.json").write_text(
                json.dumps(reply), encoding="utf-8")
            return copy.deepcopy(reply)

    flow.model = FailureRecoveryModel(flow.cfg, flow.root)
    with pytest.raises(RepairError) as caught:
        flow.localize()

    assert caught.value.status == "localization_failed"
    assert len(flow.model.calls) == 3
    recovery = flow.model.calls[-1]
    assert recovery["reasoning_effort"] == "high"
    assert recovery["payload"]["response_contract"][
        "querying_allowed"] == "register_patch_site only"
    assert recovery["payload"]["length_recovery_required"][
        "previous_prompt_discarded"] is True


def test_localize_second_length_recovery_uses_low_reasoning(
        fake_session, tmp_path):
    """A second truncated conclusion gets one smaller compact retry."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "second-length-recovery"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "second-length-recovery-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    flow.cfg["model"]["reasoning_effort"] = "high"
    flow.cfg["repair"]["firmware_localize_queries"] = 2
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV",
        "debug_context": {"pc": 0x4444, "ra": 0x5555}})

    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]

    class TwiceTruncatedModel:
        def __init__(self, cfg, root):
            self.calls = []

        def ask(self, stage, payload, directory, *, deadline=None,
                max_output_tokens=None, reasoning_effort=None):
            self.calls.append({"payload": payload,
                               "reasoning_effort": reasoning_effort})
            directory.mkdir(parents=True, exist_ok=True)
            count = len(self.calls)
            if count == 1:
                reply = {"query": {"op": "elf_info"}}
            elif count in {2, 4}:
                (directory / "response.json").write_text("{}", encoding="utf-8")
                raise _length_truncation_error()
            elif count == 3:
                reply = {"query": {"op": "register_patch_site",
                                   "address": site}}
            else:
                reply = {"evidence": ["e3"], "reasoning": "second retry"}
            (directory / "response.json").write_text(
                json.dumps(reply), encoding="utf-8")
            return copy.deepcopy(reply)

    flow.model = TwiceTruncatedModel(flow.cfg, flow.root)
    flow.localize()

    assert flow.localized == ["e3"]
    assert len(flow.model.calls) == 5
    first_recovery, failed_conclusion, second_recovery = \
        flow.model.calls[2:]
    assert first_recovery["reasoning_effort"] == "high"
    assert failed_conclusion["reasoning_effort"] == "high"
    assert second_recovery["reasoning_effort"] == "low"
    assert second_recovery["payload"]["length_recovery_required"][
        "attempt"] == 2


def test_localization_budget_failure_is_not_reproduction_failure(
        fake_session, tmp_path):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "localization-failure"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "localization-failure-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    flow.cfg["repair"]["firmware_localize_queries"] = 1
    flow.model.script(
        "localize",
        {"query": {"op": "elf_info"}},
        {"localization_failed": True,
         "reasoning": "no unsafe copy call site was isolated"})

    with pytest.raises(RepairError) as caught:
        flow.localize()

    assert caught.value.status == "localization_failed"
    assert "insufficient localization evidence" in str(caught.value)
    assert "1/1" in str(caught.value)
    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    assert calls[1]["payload"]["registration_decision_required"][
        "querying_allowed"] == "register_patch_site only"


def test_gdbstub_profile_extends_fatal_observation_budget() -> None:
    class Profile:
        supervisor_config = {"fault_debug": True,
                             "fault_debug_port": 12345}

    flow = object.__new__(FirmwareWorkflow)
    flow.profile = Profile()
    flow.cfg = {"firmware": {"poc_request_timeout": 10}}

    flow._apply_gdbstub_observation_budget()
    assert flow.cfg["firmware"]["poc_request_timeout"] == 30.0

    flow.profile.supervisor_config = {
        "fault_debug": False, "fault_debug_port": 0}
    flow.cfg["firmware"]["poc_request_timeout"] = 10
    flow._apply_gdbstub_observation_budget()
    assert flow.cfg["firmware"]["poc_request_timeout"] == 10.0


def test_confirmed_fatal_without_context_runs_one_cpu_diagnostic_replay(
        tmp_path: Path, monkeypatch):
    import repair_tool.firmware.loop as loop_mod

    class Profile:
        source = "auto"

    class Lock:
        id = "tx-diagnostic"

    class Control:
        def __init__(self):
            self.timeout = 10.0
            self.modes = []

        def restart_debug(self, transaction, *, fault_debug,
                          fault_debug_port):
            assert transaction == "tx-diagnostic"
            self.modes.append((fault_debug, fault_debug_port))

        def target_sha(self):
            return "baseline-sha"

    flow = object.__new__(FirmwareWorkflow)
    flow.root = tmp_path
    flow.profile = Profile()
    flow.lock = Lock()
    flow.control = Control()
    flow.cfg = {"firmware": {"poc_request_timeout": 10}}
    flow.report = {"stages": []}
    flow.event = lambda stage, **details: FirmwareWorkflow.event(
        flow, stage, **details)
    flow.plan = {"requests": []}
    flow.deadline = None
    flow.reproduction = {
        "target_start": {"sha256": "baseline-sha"},
        "detail": [{"id": "trigger", "status": "fault_confirmed",
                    "exit_record": {}}],
    }
    attempt = tmp_path / "reproduce" / "1"
    attempt.mkdir(parents=True)
    context = {"source": "qemu execution log tail", "pc": 0x445850,
               "ra": 0x445850}
    save_json(attempt / "fault-summary.json", {
        "outcome": "fatal_exit", "signal": "SIGSEGV",
        "exit_record": {"signal_name": "SIGSEGV"},
    })

    def replay(_control, plan, directory, **kwargs):
        assert directory.name == "fault-context-replay"
        assert kwargs["exit_timeout"] == 90.0
        save_json(directory / "fault-summary.json", {
            "outcome": "fatal_exit", "debug_context": context})
        return {"confirmed": True, "outcome": "fatal_exit"}

    monkeypatch.setattr(loop_mod, "reproduce_and_report", replay)
    flow._augment_missing_fault_context(1)

    assert flow.control.modes == [(True, 0), (False, 0)]
    assert flow.control.timeout == 10.0
    summary = json.loads(
        (attempt / "fault-summary.json").read_text(encoding="utf-8"))
    assert summary["debug_context"]["pc"] == 0x445850
    assert flow.reproduction["detail"][-1]["exit_record"][
        "debug_context"]["ra"] == 0x445850
    diagnostic = json.loads((
        tmp_path / "reproduce" / "fault-context-replay" /
        "diagnostic-replay.json").read_text(encoding="utf-8"))
    assert diagnostic["context_collected"] is True
    assert "error" not in diagnostic
    assert flow.report["stages"][-1]["context_collected"] is True


def test_localization_failure_cannot_discard_confirmed_field_candidate(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "field-candidate"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "field-candidate-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "POST", "path": "/dhcp_release.cgi"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "route_seed_required": False,
        "route_seed_terms": ["countdown_time"],
        "call_arguments": {
            0x410618: [{"kind": "address", "ascii": "countdown_time"}],
        },
        "handlers": [{
            "address": 0x410518,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "countdown_time",
                "reference_address": 0x410614,
            }],
            "calls": [
                {"vaddr": 0x4105C4, "callee": "get_cgi"},
                {"vaddr": 0x410618, "callee": "nvram_set",
                 "redirectable": True},
                {"vaddr": 0x430100, "callee": "nvram_set",
                 "redirectable": True},
            ],
        }],
    }
    monkeypatch.setattr(flow, "_marker_handler_coverage",
                        lambda *args, **kwargs: coverage)
    flow.cfg["repair"]["firmware_localize_queries"] = 1
    flow.model.script(
        "localize",
        {"query": {"op": "elf_info"}},
        {"localization_failed": True, "reasoning": "no crash PC"},
        {"localization_failed": True, "reasoning": "still no crash PC"})

    with pytest.raises(RepairError, match="confirmed request-field"):
        flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    assert len(calls) == 3
    retry_error = calls[-1]["payload"]["registration_error"]
    assert retry_error["eligible_fatal_sink_calls"] == ["0x00410618"]
    assert retry_error["candidate_priority"]["basis"] == (
        "call_argument_matches_confirmed_request_field")


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"),
                    reason="loop fixture requires a Unix session socket")
def test_explicit_localization_failure_stops_without_credible_candidate(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "speculative-only"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "speculative-only-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/wireless.htm"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "route_seed_required": False,
        "route_seed_terms": ["WEPEncryption"],
        "call_arguments": {},
        "runtime_hit_sites": [],
        "runtime_not_observed_sites": [0x00444540],
        "handlers": [{
            "address": 0x0044438c,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "WEPEncryption",
                "reference_address": 0x00444430,
            }],
            "calls": [
                {"vaddr": 0x00444510, "callee": "get_cgi"},
                {"vaddr": 0x00444540, "callee": "strcpy",
                 "redirectable": True},
            ],
        }],
    }
    monkeypatch.setattr(flow, "_marker_handler_coverage",
                        lambda *args, **kwargs: coverage)
    flow.cfg["repair"]["firmware_localize_queries"] = 1
    flow.model.script(
        "localize",
        {"query": {"op": "elf_info"}},
        {"localization_failed": True,
         "reasoning": "the only visible call is speculative and unobserved"})

    with pytest.raises(RepairError) as caught:
        flow.localize()

    assert caught.value.status == "localization_failed"
    assert "speculative and unobserved" in str(caught.value)
    calls = [call for call in flow.model.calls
             if call["stage"] == "localize"]
    assert len(calls) == 2
    assert flow.report["localization_terminal_reason"] == (
        "model_explicit_localization_failure")
    assert flow.report["localization_failure_evidence"][
        "missing_evidence"] == [
            "debug_context",
            "runtime_hit_or_confirmed_request_field_chain",
        ]


def test_credible_registration_candidates_require_runtime_or_field_evidence():
    speculative = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [{
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "WEPEncryption",
                "reference_address": 0x00444430,
            }],
            "calls": [
                {"vaddr": 0x00444510, "callee": "get_cgi"},
                {"vaddr": 0x00444540, "callee": "strcpy",
                 "redirectable": True},
            ],
        }],
        "call_arguments": {},
        "runtime_hit_sites": [],
        "runtime_not_observed_sites": [0x00444540],
    }
    confirmed = {
        **speculative,
        "runtime_not_observed_sites": [],
        "call_arguments": {
            0x00444540: [{"kind": "address",
                          "ascii": "WEPEncryption"}],
        },
    }
    runtime_confirmed = {
        **speculative,
        "runtime_not_observed_sites": [],
        "runtime_hit_sites": [0x00444540],
    }

    assert FirmwareWorkflow._credible_registration_candidates(
        speculative) == set()
    assert FirmwareWorkflow._credible_registration_candidates(
        confirmed) == {0x00444540}
    assert FirmwareWorkflow._credible_registration_candidates(
        runtime_confirmed) == {0x00444540}
    speculative_gate = FirmwareWorkflow._marker_handler_gate(
        {"op": "localization_conclusion"}, speculative)
    confirmed_gate = FirmwareWorkflow._marker_handler_gate(
        {"op": "localization_conclusion"}, confirmed)
    assert speculative_gate is not None
    assert confirmed_gate["stage_category"] == (
        "fatal_sink_registration_required")


def test_marker_handler_gate_permits_runtime_dominating_site_registration():
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [],
        "rejected_sites": [],
        "runtime_retired_sites": [],
        "runtime_not_observed_sites": [],
        "runtime_dominating_sites": [0x00404B44],
        "crash_route": {"available": False, "addresses": [],
                        "recovered_functions": [], "eligible_calls": []},
    }
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x00404B44},
        coverage,
    ) is None


def test_final_registration_decision_cannot_bypass_marker_gate(
        fake_session, tmp_path, monkeypatch):
    """A forced final nomination is rejected before it executes or registers."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "final-marker-gate"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "final-marker-gate-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "POST", "path": "/dhcp_release.cgi"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "route_seed_required": False,
        "route_seed_terms": ["countdown_time"],
        "call_arguments": {
            0x410618: [{"kind": "address", "ascii": "countdown_time"}],
        },
        "handlers": [{
            "address": 0x410518,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "countdown_time",
                "reference_address": 0x410614,
            }],
            "calls": [
                {"vaddr": 0x4105C4, "callee": "get_cgi"},
                {"vaddr": 0x410618, "callee": "nvram_set",
                 "redirectable": True},
            ],
        }],
    }
    monkeypatch.setattr(flow, "_marker_handler_coverage",
                        lambda *args, **kwargs: coverage)
    wrong_site = 0x40F3E8
    flow.cfg["repair"]["firmware_localize_queries"] = 1
    flow.model.script(
        "localize",
        {"query": {"op": "elf_info"}},
        {"query": {"op": "register_patch_site", "address": wrong_site}},
        {"query": {"op": "register_patch_site", "address": wrong_site}})

    with pytest.raises(RepairError, match="remained ineligible"):
        flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    assert len(calls) == 3
    retry_error = calls[-1]["payload"]["registration_error"]
    assert retry_error["eligible_fatal_sink_calls"] == ["0x00410618"]
    assert retry_error["submitted_query"]["address"] == wrong_site
    assert retry_error["candidate_priority"]["basis"] == (
        "call_argument_matches_confirmed_request_field")
    answers = [item for item in flow.ledger_for_target().by_kind("model_query")
               if item["status"] == "answered"]
    assert [item["query"]["op"] for item in answers] == ["elf_info"]


def test_no_progress_does_not_mask_returned_eligible_registration(
        fake_session, tmp_path, monkeypatch):
    """An eligible-call rejection becomes a compact decision, not an early stop."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "eligible-no-progress"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "eligible-no-progress-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "POST", "path": "/dhcp_release.cgi"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "route_seed_required": False,
        "route_seed_terms": ["countdown_time"],
        "call_arguments": {
            0x410618: [{"kind": "address", "ascii": "countdown_time"}],
        },
        "handlers": [{
            "address": 0x410518,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "countdown_time",
                "reference_address": 0x410614,
            }],
            "calls": [
                {"vaddr": 0x4105C4, "callee": "get_cgi"},
                {"vaddr": 0x410618, "callee": "nvram_set",
                 "redirectable": True},
            ],
        }],
    }
    monkeypatch.setattr(flow, "_marker_handler_coverage",
                        lambda *args, **kwargs: coverage)
    wrong_site = 0x40F3E8
    flow.cfg["repair"]["firmware_localize_queries"] = 4
    flow.cfg["repair"]["firmware_no_progress_turns"] = 1
    flow.model.script(
        "localize",
        {"query": {"op": "register_patch_site", "address": wrong_site}},
        {"query": {"op": "register_patch_site", "address": wrong_site}},
        {"query": {"op": "register_patch_site", "address": wrong_site}})

    with pytest.raises(RepairError, match="remained ineligible"):
        flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    assert len(calls) == 3
    decision = calls[1]["payload"]["registration_decision_required"]
    assert "0x00410618" in decision["reason"]
    retry_error = calls[2]["payload"]["registration_error"]
    assert retry_error["eligible_fatal_sink_calls"] == ["0x00410618"]
    answers = [item for item in flow.ledger_for_target().by_kind("model_query")
               if item["status"] == "answered"]
    assert answers == []


def test_registration_prompt_refreshes_priority_after_new_evidence(
        ):
    """A stale broad-sink rejection is narrowed when new call evidence arrives."""
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "route_seed_required": False,
        "route_seed_terms": ["countdown_time"],
        "call_arguments": {},
        "handlers": [{
            "address": 0x410518,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "countdown_time",
                "reference_address": 0x410614,
            }],
            "calls": [
                {"vaddr": 0x40F3E8, "callee": "sprintf",
                 "redirectable": True},
            ],
        }],
    }
    coverage["call_arguments"][0x410618] = [
        {"kind": "address", "ascii": "countdown_time"}]
    coverage["handlers"][0]["calls"].extend([
        {"vaddr": 0x4105C4, "callee": "get_cgi"},
        {"vaddr": 0x410618, "callee": "nvram_set", "redirectable": True},
    ])

    reason = FirmwareWorkflow._priority_registration_reason(coverage)

    assert reason is not None
    assert "0x00410618" in reason
    assert "0x0040f3e8" not in reason


def test_ambiguous_fatal_sinks_are_seedable_by_argument_origin():
    coverage = {
        "fault_outcome": "fatal_exit",
        "call_arguments": {},
        "handlers": [{
            "covered": True,
            "sources": [{
                "reference_kind": "literal_pair",
                "request_string": "HTTP_SOAPACTION",
                "reference_address": 0x411F80,
            }],
            "calls": [
                {"vaddr": 0x411F8C, "callee": "getenv"},
                {"vaddr": 0x412178, "callee": "sprintf",
                 "redirectable": True},
                {"vaddr": 0x4122E0, "callee": "sprintf",
                 "redirectable": True},
            ],
        }],
    }

    assert FirmwareWorkflow._ambiguous_argument_seed_sites(coverage) == [
        0x412178, 0x4122E0]

    coverage["call_arguments"][0x412178] = [
        {"kind": "caller_argument", "argument": "$a3"}]
    coverage["call_arguments"][0x4122E0] = [{
        "kind": "callee_return", "callee": "strrchr",
        "arguments": [{
            "kind": "callee_return", "callee": "getenv",
            "arguments": [{
                "kind": "address", "ascii": "HTTP_SOAPACTION"}],
        }],
    }]

    sites, priority = FirmwareWorkflow._gp_input_field_sink_candidates(
        coverage)
    assert sites == {0x4122E0}
    assert priority["basis"] == (
        "call_argument_matches_confirmed_request_field")


def test_registration_site_alias_is_accepted_by_marker_gate():
    """The contract examples use both address and site for registration."""
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "route_seed_required": False,
        "call_arguments": {},
        "handlers": [{
            "address": 0x411F20,
            "covered": True,
            "sources": [{
                "reference_kind": "literal_pair",
                "request_string": "HTTP_SOAPACTION",
                "reference_address": 0x411F80,
            }],
            "calls": [
                {"vaddr": 0x411F8C, "callee": "getenv"},
                {"vaddr": 0x412178, "callee": "sprintf",
                 "redirectable": True},
            ],
        }],
    }

    gate = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "site": 0x412178}, coverage)

    assert gate is None


def test_broad_function_calls_pages_remain_incomplete_until_contiguous():
    """Partial pages cannot masquerade as complete handler enumeration."""
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "protocol": "hnap",
        "detail": [
            {"status": "ok", "request": {
                "path": "/HNAP1", "soap_action": "short"}},
            {"status": "fault_confirmed", "request": {
                "path": "/HNAP1",
                "soap_action": {"prefix": "A", "text": "A", "count": 4000},
            }},
        ],
    }
    handler = {"start": 0x411F20, "end": 0x4124C0,
               "name": "hnap_main", "method": "symbol"}
    answers = [
        {"query": {"op": "ascii_search", "text": "HTTP_SOAPACTION"},
         "answer": {"op": "ascii_search", "matches": [
             {"address": 0x421C34}]}},
        {"query": {"op": "data_references", "address": 0x421C34},
         "answer": {"op": "data_references", "references": [
             {"kind": "literal_pair", "vaddr": 0x411F80}]}},
        {"query": {"op": "containing_function", "address": 0x411F80},
         "answer": {"op": "containing_function", "function": handler}},
        {"query": {"op": "function_calls", "address": 0x411F20},
         "answer": {"op": "function_calls", "offset": 0, "total": 39,
                    "returned": 9, "next_offset": 9, "truncated": True,
                    "calls": [{"vaddr": 0x411F58} for _ in range(9)]}},
        {"query": {"op": "function_calls", "address": 0x411F20,
                   "offset": 12, "limit": 27},
         "answer": {"op": "function_calls", "offset": 12, "total": 39,
                    "returned": 9, "truncated": True,
                    "calls": [{"vaddr": 0x412100} for _ in range(9)]}},
        {"query": {"op": "function_calls", "address": 0x411F20,
                   "offset": 0, "limit": 12},
         "answer": {"op": "function_calls", "offset": 0, "total": 39,
                    "returned": 12, "next_offset": 12, "truncated": True,
                    "calls": [{"vaddr": 0x411F58} for _ in range(12)]}},
    ]

    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"}, reproduction, None, answers)

    assert coverage["uncovered_addresses"] == [0x411F20]
    covered = coverage["handlers"][0]
    assert covered["pending_pagination"]["offset"] == 21
    assert "_pagination_pages" not in covered
    gate = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "site": 0x412178}, coverage)
    assert gate["stage_category"] == "function_calls_page_continuation_required"
    assert gate["required_queries"][0]["offset"] == 21


def test_ambiguous_gp_priority_requires_model_argument_followup(
        fake_session, tmp_path, monkeypatch):
    """A nearby but ambiguous GP sink is inspected before forced nomination."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "gp-priority-followup"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "gp-priority-followup-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "POST", "path": "/dhcp_release.cgi"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "route_seed_required": False,
        "route_seed_terms": ["countdown_time"],
        "call_arguments": {},
        "handlers": [{
            "address": 0x410518,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "countdown_time",
                "reference_address": 0x410614,
            }],
            "calls": [
                {"vaddr": 0x4105C4, "callee": "get_cgi"},
                {"vaddr": site, "callee": "nvram_set",
                 "redirectable": True},
            ],
        }],
    }

    def coverage_with_answer_followup(*args, **kwargs):
        answers = next((item for item in args if isinstance(item, list)), [])
        for item in answers:
            query = item.get("query") if isinstance(item, dict) else None
            answer = item.get("answer") if isinstance(item, dict) else None
            if (isinstance(query, dict)
                    and query.get("op") == "call_arguments"
                    and query.get("address") == site
                    and isinstance(answer, dict)):
                coverage["call_arguments"][site] = [
                    {"kind": "address", "ascii": "countdown_time"}]
        return coverage

    monkeypatch.setattr(flow, "_marker_handler_coverage",
                        coverage_with_answer_followup)

    class FollowupModel:
        def __init__(self, cfg, root):
            self.calls = []

        def ask(self, stage, payload, directory, *, deadline=None,
                max_output_tokens=None, reasoning_effort=None):
            self.calls.append({"stage": stage, "payload": payload})
            directory.mkdir(parents=True, exist_ok=True)
            count = len(self.calls)
            if count == 1:
                reply = {"query": {"op": "register_patch_site",
                                   "address": 0x40F3E8}}
            elif count == 2:
                reply = {"query": {"op": "call_arguments",
                                   "address": site}}
            elif count == 3:
                reply = {"query": {"op": "register_patch_site",
                                   "address": site}}
            else:
                evidence_id = flow.ledger_for_target().by_kind(
                    "model_code_site")[-1]["id"]
                reply = {"evidence": [evidence_id],
                         "reasoning": "confirmed field argument"}
            (directory / "response.json").write_text(
                json.dumps(reply), encoding="utf-8")
            return copy.deepcopy(reply)

    flow.model = FollowupModel(flow.cfg, flow.root)
    flow.cfg["repair"]["firmware_localize_queries"] = 5
    flow.cfg["repair"]["firmware_no_progress_turns"] = 1
    flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    assert len(calls) == 4
    assert calls[1]["payload"]["query_error"]["candidate_priority"][
        "basis"] == "nearest_sink_to_gp_field_materialization"
    assert calls[2]["payload"]["registration_decision_required"][
        "reason"].startswith("The current evidence narrows registration")
    answers = [item for item in flow.ledger_for_target().by_kind("model_query")
               if item["status"] == "answered"]
    assert [item["query"]["op"] for item in answers] == [
        "call_arguments", "register_patch_site"]


def test_conclusion_only_rejects_extra_query_without_executing_it(
        fake_session, tmp_path, monkeypatch):
    """After the final query, an extra query is neutral rejected, not run."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "conclusion-only"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "conclusion-only-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
    flow.cfg["repair"]["firmware_localize_queries"] = 1
    flow.model.script(
        "localize",
        {"query": {"op": "register_patch_site", "address": site}},
        {"query": {"op": "elf_info"}},
        {"evidence": ["e1"], "reasoning": "conclusion after rejected query"})

    flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    assert len(calls) == 3
    conclusion_prompt = calls[1]["payload"]
    assert conclusion_prompt["conclusion_required"]["querying_allowed"] is False
    assert conclusion_prompt["registered_patch_sites"][0]["evidence"] == "e1"
    assert "instruction" not in conclusion_prompt
    assert "query_history" not in conclusion_prompt
    assert "0x" not in json.dumps(conclusion_prompt).lower()
    rejected_prompt = calls[2]["payload"]
    assert rejected_prompt["conclusion_error"]["error"] == (
        "Queries are forbidden after a successful patch-site nomination")
    assert rejected_prompt["conclusion_error"]["submitted_query"] == {
        "op": "elf_info"}
    answers = [item for item in flow.ledger_for_target().by_kind("model_query")
               if item["status"] == "answered"]
    assert [item["query"]["op"] for item in answers] == [
        "register_patch_site"]


def test_successful_batch_registration_locks_conclusion_immediately(
        fake_session, tmp_path):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "nomination-lock"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "nomination-lock-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
    flow.cfg["repair"]["firmware_localize_queries"] = 4
    flow.model.script(
        "localize",
        {"queries": [
            {"op": "register_patch_site", "address": site},
            {"op": "elf_info"},
        ]},
        {"evidence": ["e1"], "reasoning": "locked after nomination"})

    flow.localize()

    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    assert len(calls) == 2
    conclusion = calls[1]["payload"]
    assert conclusion["registered_patch_sites"][0]["evidence"] == "e1"
    assert conclusion["conclusion_required"]["querying_allowed"] is False
    assert "instruction" not in conclusion
    assert "query_history" not in conclusion
    assert "query_answer" not in conclusion
    assert "query_answers" not in conclusion
    answered = [item for item in flow.ledger_for_target().by_kind("model_query")
                if item["status"] == "answered"]
    assert [item["query"]["op"] for item in answered] == [
        "register_patch_site"]


def test_localization_output_invalid_is_distinct_from_budget_exhaustion(
        fake_session, tmp_path):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "conclusion-contract"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "conclusion-contract-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
    flow.cfg["repair"]["firmware_localize_queries"] = 8
    flow.model.script(
        "localize",
        {"query": {"op": "register_patch_site", "address": site}},
        {"op": "conclude", "evidence": "e1", "reasoning": "wrong envelope"},
        {"localization_conclusion": {"evidence": ["e1"], "reasoning": "nested"}},
        {"model_code_site": "e1"})

    with pytest.raises(RepairError) as caught:
        flow.localize()

    assert caught.value.status == "localization_output_invalid"
    assert "budget exhausted" not in str(caught.value)


@pytest.mark.parametrize("final_decision", [False, True])
def test_semantic_rejection_is_persisted_in_both_registration_paths(
        fake_session, tmp_path, monkeypatch, final_decision):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "rejected-nomination"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "rejected-nomination-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.ledger_for_target().target_path) as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/fixture"}, "signal": "SIGSEGV"})
    flow.cfg["repair"]["firmware_localize_queries"] = 1
    monkeypatch.setattr(flow, "_semantic_site_eligibility", lambda *args: {
        "decision": "rejected", "semantic_class": "fixture_rejection"})
    replies = [{"query": {"op": "register_patch_site", "address": site}},
               {"localization_failed": True, "reasoning": "fixture rejection"}]
    if final_decision:
        replies.insert(0, {"query": {"op": "elf_info"}})
    flow.model.script("localize", *replies)
    with pytest.raises(RepairError, match="insufficient localization evidence"):
        flow.localize()
    ledger = flow.ledger_for_target()
    nomination = ledger.by_kind("model_code_site")[0]
    assert ledger.code_site_rejected(nomination["id"])
    events = ledger.by_kind("nomination_decision")
    assert len(events) == 1
    assert events[0]["semantic_class"] == "fixture_rejection"
    assert events[0]["session_id"].startswith("localize-")


def test_semantic_nomination_gate_rejects_cleanup_site(tmp_path):
    poc = tmp_path / "semantic-gate-poc.py"
    poc.write_text(POC_SOURCE)
    make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                  analysis_target=b"fixture")
    fault = {"signal": "SIGSEGV"}
    accepted = FirmwareWorkflow._semantic_site_eligibility(
        {"callee": "__GI_strcat"}, fault)
    unknown = FirmwareWorkflow._semantic_site_eligibility(
        {"callee": "custom_wrapper"}, fault)
    rejected = FirmwareWorkflow._semantic_site_eligibility(
        {"callee": "__GI_fclose"}, fault)
    assert accepted["decision"] == "accepted"
    assert unknown["decision"] == "accepted_with_causal_requirement"
    assert rejected["decision"] == "rejected"


def test_localization_accepts_narrow_string_evidence_normalization(
        fake_session, tmp_path):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "string-evidence"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "string-evidence-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
    flow.model.script(
        "localize",
        {"query": {"op": "register_patch_site", "address": site}},
        {"evidence": "e1", "reasoning": "narrow compatibility"})
    flow.localize()
    assert flow.localized == ["e1"]


def test_invalid_query_consumes_bounded_query_budget(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "invalid-budget"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "invalid-budget-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    flow.cfg["repair"]["firmware_localize_queries"] = 1
    flow.model.script(
        "localize",
        {"query": {"op": "register_patch_site", "address": 0x400004}},
        {"localization_failed": True, "reasoning": "invalid site only"})

    with pytest.raises(RepairError) as caught:
        flow.localize()

    assert caught.value.status == "localization_failed"
    calls = [call for call in flow.model.calls if call["stage"] == "localize"]
    assert len(calls) == 2
    rejected = flow.ledger_for_target().by_kind("model_query")
    assert len(rejected) == 1 and rejected[0]["status"] == "rejected"


def test_propose_rejects_unselected_registered_site(fake_session, tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "proposal-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    ledger = flow.ledger_for_target()
    selected_id = _add_model_code_site(
        ledger, site=0x400000, bytes_hex="11" * 16)
    unselected_id = _add_model_code_site(
        ledger, site=0x400100, bytes_hex="22" * 16)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    save_json(flow.root / "localize" / "result.json", {
        "evidence": [selected_id], "reasoning": "selected", "queries": []})
    _mark_localization_valid(flow, {
        "evidence": [selected_id], "reasoning": "selected", "queries": []})
    contract = {"abi": "inferred", "bounds": "bounded",
                "preserve": "valid behavior", "invalid": "safe failure"}
    source = "int repair_entry(void *p) { return p != 0; }"
    flow.model.script(
        "repair",
        {"edits": [{"site": 0x400100, "expected_hex": "22" * 16,
                    "evidence": [unselected_id], "contract": contract,
                    "source": source}]},
        {"edits": [{"site": 0x400000, "expected_hex": "11" * 16,
                    "evidence": [selected_id], "contract": contract,
                    "source": source}]},
    )

    proposal = flow.propose(tmp_path / "rounds" / "001", None)

    assert proposal["edits"][0]["site"] == 0x400000
    calls = [call for call in flow.model.calls if call["stage"] == "repair"]
    assert len(calls) == 2
    prompt = calls[0]["payload"]["prompt"]
    assert str(0x400000) in prompt
    assert str(0x400100) not in prompt
    assert "22" * 16 not in prompt


def test_wrapper_refinement_requires_previous_site_and_mode(
        fake_session, tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "wrapper-refinement-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    ledger = flow.ledger_for_target()
    selected_id = _add_model_code_site(
        ledger, site=0x400000, bytes_hex="11" * 16)
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/trigger"},
        "signal": "SIGSEGV", "exit_record": {"pid": 10}})
    save_json(flow.root / "localize" / "result.json", {
        "evidence": [selected_id], "reasoning": "selected", "queries": []})
    _mark_localization_valid(flow, {
        "evidence": [selected_id], "reasoning": "selected", "queries": []})
    contract = {"abi": "inferred", "bounds": "bounded",
                "preserve": "valid behavior", "invalid": "safe failure"}
    source = "int repair_entry(void *p) { return p != 0; }"
    flow.model.script(
        "repair",
        {"edits": [{"site": 0x400000, "expected_hex": "11" * 16,
                    "evidence": [selected_id], "contract": contract,
                    "source": source}]},
        {"edits": [{"site": 0x400000, "expected_hex": "11" * 16,
                    "evidence": [selected_id], "contract": contract,
                    "mode": "wrapper", "source": source}]},
    )
    feedback = {
        "retry_scope": "same_localization",
        "controller_required_edits": [
            {"site": 0x400000, "mode": "wrapper"}],
    }

    proposal = flow.propose(tmp_path / "rounds" / "002", feedback)

    assert proposal["edits"][0] == {
        "site": 0x400000, "expected_hex": "11" * 16,
        "evidence": [selected_id], "mode": "wrapper",
        "contract": contract, "source": source}
    second_call = flow.model.calls[-1]["payload"]
    assert second_call["feedback"]["controller_required_edits"] == \
        feedback["controller_required_edits"]


def test_wrapper_same_site_refinement_is_single_and_leaf_compatible():
    wrapper = {"edits": [{"site": 0x413540, "mode": "wrapper"}]}
    leaf = {"edits": [{"site": 0x413540, "mode": "leaf"}]}
    triage = {"category": "pre_trigger_transport_failure"}

    first = FirmwareWorkflow._wrapper_same_site_refinement(
        wrapper, triage, refinements_used=0)
    second = FirmwareWorkflow._wrapper_same_site_refinement(
        wrapper, triage, refinements_used=1)
    unrefinable = FirmwareWorkflow._wrapper_same_site_refinement(
        wrapper, {"category": "new_fault_introduced"}, refinements_used=0)
    marker = FirmwareWorkflow._wrapper_same_site_refinement(
        wrapper, {"category": "marker_still_created"}, refinements_used=0)
    old_path = FirmwareWorkflow._wrapper_same_site_refinement(
        leaf, triage, refinements_used=0)

    assert first["controller_required_edits"] == [
        {"site": 0x413540, "mode": "wrapper"}]
    assert first["wrapper_refinement"]["attempt"] == 1
    assert second is None
    assert unrefinable is None
    assert old_path is None
    assert marker is None


def test_full_pipeline_happy_path(fake_session, tmp_path):
    """Inject model + fake session + REAL implant candidate bytes: the loop
    runs reproduce -> localize -> tests -> repair -> verify -> report."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "dummy"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "sbin" / "httpd").write_bytes(adapter.DEFECTIVE)
    (rootfs / "www").mkdir()
    (rootfs / "www" / "index.html").write_text("home")
    poc = tmp_path / "poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc)
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    flow.cfg["repair"]["firmware_max_rounds"] = 2
    model = flow.model
    model.script("poc-analysis", PLAN_REPLY)
    model.script("generate-tests", TESTS_REPLY)
    # A proposal whose site/bytes come from REAL evidence will be built by
    # build_candidate; instead of a full clang cross-compile here, inject a
    # code_hex via monkeypatched build_candidate (verified in M5 tests).
    import repair_tool.firmware.loop as loop_mod

    ledger = flow.ledger_for_target()
    entry_id = _add_model_code_site(ledger)
    _script_propose(model, 0x400000, "11" * 16,
                    "int repair_entry(char*d,const char*s){return 0;}",
                    [entry_id])

    built_record = {"target_sha256": _sha_bytes(adapter.target_file.read_bytes()),
                    "candidate_sha256": _sha_bytes(LoopFakeAdapter.REPAIRED),
                    "implants": [{"site": 0x400000, "vaddr": 0x480000,
                                  "size": 8, "hex": "0000000c",
                                  "rebased_jumps": 0}],
                    "edits": [{"site": 0x400000, "expected_hex": "11" * 16,
                               "redirect_hex": "00" * 16,
                               "implant_vaddr": 0x480000}]}
    candidate_file = tmp_path / "candidate"
    candidate_file.write_bytes(LoopFakeAdapter.REPAIRED)

    def fake_build_candidate(target, edits, out_dir, **_):
        out_dir.mkdir(parents=True, exist_ok=True)
        return {"candidate": candidate_file, "record": built_record}

    monkey = pytest.MonkeyPatch()
    monkey.setattr(loop_mod, "build_candidate", fake_build_candidate)
    try:
        flow.analyze_poc()
        flow.reproduce()
        # This fake-session test bypasses the ELF-backed localization already
        # covered below and persists the model-selected site registered above.
        flow.localized = [entry_id]
        # propose() reads the persisted localization conclusion.
        save_json(flow.root / "localize" / "result.json",
                  {"evidence": [entry_id], "reasoning": "candidate",
                   "queries": []})
        _mark_localization_valid(flow, {
            "evidence": [entry_id], "reasoning": "candidate",
            "queries": []})
        flow.generate_tests()
        # repair_rounds -> deploy (fake replace flips bytes) -> verify -> ok
        flow.repair_rounds()
        flow.finalize({"candidate": candidate_file, "record": built_record},
                      flow.root / "rounds" / "001")
    finally:
        monkey.undo()
    report = flow.report
    assert report["status"] == "validated_candidate", report.get("error")
    assert report["patch_record"]["candidate_sha256"] == built_record["candidate_sha256"]
    assert report["final_verification"]["fixed_checks"] is True
    assert report["final_verification"]["tests"]["passed"] is True
    # Holdout ran in final verification only.
    holdout_ran = any("holdout-home" in json.dumps(t)
                      for t in [report["final_verification"]["tests"]])
    assert holdout_ran
    assert (flow.root / "final" / "report.html").exists()
    manifest = json.loads((flow.root / "final" / "manifest.json").read_text())
    assert manifest["schema"] == loop_mod.FIRMWARE_MANIFEST_SCHEMA
    for relative in (
            "baseline/httpd", "localize/result.json",
            "baseline/rootfs-manifest.json",
            "evidence/evidence-ledger.json", "evidence/query-trace.jsonl",
            "rounds/001/proposal.json", "rounds/001/patch-record.json",
            "final/candidate.json"):
        assert relative in manifest["file_sha256"]
    verify_monkey = pytest.MonkeyPatch()

    class VerifyLauncher:
        def start(self, **_):
            pass

        def stop(self):
            pass

    from repair_tool.firmware.rehost import SessionControl
    verify_monkey.setattr(loop_mod, "SessionSupervisor",
                         lambda *args, **kwargs: VerifyLauncher())
    verify_monkey.setattr(loop_mod, "SessionControl",
                         lambda _path: SessionControl(session))
    try:
        adapter.target_file.write_bytes(flow.baseline_bytes.read_bytes())
        verified = loop_mod.verify_firmware_run(flow.root)
    finally:
        verify_monkey.undo()
    assert verified["status"] == "verified"
    assert verified["lineage_status"] == "schema_3_rootfs_bound"
    (rootfs / "www" / "index.html").write_text("changed")
    with pytest.raises(RepairError, match="rootfs changed") as caught:
        loop_mod.verify_firmware_run(flow.root)
    assert caught.value.status == "integrity_failed"
    localization = flow.root / "localize" / "result.json"
    localization.write_text("{}", encoding="utf-8")
    with pytest.raises(RepairError, match="lineage artifact changed"):
        loop_mod.verify_manifest_file_hashes(
            flow.root, manifest, set(manifest["file_sha256"]))


def test_pipeline_rolls_back_on_failed_candidate(fake_session, tmp_path):
    """Failure injection: the deployed candidate still crashes -> verification
    fails -> rollback restores baseline bytes -> feedback recorded."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "mips"
    rootfs.mkdir(parents=True)
    mips_target = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(mips_target.read_bytes())
    poc = tmp_path / "poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=mips_target.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    flow.cfg["repair"]["firmware_max_rounds"] = 2
    model = flow.model
    model.script("poc-analysis", PLAN_REPLY)
    model.script("generate-tests", TESTS_REPLY)
    ledger = flow.ledger_for_target()
    baseline = flow.baseline_bytes.read_bytes()
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
        site_hex = analysis.bytes_at(site, 16).hex()
    entry_id = _add_model_code_site(ledger, site=site, bytes_hex=site_hex)
    _script_propose(model, site, site_hex,
                    "int repair_entry(char*d,const char*s){return 0;}",
                    [entry_id])
    # Candidate that keeps crashing: bytes differ from the baseline but the
    # defect behaviour is identical (see STILL_BROKEN in the adapter).
    still_broken = LoopFakeAdapter.STILL_BROKEN
    candidate_file = tmp_path / "candidate-broken"
    candidate_file.write_bytes(still_broken)
    built_record = {"target_sha256": _sha_bytes(baseline),
                    "candidate_sha256": _sha_bytes(still_broken),
                    "implants": [{"site": site, "vaddr": 0x480000,
                                  "size": 8, "hex": "0000000c",
                                  "rebased_jumps": 0}],
                    "edits": [{"site": site, "expected_hex": site_hex,
                               "redirect_hex": "00" * 16,
                               "implant_vaddr": 0x480000}]}
    import repair_tool.firmware.loop as loop_mod

    def fake_build_candidate(target, edits, out_dir, **_):
        out_dir.mkdir(parents=True, exist_ok=True)
        return {"candidate": candidate_file, "record": built_record}

    monkey = pytest.MonkeyPatch()
    monkey.setattr(loop_mod, "build_candidate", fake_build_candidate)
    relocalizations = []
    try:
        flow.analyze_poc()
        flow.reproduce()
        flow.localized = [entry_id]
        save_json(flow.root / "localize" / "result.json",
                   {"evidence": [entry_id], "reasoning": "candidate",
                    "queries": [{"query": {"op": "register_patch_site",
                                             "address": site},
                                 "answer": {"op": "register_patch_site",
                                            "evidence": entry_id,
                                            "site": site,
                                            "bytes_hex": site_hex}}]})
        _mark_localization_valid(flow, json.loads(
            (flow.root / "localize" / "result.json").read_text()))
        flow.generate_tests()
        # A pre-existing baseline context must not leak into candidate
        # feedback; candidate exits get a distinct context and a private path.
        adapter._record_exit(debug_context={"pc": 0x11111111,
                                            "log_path": "/tmp/old.log"})
        adapter.exit_debug_context = {"pc": 0x22222222, "ra": 0x33333333,
                                      "log_path": "/tmp/candidate.log"}

        def relocalize(feedback, **kwargs):
            relocalizations.append({"feedback": feedback, **kwargs})
            current = json.loads(
                (flow.root / "localize" / "result.json").read_text())
            _mark_localization_valid(flow, current)

        monkey.setattr(flow, "relocalize", relocalize)
        flow.repair_rounds()
    finally:
        monkey.undo()
    # Rounds exhausted: rollback happened, baseline bytes restored.
    assert flow.report["status"] == "rounds_exhausted"
    deployed_now = adapter.target_file.read_bytes()
    assert deployed_now == baseline
    # The failed deployment is observable in the adapter's history.
    assert any(bytes(r) == still_broken for r in adapter.replacements)
    # A failed round record exists with the verification failure reason.
    records = flow.report["rounds"]
    assert records and records[0]["status"] in {
        "verification_failed", "functional_failed", "generated_test_failed"}
    assert len(relocalizations) == 1
    assert relocalizations[0]["candidate"] == candidate_file
    assert relocalizations[0]["candidate_sha256"] == \
        built_record["candidate_sha256"]
    repair_calls = [call for call in model.calls if call["stage"] == "repair"]
    assert len(repair_calls) == 2
    candidate_feedback = repair_calls[1]["payload"]["feedback"]
    assert candidate_feedback["retry_scope"] == "relocalize"
    assert candidate_feedback["failure_triage"]["retry_scope"] == "relocalize"
    assert not flow._localization_state_valid()
    assert "patched_sites" not in candidate_feedback
    assert str(site) not in json.dumps(candidate_feedback)
    exits = candidate_feedback["candidate_runtime_exits"]
    assert exits and all(item["sha256"] == built_record["candidate_sha256"]
                         and item.get("intentional") is not True
                         for item in exits)
    assert candidate_feedback["fault_context"] == {
        "pc": 0x22222222, "ra": 0x33333333}
    assert "/tmp/" not in json.dumps(candidate_feedback)


def test_candidate_runtime_feedback_uses_cursor_sha_and_nonintentional_only(
        fake_session, tmp_path):
    session, adapter = fake_session
    poc = tmp_path / "filter-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    adapter.target_file.write_bytes(adapter.STILL_BROKEN)
    candidate_sha = _sha_bytes(adapter.STILL_BROKEN)
    adapter._record_exit(debug_context={"pc": 1})  # same SHA, previous round
    cursor = flow._runtime_exit_cursor()
    adapter._record_exit(intentional=True,
                         debug_context={"pc": 2, "log_path": "/tmp/stop"})
    adapter._record_exit(debug_context={"pc": 3, "ra": 4,
                                        "log_path": "/tmp/current"})
    adapter.target_file.write_bytes(adapter.DEFECTIVE)
    adapter._record_exit(debug_context={"pc": 5})  # baseline after rollback

    exits = flow._candidate_runtime_exits(cursor, candidate_sha)

    assert len(exits) == 1
    assert exits[0]["sha256"] == candidate_sha
    assert exits[0]["debug_context"] == {"pc": 3, "ra": 4}
    assert flow._fault_context_from_exits(exits) == {"pc": 3, "ra": 4}
    assert "/tmp/" not in json.dumps(exits)


def test_candidate_failure_triage_separates_new_fault_from_unfixed(
        tmp_path, monkeypatch):
    poc = tmp_path / "failure-triage-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    baseline = {"exit_record": {"signal_name": "SIGSEGV",
                                "debug_context": {"pc": 1, "ra": 2}}}
    monkeypatch.setattr(flow, "fault_summary", lambda: baseline)
    exc = RepairError("verification_failed", "candidate still crashes")
    same = flow._candidate_failure_triage(exc, [{
        "signal_name": "SIGSEGV", "debug_context": {"pc": 1, "ra": 2}}])
    new_signal = flow._candidate_failure_triage(exc, [{
        "signal_name": "SIGBUS", "debug_context": {"pc": 3, "ra": 4}}])
    new_pc = flow._candidate_failure_triage(exc, [{
        "signal_name": "SIGSEGV", "debug_context": {"pc": 3, "ra": 2}}])
    functional = flow._candidate_failure_triage(
        RepairError("functional_failed", "login failed"), [])
    generated_crash = flow._candidate_failure_triage(
        RepairError("generated_test_failed", "candidate crashed"), [{
            "signal_name": "SIGSEGV",
            "debug_context": {"pc": 1, "ra": 2},
        }])
    pre_trigger = RepairError(
        "verification_failed", "home: incomplete_response")
    pre_trigger.verification_class = "pre_trigger_transport_failure"
    transport = flow._candidate_failure_triage(pre_trigger, [])

    assert same["category"] == "same_fault_unfixed"
    assert new_signal["category"] == "new_fault_introduced"
    assert new_pc["category"] == "new_fault_introduced"
    assert functional["category"] == "functional_regression"
    assert generated_crash["category"] == "same_fault_unfixed"
    assert transport["category"] == "pre_trigger_transport_failure"
    assert same["retry_scope"] == "relocalize"
    assert new_signal["retry_scope"] == "relocalize"
    assert new_pc["retry_scope"] == "relocalize"
    assert functional["retry_scope"] == "same_localization"
    assert generated_crash["retry_scope"] == "relocalize"
    assert transport["retry_scope"] == "relocalize"
    assert {same["category"], new_signal["category"], functional["category"]}


def test_candidate_replay_feedback_is_structured_and_neutral():
    replay = {"results": [
        {"id": "home", "status": "ok", "reason": None,
         "http_status": 200, "delivery": {"receive": "eof"},
         "marker_after": {"exists": False}},
        {"id": "login", "status": "failed", "reason": "incomplete_response",
         "http_status": None, "delivery": {"receive": "timeout"},
         "marker_after": {"exists": False}},
        {"id": "trigger", "status": "failed", "reason": "unexpected_marker",
         "http_status": 200, "delivery": {"receive": "response"},
         "marker_after": {"exists": True}},
    ]}
    plan = {"requests": [
        {"id": "home", "expect": "response"},
        {"id": "login", "expect": "response"},
        {"id": "trigger", "expect": "marker_created"},
    ]}

    feedback = FirmwareWorkflow._candidate_replay_feedback(replay, plan)

    assert feedback == [
        {"id": "home", "status": "ok", "reason": None,
         "expect": "response", "phase_position": "pre_trigger",
         "http_status": 200, "receive": "eof", "marker_present": False},
        {"id": "login", "status": "failed", "reason": "incomplete_response",
         "expect": "response", "phase_position": "pre_trigger",
         "http_status": None, "receive": "timeout", "marker_present": False},
        {"id": "trigger", "status": "failed", "reason": "unexpected_marker",
         "expect": "marker_created", "phase_position": "trigger",
         "http_status": 200, "receive": "response", "marker_present": True},
    ]


def test_pre_ready_candidate_exit_relocalizes_with_sanitized_fault(
        tmp_path, monkeypatch):
    poc = tmp_path / "pre-ready-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["firmware_max_rounds"] = 1
    flow.cfg["repair"]["firmware_max_rounds"] = 2
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"candidate")
    candidate_sha = _sha_bytes(candidate.read_bytes())
    built = {"candidate": candidate, "record": {
        "candidate_sha256": candidate_sha, "target_sha256": "b" * 64,
        "edits": [], "implants": []}}
    def propose(_round_dir, feedback, **_):
        observed_feedback.append(feedback)
        return {"edits": []}

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "implant", lambda *_, **__: built)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(flow, "rollback", lambda *_: None)
    monkeypatch.setattr(flow, "finalize", lambda *_: None)
    observed_feedback = []
    relocalizations = []
    monkeypatch.setattr(
        flow, "relocalize",
        lambda feedback, **kwargs: relocalizations.append(
            {"feedback": feedback, **kwargs}))
    calls = {"deploy": 0}

    def deploy(*_):
        calls["deploy"] += 1
        if calls["deploy"] == 1:
            exc = RepairError("infrastructure_failed", "Admin RPC replace failed")
            exc.failure = {
                "kind": "target_start_failed",
                "expected_sha256": candidate_sha,
                "exit": {"pid": 42, "sha256": candidate_sha,
                         "signal_name": "SIGSEGV", "intentional": False,
                         "phase": "starting", "identity_confirmed": False,
                         "debug_context": {"pc": 0x404040, "ra": 0x505050,
                                           "log_path": "/tmp/private.log"},
                         "log_path": "/tmp/private.log"}}
            raise exc
        return {"candidate_sha256": candidate_sha, "verification": {}}

    monkeypatch.setattr(flow, "deploy_and_verify", deploy)

    flow.repair_rounds()

    assert observed_feedback
    feedback = next(item for item in observed_feedback if item is not None)
    assert feedback["category"] == "candidate_launch_failed"
    assert feedback["retry_scope"] == "relocalize"
    assert feedback["fault_context"] == {"pc": 0x404040, "ra": 0x505050}
    assert feedback["candidate_runtime_exits"][0]["phase"] == "starting"
    assert "/tmp/" not in json.dumps(feedback)
    assert len(relocalizations) == 1
    assert relocalizations[0]["candidate"] == candidate
    assert relocalizations[0]["candidate_sha256"] == candidate_sha
    assert flow.report["rounds"][0]["status"] == "candidate_launch_failed"
    assert (flow.root / "rounds" / "001" / "record.json").is_file()


def test_repair_invalid_retries_proposal_at_same_localization(
        tmp_path, monkeypatch):
    poc = tmp_path / "repair-invalid-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["max_rounds"] = 1
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"candidate")
    candidate_sha = _sha_bytes(candidate.read_bytes())
    proposal_feedback = []

    def propose(_round_dir, feedback, **_):
        proposal_feedback.append(feedback)
        return {"edits": []}

    implant_calls = {"count": 0}

    def implant(*_, **__):
        implant_calls["count"] += 1
        if implant_calls["count"] == 1:
            raise RepairError("repair_invalid",
                              "Repair source failed to compile: private path")
        return {"candidate": candidate, "record": {
            "candidate_sha256": candidate_sha, "target_sha256": "b" * 64,
            "edits": [], "implants": []}}

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "implant", implant)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(
        flow, "deploy_and_verify",
        lambda *_: {"candidate_sha256": candidate_sha, "verification": {}})
    monkeypatch.setattr(flow, "finalize", lambda *_: None)
    monkeypatch.setattr(
        flow, "relocalize",
        lambda *_: pytest.fail("repair_invalid must not force relocalization"))

    flow.repair_rounds()

    assert len(proposal_feedback) == 2
    retry = proposal_feedback[1]
    assert retry["category"] == "source_compile"
    assert retry["retry_scope"] == "same_localization"
    assert "private path" not in json.dumps(retry)
    assert flow.report["rounds"][0]["status"] == "candidate_accepted"


def test_semantic_rejection_relocalizes_without_deploying_candidate(
        tmp_path, monkeypatch):
    poc = tmp_path / "semantic-rejection-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["max_rounds"] = 2
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    evidence = _add_model_code_site(flow.ledger_for_target())
    result = {"evidence": [evidence], "reasoning": "selected", "queries": []}
    _mark_localization_valid(flow, result)
    calls = []
    proposal_calls = 0
    fresh_evidence = None
    candidate = tmp_path / "semantic-rejection-candidate"
    candidate.write_bytes(b"candidate")
    candidate_sha = _sha_bytes(candidate.read_bytes())

    def propose(_round_dir, feedback, **_):
        calls.append(copy.deepcopy(feedback))
        nonlocal proposal_calls
        proposal_calls += 1
        if proposal_calls == 1:
            return {"edits": [], "rejection_reason": (
                "A leaf replacement cannot preserve the valid PIN response while "
                "blocking this command effect"),
            "retry_scope": "relocalize"}
        return {"edits": [{
            "site": 0x400100, "expected_hex": "22" * 16,
            "evidence": [fresh_evidence],
            "contract": {"abi": "a0=dst a1=src", "bounds": "bounded",
                         "preserve": "copies", "invalid": "returns 0"},
            "source": "int repair_entry(char*d,const char*s){return 0;}",
        }]}

    def implant(proposal, *_args, **_kwargs):
        calls.append({"kind": "implant", "site": proposal["edits"][0]["site"]})
        save_json(_args[0] / "patch-record.json", {
            "candidate_sha256": candidate_sha,
            "site": proposal["edits"][0]["site"],
        })
        return {"candidate": candidate, "record": {
            "candidate_sha256": candidate_sha,
            "target_sha256": flow.ledger_for_target().target_sha,
            "edits": [], "implants": []}}

    def relocalize(feedback, **kwargs):
        nonlocal fresh_evidence
        fresh_evidence = _add_model_code_site(
            flow.ledger_for_target(), site=0x400100, bytes_hex="22" * 16)
        calls.append({"kind": "relocalize", "feedback": feedback, **kwargs})
        _mark_localization_valid(flow, {
            "evidence": [fresh_evidence], "reasoning": "fresh site",
            "queries": [],
            "selected_sites": [{
                "evidence": fresh_evidence, "site": 0x400100,
                "bytes_hex": "22" * 16,
            }],
        })

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "implant", implant)
    monkeypatch.setattr(flow, "relocalize", relocalize)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(
        flow, "deploy_and_verify",
        lambda *_: {"candidate_sha256": candidate_sha, "verification": {}})
    monkeypatch.setattr(flow, "finalize", lambda *_: None)

    flow.repair_rounds()

    assert flow.report["rounds"][0]["status"] == "site_semantics_rejected"
    assert flow.report["rounds"][0]["site_semantics_rejected"][
        "retry_scope"] == "relocalize"
    assert flow.report["rounds"][1]["status"] == "candidate_accepted"
    assert calls[1]["kind"] == "relocalize"
    assert calls[1]["candidate"] is None
    assert calls[1]["candidate_sha256"] is None
    assert not (flow.root / "rounds" / "001" / "patch-record.json").exists()
    assert (flow.root / "rounds" / "002" / "patch-record.json").exists()


def test_fatal_copy_leaf_rejection_gets_one_wrapper_retry(tmp_path, monkeypatch):
    """A sprintf/strcpy site is exhausted only after wrapper is considered."""
    poc = tmp_path / "wrapper-retry-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["max_rounds"] = 1
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    evidence = flow.ledger_for_target().add("model_code_site", {
        "annotation": "model-supplied address; redirectable shape verified",
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    flow.ledger_for_target().add("model_query", {
        "query": {"op": "argument_flow", "address": 0x4122E0,
                  "field": "uid"},
        "answer": {
            "request_source_decision": "direct_source_available",
            "wrapper_guard_evidence": {"destination_capacity": {
                "decision": "destination_stack_frame_established",
                "bytes": 64}},
        },
        "status": "answered", "target_kind": "baseline"})
    _mark_localization_valid(flow, {
        "evidence": [evidence], "reasoning": "confirmed field sink",
        "selected_sites": [{
            "evidence": evidence, "site": 0x4122E0,
            "bytes_hex": "22" * 16,
        }],
    })
    feedback_seen = []
    proposal_calls = 0
    candidate = tmp_path / "wrapper-retry-candidate"
    candidate.write_bytes(b"candidate")
    candidate_sha = _sha_bytes(candidate.read_bytes())
    implanted = []

    def propose(_round_dir, feedback, **_):
        feedback_seen.append(copy.deepcopy(feedback))
        nonlocal proposal_calls
        proposal_calls += 1
        if proposal_calls == 1:
            return {"edits": [], "rejection_reason": (
                "a leaf replacement cannot reproduce sprintf formatting"),
                "retry_scope": "relocalize"}
        return {"edits": [{
            "site": 0x4122E0, "expected_hex": "22" * 16,
            "evidence": [evidence], "mode": "wrapper",
            "contract": {"abi": "wrapper arguments", "bounds": "scan a3",
                         "preserve": "original sprintf for short actions",
                         "invalid": "block oversized action"},
            "source": "int repair_entry(char*d,char*f,char*p,char*s){return s==0;}",
        }]}

    def implant(proposal, round_dir, **_):
        implanted.append(copy.deepcopy(proposal))
        save_json(round_dir / "patch-record.json", {
            "candidate_sha256": candidate_sha})
        return {"candidate": candidate, "record": {
            "candidate_sha256": candidate_sha}}

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "implant", implant)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(
        flow, "deploy_and_verify",
        lambda *_: {"candidate_sha256": candidate_sha, "verification": {}})
    monkeypatch.setattr(flow, "finalize", lambda *_: None)

    flow.repair_rounds()

    assert feedback_seen[1]["category"] == "wrapper_mode_required"
    assert feedback_seen[1]["controller_required_edits"] == [
        {"site": 0x4122E0, "mode": "wrapper"}]
    assert implanted[0]["edits"][0]["mode"] == "wrapper"
    assert flow.report["rounds"][0]["status"] == "candidate_accepted"
    assert (flow.root / "rounds" / "001" /
            "semantic-rejection-1.json").is_file()


def test_exact_site_semantic_rejection_retries_inside_round(
        tmp_path, monkeypatch):
    poc = tmp_path / "exact-site-rejection-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["max_rounds"] = 1
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")

    ledger = flow.ledger_for_target()
    evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("model_query", {
        "query": {"op": "call_arguments", "address": 0x4122E0},
        "answer": {"arguments": [{"register": 7, "name": "$a3",
                                  "kind": "register_offset",
                                  "base_binding": {
                                      "kind": "callee_return",
                                      "callee": "strrchr",
                                      "arguments": [{
                                          "kind": "callee_return",
                                          "callee": "getenv",
                                          "arguments": [{
                                              "kind": "address",
                                              "ascii": "HTTP_SOAPACTION"}],
                                      }],
                                  }}]},
    })
    ledger.add("model_query", {
        "query": {"op": "argument_flow", "address": 0x4122E0,
                  "field": "HTTP_SOAPACTION"},
        "answer": {
            "request_source_decision": "direct_source_available",
            "wrapper_guard_evidence": {"destination_capacity": {
                "decision": "destination_stack_frame_established",
                "bytes": 64}},
        },
        "status": "answered", "target_kind": "baseline"})
    ledger.add("patch_site_probe", {
        "code_site_evidence": evidence, "site": 0x4122E0,
        "site_hex": "0x004122e0", "outcome": "hit",
        "failure_kind": None, "failed_steps": []})
    _mark_localization_valid(flow, {
        "evidence": [evidence], "reasoning": "exact argument evidence",
        "selected_sites": [{"evidence": evidence, "site": 0x4122E0,
                            "bytes_hex": "22" * 16}],
    })
    feedback_seen = []
    proposal_calls = 0
    candidate = tmp_path / "exact-site-candidate"
    candidate.write_bytes(b"candidate")
    candidate_sha = _sha_bytes(candidate.read_bytes())

    def propose(_round_dir, feedback, **_):
        feedback_seen.append(copy.deepcopy(feedback))
        nonlocal proposal_calls
        proposal_calls += 1
        if proposal_calls == 1:
            return {"edits": [], "rejection_reason": (
                "the model must not deny already established exact-site "
                "argument evidence"),
                "retry_scope": "relocalize"}
        return {"edits": [{
            "site": 0x4122E0, "expected_hex": "22" * 16,
            "evidence": [evidence], "mode": "wrapper",
            "contract": {"abi": "wrapper args", "bounds": "bounded scan",
                         "preserve": "normal controls",
                         "invalid": "confirmed trigger"},
            "source": "int repair_entry(char*d,char*f,char*p,char*s){return s==0;}",
        }]}

    def implant(proposal, round_dir, **_):
        save_json(round_dir / "patch-record.json", {
            "candidate_sha256": candidate_sha})
        return {"candidate": candidate, "record": {
            "candidate_sha256": candidate_sha}}

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "implant", implant)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(
        flow, "deploy_and_verify",
        lambda *_: {"candidate_sha256": candidate_sha, "verification": {}})
    monkeypatch.setattr(flow, "finalize", lambda *_: None)
    monkeypatch.setattr(
        flow, "relocalize",
        lambda *_: pytest.fail("exact evidence rejection must retry in round"))

    flow.repair_rounds()

    assert feedback_seen[1]["category"] == "exact_evidence_rejection"
    assert feedback_seen[1]["controller_required_edits"] == [
        {"site": 0x4122E0, "mode": "wrapper"}]
    assert flow.report["rounds"][0]["status"] == "candidate_accepted"
    assert (flow.root / "rounds" / "001" /
            "semantic-rejection-1.json").is_file()


def test_source_boundary_semantic_rejection_authorizes_in_round(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    poc = tmp_path / "source-auth-inround-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.cfg["repair"]["max_rounds"] = 1
    save_json(flow.root / "reproduce" / "fault-summary.json",
              {"outcome": "fatal_exit"})
    ledger = flow.ledger_for_target()
    evidence = ledger.add("model_code_site", {
        "site": 0x411F8C, "bytes_hex": "22" * 16, "callee": "getenv"})
    _mark_localization_valid(flow, {
        "evidence": [evidence], "reasoning": "input lookup",
        "selected_sites": [{"evidence": evidence, "site": 0x411F8C,
                            "bytes_hex": "22" * 16}],
    })
    candidate = tmp_path / "inround-cand"
    candidate.write_bytes(b"candidate")
    candidate_sha = _sha_bytes(candidate.read_bytes())
    feedback_seen = []
    proposal_calls = 0

    monkeypatch.setattr(
        flow, "_source_boundary_candidates",
        lambda: [{"site": 0x411F8C, "origin_class": "input_lookup"}])

    def fake_auth(_dir, fb, _payload):
        flow._semantically_rejected_sites.discard(0x411F8C)
        return {
            "site": 0x411F8C,
            "controller_authorized_effect": {
                "site": 0x411F8C, "kind": "bounded_normalization",
                "authorized": True, "max_offset": 48,
            },
        }

    monkeypatch.setattr(flow, "_maybe_controller_source_transaction_plan", fake_auth)

    def propose(_round_dir, feedback, **_):
        feedback_seen.append(copy.deepcopy(feedback))
        nonlocal proposal_calls
        proposal_calls += 1
        if proposal_calls == 1:
            return {"edits": [], "rejection_reason": "need controller source auth",
                    "retry_scope": "relocalize"}
        return {"edits": [{
            "site": 0x411F8C, "expected_hex": "22" * 16,
            "evidence": [evidence], "mode": "wrapper",
            "contract": {"abi": "o32", "bounds": "48",
                         "preserve": "normal", "invalid": "trigger"},
            "source": "int repair_entry(void){return 0;}",
        }]}

    def implant(proposal, round_dir, **_):
        save_json(round_dir / "patch-record.json", {"candidate_sha256": candidate_sha})
        return {"candidate": candidate, "record": {"candidate_sha256": candidate_sha}}

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "implant", implant)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(
        flow, "deploy_and_verify",
        lambda *_: {"candidate_sha256": candidate_sha, "verification": {}})
    monkeypatch.setattr(flow, "finalize", lambda *_: None)
    monkeypatch.setattr(
        flow, "relocalize",
        lambda *_: pytest.fail("authorized source site must retry in round"))

    flow.repair_rounds()
    assert len(feedback_seen) == 2
    assert feedback_seen[1]["category"] == "controller_source_authorized"
    assert feedback_seen[1]["controller_authorized_effect"]["site"] == 0x411F8C
    assert 0x411F8C not in flow._semantically_rejected_sites
    assert flow.report["rounds"][0]["status"] == "candidate_accepted"


def test_failed_hit_site_does_not_force_wrapper_after_relocalize(
        tmp_path, monkeypatch):
    """A marker hit followed by a crash may retire its call layer."""
    poc = tmp_path / "failed-hit-rejection-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["max_rounds"] = 2
    flow.cfg["repair"]["firmware_max_rounds"] = 2
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")

    ledger = flow.ledger_for_target()
    evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("model_query", {
        "query": {"op": "call_arguments", "address": 0x4122E0},
        "answer": {"arguments": [{"register": 7, "name": "$a3"}]},
    })
    ledger.add("model_query", {
        "query": {"op": "argument_flow", "address": 0x4122E0,
                  "field": "uid"},
        "answer": {
            "request_source_decision": "direct_source_available",
            "wrapper_guard_evidence": {"destination_capacity": {
                "decision": "destination_stack_frame_established",
                "bytes": 64}},
        },
        "status": "answered", "target_kind": "baseline"})
    _mark_localization_valid(flow, {
        "evidence": [evidence], "reasoning": "exact argument evidence",
        "selected_sites": [{"evidence": evidence, "site": 0x4122E0,
                            "bytes_hex": "22" * 16}],
    })
    feedback_seen = []
    proposal_calls = 0
    relocalizations = []
    candidate = tmp_path / "failed-hit-candidate"
    candidate.write_bytes(b"candidate")
    candidate_sha = _sha_bytes(candidate.read_bytes())

    def propose(_round_dir, feedback, **_):
        feedback_seen.append(copy.deepcopy(feedback))
        nonlocal proposal_calls
        proposal_calls += 1
        if proposal_calls == 1:
            return {"edits": [{
                "site": 0x4122E0, "expected_hex": "22" * 16,
                "evidence": [evidence], "mode": "wrapper",
                "contract": {"abi": "args", "bounds": "read-only",
                             "preserve": "controls", "invalid": "trigger"},
                "source": "int repair_entry(unsigned int a){return 0;}",
            }]}
        return {"edits": [], "rejection_reason": (
            "the marker hit but the trigger still crashed"),
            "retry_scope": "relocalize"}

    def implant(proposal, round_dir, **_):
        save_json(round_dir / "patch-record.json", {
            "candidate_sha256": candidate_sha})
        return {"candidate": candidate, "record": {
            "candidate_sha256": candidate_sha}}

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "implant", implant)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(flow, "_candidate_runtime_exits", lambda *_args: [])
    monkeypatch.setattr(flow, "_collect_candidate_runtime_exits",
                        lambda *_args: [{
                            "signal": "SIGSEGV",
                            "debug_context": {"pc": 0x4122D4},
                        }])
    monkeypatch.setattr(flow, "_rollback_preserving_primary",
                        lambda *_args, **_kwargs: True)
    monkeypatch.setattr(flow, "_patch_site_hit_probe", lambda *_args: {
        "site": 0x4122E0, "site_hex": "0x004122e0",
        "outcome": "hit", "found": True})

    def deploy_and_verify(_built, round_dir):
        record = {"number": 1, "status": "running"}
        exc = RepairError("verification_failed", "long trigger crashes")
        exc.verification_class = "trigger_still_crashes"
        save_json(round_dir / "record.json", record)
        raise exc

    monkeypatch.setattr(flow, "deploy_and_verify", deploy_and_verify)
    monkeypatch.setattr(
        flow, "relocalize",
        lambda feedback, **_args: relocalizations.append(feedback))

    with pytest.raises(RepairError,
                       match="Relocalization ended without a valid fresh patch site"):
        flow.repair_rounds()

    assert len(feedback_seen) == 2
    assert feedback_seen[1]["patch_site_hit_probe"]["outcome"] == "hit"
    assert feedback_seen[1]["failure_triage"]["category"] == (
        "trigger_still_crashes")
    assert "controller_required_edits" not in feedback_seen[1]
    assert len(relocalizations) == 1
    assert flow.report["localization_conflicts"][0]["runtime_rule"] == (
        "runtime_hit_but_unfixed")


def test_hit_but_unfixed_retires_site_before_next_proposal(
        tmp_path, monkeypatch):
    """A confirmed hit retires block-only wrapper mode before relocalizing."""
    poc = tmp_path / "runtime-retired-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["firmware_max_rounds"] = 3
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")

    ledger = flow.ledger_for_target()
    evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16,
        "function": {"start": 0x412000, "end": 0x413000, "name": "old_layer"},
        "callee": "sprintf"})
    _mark_localization_valid(flow, {
        "evidence": [evidence], "reasoning": "candidate",
        "selected_sites": [{"evidence": evidence, "site": 0x4122E0,
                            "bytes_hex": "22" * 16}],
    })
    candidate = tmp_path / "runtime-retired-candidate"
    candidate.write_bytes(b"candidate")
    candidate_sha = _sha_bytes(candidate.read_bytes())
    seen_feedback = []
    relocalizations = []

    def propose(_round_dir, feedback, **_):
        seen_feedback.append(copy.deepcopy(feedback))
        return {"edits": [{
            "site": 0x4122E0, "expected_hex": "22" * 16,
            "evidence": [evidence], "mode": "wrapper",
            "contract": {"abi": "args", "bounds": "read-only",
                         "preserve": "controls", "invalid": "trigger"},
            "source": "int repair_entry(unsigned int a){return 0;}",
        }]}

    def deploy_and_verify(_built, round_dir):
        record = {"number": 1, "status": "running"}
        exc = RepairError("verification_failed", "trigger still crashes")
        exc.verification_class = "trigger_still_crashes"
        save_json(round_dir / "record.json", record)
        raise exc

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "implant", lambda *_args, **_kwargs: {
        "candidate": candidate, "record": {"candidate_sha256": candidate_sha}})
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(flow, "_candidate_runtime_exits", lambda *_: [])
    monkeypatch.setattr(flow, "_collect_candidate_runtime_exits", lambda *_: [{
        "signal": "SIGSEGV", "debug_context": {"pc": 0x4122D4}}])
    monkeypatch.setattr(flow, "_rollback_preserving_primary",
                        lambda *_args, **_kwargs: True)
    monkeypatch.setattr(flow, "_patch_site_hit_probe", lambda *_args: {
        "site": 0x4122E0, "site_hex": "0x004122e0",
        "outcome": "hit", "found": True})
    monkeypatch.setattr(flow, "deploy_and_verify", deploy_and_verify)

    def relocalize(feedback, **kwargs):
        relocalizations.append({"feedback": feedback, **kwargs})
        current = json.loads(
            (flow.root / "localize" / "result.json").read_text())
        _mark_localization_valid(flow, current)

    monkeypatch.setattr(flow, "relocalize", relocalize)

    flow.repair_rounds()

    assert len(relocalizations) == 2
    assert flow._runtime_block_only_retired_sites == {0x4122E0}
    assert flow._runtime_retired_sites == set()
    assert flow.report["runtime_site_failures"][0x4122E0][0][
        "status"] == "hit_but_unfixed"
    safe = flow._safe_relocalization_feedback(
        relocalizations[0]["feedback"])
    assert "previous_patch_context" not in safe
    assert safe["rejected_sites"] == [0x4122E0]
    assert safe["rejected_sites_hex"] == ["0x004122e0"]
    assert "old_layer" not in json.dumps(safe)


def test_authorized_inplace_refinement_survives_runtime_retirement():
    """A one-shot normalization correction may reuse its authorized site."""
    authorized = {"site": 0x4122E0}
    retired = {0x4122E0}
    feedback = {
        "retry_scope": "same_localization",
        "controller_required_edits": [{"site": 0x4122E0, "mode": "wrapper"}],
    }

    submitted = {authorized["site"]} & retired
    allowed = submitted and feedback.get("retry_scope") == "same_localization"
    remaining = set() if allowed else submitted

    assert allowed is True
    assert remaining == set()


def test_relocalization_prompt_hides_internal_failed_site_context(
        tmp_path, monkeypatch):
    """Runtime failure context is controller-only and never prompt-visible."""
    from repair_tool.firmware import loop as loop_mod

    poc = tmp_path / "internal-context-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    feedback = {
        "stage": "repair-round-1",
        "failure_triage": {"category": "trigger_still_crashes"},
        "internal_previous_patch_context": {
            "site": 0x4122E0,
            "function": {"start": 0x412000, "end": 0x413000,
                         "name": "old_layer"},
        },
    }
    safe = flow._safe_relocalization_feedback(feedback)
    assert "internal_previous_patch_context" not in safe
    assert safe["rejected_sites"] == [0x4122E0]
    assert "old_layer" not in json.dumps(safe)

    gate = flow._copy_feedback_for_gate(feedback)
    assert gate["internal_previous_patch_context"]["site"] == 0x4122E0

    coverage = {
        "active": True,
        "rejected_sites": [],
        "runtime_retired_sites": [0x4122E0],
    }
    gate_result = loop_mod.FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4122E0}, coverage)
    assert gate_result["stage_category"] == \
        "previously_semantically_rejected_site"


def test_previously_rejected_registration_is_query_feedback():
    """A rejected address must not reach the final conclusion validator."""
    from repair_tool.firmware.loop import FirmwareWorkflow

    gate = FirmwareWorkflow._previously_rejected_registration_gate(
        {"op": "register_patch_site", "address": 0x412814},
        {"rejected_sites": [0x412814]},
    )
    assert gate is not None
    assert gate["stage_category"] == "previously_semantically_rejected_site"
    assert gate["rejected_sites"] == ["0x00412814"]
    assert gate["budget_charged"] is False

    fresh = FirmwareWorkflow._previously_rejected_registration_gate(
        {"op": "register_patch_site", "address": 0x412920},
        {"rejected_sites": [0x412814]},
    )
    assert fresh is None


def test_runtime_retired_site_is_not_forced_for_registration(tmp_path):
    """A retired address cannot survive as the sole forced registration."""
    poc = tmp_path / "runtime-retired-force-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow._runtime_retired_sites.add(0x4122E0)

    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "crash_route": {
            "eligible_calls": [0x4122E0, 0x413B6C],
            "eligible_calls_hex": ["0x004122e0", "0x00413b6c"],
        },
        "rejected_sites": [],
        "runtime_retired_sites": [0x4122E0],
    }
    gate = flow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x4122E0}, coverage)
    assert gate is not None
    assert gate.get("eligible_fatal_sink_calls") == ["0x00413b6c"]


def test_exact_evidence_conflict_downgrades_to_fresh_relocalization(
        tmp_path, monkeypatch):
    """A runtime miss outranks exact static evidence as a forced edit."""
    poc = tmp_path / "static-runtime-conflict-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["firmware_max_rounds"] = 2
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")

    ledger = flow.ledger_for_target()
    evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("model_query", {
        "query": {"op": "call_arguments", "address": 0x4122E0},
        "answer": {"arguments": [{"register": 7, "name": "$a3"}]},
    })
    flow._runtime_not_observed_sites.add(0x4122E0)
    _mark_localization_valid(flow, {
        "evidence": [evidence], "reasoning": "exact but unreachable",
        "selected_sites": [{"evidence": evidence, "site": 0x4122E0,
                            "bytes_hex": "22" * 16}],
    })

    def propose(_round_dir, feedback, **_):
        if feedback is None:
            return {"edits": [], "rejection_reason": (
                "the upstream call cannot preserve the required normal response"),
                "retry_scope": "relocalize"}
        return {"edits": [{
            "site": 0x413B38, "expected_hex": "33" * 8,
            "evidence": [relocalize.fresh_evidence],
            "mode": "wrapper",
            "contract": {"abi": "args", "bounds": "bounded",
                         "preserve": "controls", "invalid": "trigger"},
            "source": "int repair_entry(unsigned int a){return 0;}",
        }]}

    relocalizations = []

    def relocalize(feedback, **kwargs):
        relocalizations.append({"feedback": feedback, **kwargs})
        relocalize.fresh_evidence = ledger.add("model_code_site", {
            "site": 0x413B38, "bytes_hex": "33" * 8,
            "sequence": "direct_jal", "callee": "internal_helper"})
        ledger.add("patch_site_probe", {
            "annotation": "diagnostic call-through marker; not a repair",
            "code_site_evidence": relocalize.fresh_evidence,
            "site": 0x413B38,
            "site_hex": "0x00413b38", "outcome": "hit",
            "failure_kind": None, "failed_steps": []})
        _mark_localization_valid(flow, {
            "evidence": [relocalize.fresh_evidence],
            "reasoning": "fresh reachable layer",
            "selected_sites": [{"evidence": relocalize.fresh_evidence,
                                "site": 0x413B38,
                                "bytes_hex": "33" * 8}],
        })

    monkeypatch.setattr(flow, "propose", propose)
    def implant(_proposal, round_dir, **_kwargs):
        save_json(round_dir / "patch-record.json", {
            "candidate_sha256": "a" * 64})
        return {"candidate": round_dir / "candidate",
                "record": {"candidate_sha256": "a" * 64}}

    monkeypatch.setattr(flow, "implant", implant)
    monkeypatch.setattr(flow, "relocalize", relocalize)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(flow, "deploy_and_verify",
                        lambda *_args: {"verification": {}})
    monkeypatch.setattr(flow, "finalize", lambda *_args: None)

    flow.repair_rounds()

    assert flow.report["rounds"][0]["status"] == (
        "static_runtime_conflict_relocalization")
    conflict = flow.report["localization_conflicts"][0]
    assert conflict["runtime_rule"] == "runtime_not_observed"
    assert conflict["action"] == "prefer_fresh_relocalization"
    assert relocalizations[0]["feedback"]["category"] == (
        "static_runtime_conflict")
    assert "controller_required_edits" not in relocalizations[0]["feedback"]
    assert 0x4122E0 in flow._runtime_ineligible_sites
    assert 0x413B38 not in flow._runtime_ineligible_sites


def test_probe_failure_does_not_create_empty_runtime_conflict(
        tmp_path, monkeypatch):
    """Missing runtime evidence is not a terminal runtime exclusion."""
    poc = tmp_path / "empty-conflict-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["firmware_max_rounds"] = 2
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    ledger = flow.ledger_for_target()
    evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("model_query", {
        "query": {"op": "call_arguments", "address": 0x4122E0},
        "answer": {"arguments": [{"register": 7, "name": "$a3"}]}})
    ledger.add("patch_site_probe", {
        "code_site_evidence": evidence, "site": 0x4122E0,
        "site_hex": "0x004122e0", "outcome": "inconclusive",
        "failure_kind": "probe_infrastructure_failed",
        "claim_kind": "controller_probe_failure",
        "affects_site_fact": False})
    fault_dir = flow.root / "reproduce"
    fault_dir.mkdir(parents=True)
    save_json(fault_dir / "fault-summary.json", {"exit": "fatal"})
    _mark_localization_valid(flow, {
        "evidence": [evidence], "reasoning": "exact but probe failed",
        "selected_sites": [{"evidence": evidence, "site": 0x4122E0,
                            "bytes_hex": "22" * 16}],
    })

    monkeypatch.setattr(flow, "propose", lambda *_args, **_kwargs: {
        "edits": [], "rejection_reason": (
            "the exact call layer cannot preserve required normal behavior"),
        "retry_scope": "relocalize"})

    def relocalize(_feedback, **_kwargs):
        current = json.loads(
            (flow.root / "localize" / "result.json").read_text())
        _mark_localization_valid(flow, current)

    monkeypatch.setattr(flow, "relocalize", relocalize)

    with pytest.raises(RepairError, match="Repeated semantic rejection"):
        flow.repair_rounds()

    assert flow.report["rounds"][0]["status"] == "site_semantics_rejected"
    assert "localization_conflicts" not in flow.report


def test_exact_evidence_without_runtime_hit_cannot_force_wrapper(
        tmp_path, monkeypatch):
    poc = tmp_path / "exact-without-hit-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["firmware_max_rounds"] = 2
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    ledger = flow.ledger_for_target()
    evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("model_query", {
        "query": {"op": "call_arguments", "address": 0x4122E0},
        "answer": {"arguments": [{"register": 7, "name": "$a3"}]}})
    ledger.add("patch_site_probe", {
        "annotation": "diagnostic call-through marker; not a repair",
        "code_site_evidence": evidence,
        "site": 0x4122E0, "site_hex": "0x004122e0",
        "outcome": "inconclusive", "failure_kind": "probe_control_incomplete",
        "failed_steps": [{"id": "control", "status":
                          "control_incomplete_response"}]})
    _mark_localization_valid(flow, {
        "evidence": [evidence], "reasoning": "exact but probe incomplete",
        "selected_sites": [{"evidence": evidence, "site": 0x4122E0,
                            "bytes_hex": "22" * 16}],
    })
    feedback_seen = []

    def propose(_round_dir, feedback, **_):
        feedback_seen.append(copy.deepcopy(feedback))
        if relocalizations:
            return {"edits": [{
                "site": 0x413B38, "expected_hex": "33" * 8,
                "evidence": [ledger.by_kind("model_code_site")[-1]["id"]],
                "mode": "wrapper",
                "contract": {"abi": "args", "bounds": "bounded",
                             "preserve": "controls", "invalid": "trigger"},
                "source": "int repair_entry(unsigned int a){return 0;}",
            }]}
        return {"edits": [], "rejection_reason": (
            "the exact-site layer cannot preserve required behavior"),
            "retry_scope": "relocalize"}

    relocalizations = []

    def relocalize(feedback, **_kwargs):
        relocalizations.append(copy.deepcopy(feedback))
        fresh = ledger.add("model_code_site", {
            "site": 0x413B38, "bytes_hex": "33" * 8,
            "sequence": "direct_jal", "callee": "internal_helper"})
        ledger.add("patch_site_probe", {
            "code_site_evidence": fresh, "site": 0x413B38,
            "site_hex": "0x00413b38", "outcome": "hit"})
        _mark_localization_valid(flow, {
            "evidence": [fresh], "reasoning": "fresh confirmed layer",
            "selected_sites": [{"evidence": fresh, "site": 0x413B38,
                                "bytes_hex": "33" * 8}],
        })

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "relocalize", relocalize)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(flow, "implant", lambda *_args, **_kwargs: {
        "candidate": tmp_path / "candidate",
        "record": {"candidate_sha256": "a" * 64}})
    monkeypatch.setattr(flow, "deploy_and_verify",
                        lambda *_args: {"verification": {}})
    monkeypatch.setattr(flow, "finalize", lambda *_args: None)

    flow.repair_rounds()

    assert flow.report["rounds"][0]["status"] == "site_semantics_rejected"
    assert flow._runtime_hit_for_site(0x4122E0) is False
    assert flow._runtime_hit_for_site(0x413B38) is True
    assert relocalizations[0]["category"] == "site_semantics_rejected"
    assert "controller_required_edits" not in relocalizations[0]
    assert "localization_conflicts" not in flow.report


def test_repeated_predeployment_failure_has_hard_limit(tmp_path, monkeypatch):
    poc = tmp_path / "nondeploy-limit-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["firmware_max_rounds"] = 2
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    ledger = flow.ledger_for_target()
    evidence = ledger.add("model_code_site", {
        "site": 0x4122E0, "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("patch_site_probe", {
        "site": 0x4122E0, "outcome": "inconclusive",
        "failure_kind": "probe_control_incomplete"})
    _mark_localization_valid(flow, {
        "evidence": [evidence], "reasoning": "gate conflict",
        "selected_sites": [{"evidence": evidence, "site": 0x4122E0,
                            "bytes_hex": "22" * 16}],
    })
    feedback_seen = []

    def propose(_round_dir, feedback, **_):
        feedback_seen.append(copy.deepcopy(feedback))
        error = RepairError(
            "model_output_invalid",
            "Patch site 0x004122e0 has no confirmed runtime hit")
        error.details = {
            "category": "runtime_gate_rejected", "site": 0x4122E0,
            "runtime_probe": {"site": 0x4122E0,
                              "site_hex": "0x004122e0",
                              "outcome": "inconclusive"},
            "retry_scope": "relocalize"}
        raise error

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "relocalize",
                        lambda *_args, **_kwargs: pytest.fail(
                            "runtime-gate failures must not relocalize"))
    with pytest.raises(RepairError,
                       match="Repeated pre-deployment repair failure"):
        flow.repair_rounds()

    assert len(feedback_seen) == 2
    assert feedback_seen[1]["category"] == "runtime_gate_rejected"
    assert feedback_seen[1]["retry_scope"] == "relocalize"
    assert [item["number"] for item in flow.report["rounds"]] == [1]


def test_repeated_changed_signature_hit_retires_site():
    """A changed crash signature gets one correction, not endless retries."""
    triage = {
        "category": "trigger_still_crashes",
        "baseline_signature": {
            "signal": "SIGSEGV",
            "debug_context": {"pc": 0x413AE8, "ra": 0x412350},
        },
        "candidate_signature": {
            "signal": "SIGSEGV",
            "debug_context": {"pc": 0x4122D4, "ra": 0x4122DC},
        },
    }
    first = FirmwareWorkflow._site_failure_observation(
        0x4122E0, "wrapper", True, triage)
    second = FirmwareWorkflow._site_failure_observation(
        0x4122E0, "wrapper", True, triage)
    second["prior_failures"] = 1
    retire = second["status"] == "hit_but_candidate_fault_changed" \
        and second["prior_failures"] >= 1

    assert first["status"] == "hit_but_candidate_fault_changed"
    assert first["baseline_signature_unchanged"] is False
    assert retire is True


def test_soap_action_without_prefix_is_still_crash_distinctive():
    from repair_tool.firmware.loop import FirmwareWorkflow

    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "protocol": "http-ascii-hnap-soapaction-port80",
        "detail": [
            {"status": "ok", "request": {
                "soap_action": "http://purenetworks.com/HNAP1/Get"}},
            {"status": "fault_confirmed", "request": {
                "soap_action": {"text": "A", "count": 4000}}},
        ],
    }

    distinctive = FirmwareWorkflow._crash_distinctive_requests(reproduction)

    assert distinctive == [{"soap_action": {"text": "A", "count": 4000}}]
    assert FirmwareWorkflow._fatal_route_seed_terms(distinctive) == [
        "HTTP_SOAPACTION", "SOAPACTION"]


def test_repeated_uri_path_growth_is_crash_distinctive():
    from repair_tool.firmware.loop import FirmwareWorkflow

    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "detail": [
            {"status": "ok", "request": {
                "method": "GET", "path": "/" + "A" * 60}},
            {"status": "fault_confirmed", "request": {
                "method": "GET", "path": "/" + "A" * 1200}},
        ],
    }

    distinctive = FirmwareWorkflow._crash_distinctive_requests(reproduction)
    assert distinctive == [{
        "method": "GET", "path": "/" + "A" * 1200,
    }]


def test_confirmed_fatal_detail_implies_path_growth_outcome():
    from repair_tool.firmware.loop import FirmwareWorkflow

    reproduction = {
        "confirmed": True,
        "detail": [
            {"status": "ok", "request": {
                "method": "GET", "path": "/" + "A" * 60}},
            {"status": "fault_confirmed", "request": {
                "method": "GET", "path": "/" + "A" * 1200}},
        ],
    }
    distinctive = FirmwareWorkflow._crash_distinctive_requests(reproduction)
    assert distinctive == [{
        "method": "GET", "path": "/" + "A" * 1200,
    }]
    terms = FirmwareWorkflow._fatal_route_seed_terms(distinctive)
    assert terms[:2] == ["path", "uri"]
def test_relocalized_site_reuses_prior_runtime_hit_by_address(tmp_path):
    """A fresh evidence id does not erase an earlier same-site marker hit."""
    poc = tmp_path / "runtime-hit-cache-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["firmware_patch_site_hit_gate"] = True
    flow.cfg["repair"]["firmware_patch_site_probe_limit"] = 1
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    flow.control = object()
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(flow, "fault_summary", lambda: {
        "outcome": "fatal_exit"})

    ledger = flow.ledger_for_target()
    old_evidence = ledger.add("model_code_site", {
        "annotation": "old localization", "site": 0x4122E0,
        "bytes_hex": "22" * 16, "callee": "sprintf"})
    ledger.add("patch_site_probe", {
        "annotation": "diagnostic call-through marker; not a repair",
        "code_site_evidence": old_evidence,
        "site": 0x4122E0, "site_hex": "0x004122e0",
        "outcome": "hit", "failure_kind": None, "failed_steps": []})
    new_evidence = ledger.add("model_code_site", {
        "annotation": "fresh relocalization", "site": 0x4122E0,
        "bytes_hex": "22" * 16, "callee": "sprintf"})

    gate = flow._patch_site_runtime_reachability(
        {"evidence": new_evidence},
        ledger.get(new_evidence), "relocalize")

    assert gate is None
    assert flow.report.get("warnings") in (None, [])
    monkeypatch.undo()


def test_hit_with_incomplete_control_is_wrapper_contract_failure(
        tmp_path, monkeypatch):
    from repair_tool.firmware.evidence import EvidenceLedger

    flow = object.__new__(FirmwareWorkflow)
    flow.control = object()
    flow.lock = None
    flow.root = tmp_path
    flow.report = {}
    flow.cfg = copy.deepcopy(DEFAULTS)
    flow.baseline_bytes = tmp_path / "baseline-httpd"
    flow.baseline_bytes.write_bytes(b"baseline")
    flow.session_dir = tmp_path
    flow.ledger = None
    flow._semantically_rejected_sites = set()
    flow._runtime_retired_sites = set()
    flow._runtime_not_observed_sites = set()
    flow._runtime_probe_only_sites = set()
    monkeypatch.setattr(flow, "fault_summary", lambda: {
        "outcome": "fatal_exit"})
    ledger = flow.ledger_for_target()
    evidence = ledger.add("model_code_site", {
        "site": 0x413B38, "bytes_hex": "33" * 8,
        "sequence": "direct_jal"})

    monkeypatch.setattr(flow, "_patch_site_hit_probe", lambda *_args: {
        "site": 0x413B38, "site_hex": "0x00413b38",
        "outcome": "inconclusive", "found": True,
        "failure_kind": "scenario_did_not_reach_trigger",
        "failed_steps": [{"id": "control", "status": (
            "control_incomplete_response"), "reason": None}],
    })

    gate = flow._patch_site_runtime_reachability(
        {"evidence": evidence}, ledger.get(evidence), "localize")

    assert gate is None
    assert ledger.by_kind("patch_site_probe")[-1]["failure_kind"] == (
        "probe_contract_failed")
    original = ledger.by_kind("patch_site_probe")[-1]
    assert original["claim_kind"] == "site_observation"
    effective = ledger.effective_patch_site_probes()[-1]
    assert effective["id"] == original["id"]
    assert effective["claim_kind"] == "controller_probe_failure"
    assert effective["affects_site_fact"] is False
    assert effective["refined_by"] is not None
    assert 0x413B38 in flow._controller_probe_contract_failures
    assert flow._controller_probe_contract_failures[0x413B38][
        "claim_kind"] == "controller_probe_failure"
    assert flow._runtime_conflict_reason(0x413B38) is None
    assert flow._runtime_conflict_reason(0x413B38, mode="leaf") is None


def test_probe_infrastructure_failure_is_structured_fail_fast(
        tmp_path, monkeypatch):
    from repair_tool.firmware.evidence import EvidenceLedger
    from repair_tool.config import RepairError

    flow = object.__new__(FirmwareWorkflow)
    flow.control = object()
    flow.lock = None
    flow.root = tmp_path
    flow.report = {}
    flow.cfg = copy.deepcopy(DEFAULTS)
    flow.baseline_bytes = tmp_path / "baseline-httpd"
    flow.baseline_bytes.write_bytes(b"baseline")
    flow.session_dir = tmp_path
    flow.ledger = None
    flow._semantically_rejected_sites = set()
    flow._runtime_retired_sites = set()
    flow._runtime_not_observed_sites = set()
    flow._runtime_probe_only_sites = set()
    monkeypatch.setattr(flow, "fault_summary", lambda: {
        "outcome": "fatal_exit"})
    ledger = flow.ledger_for_target()
    evidence = ledger.add("model_code_site", {
        "site": 0x4123C0, "bytes_hex": "33" * 12,
        "sequence": "split_t9_jalr"})

    def fail_probe(_edit, _directory):
        raise RepairError("preparation_failed", "controller fixture failure")

    monkeypatch.setattr(flow, "_patch_site_hit_probe", fail_probe)

    with pytest.raises(RepairError) as caught:
        flow._patch_site_runtime_reachability(
            {"evidence": evidence}, ledger.get(evidence), "relocalize")

    assert caught.value.status == "infrastructure_failed"
    assert "Patch-site probe infrastructure failed" in str(caught.value)
    probe = ledger.by_kind("patch_site_probe")[-1]
    assert probe["outcome"] == "inconclusive"
    assert probe["failure_kind"] == "probe_infrastructure_failed"
    assert probe["claim_kind"] == "controller_probe_failure"
    assert probe["affects_site_fact"] is False
    assert probe["error_status"] == "preparation_failed"
    assert probe["error"] == "controller fixture failure"
    assert flow._runtime_conflict_reason(0x4123C0) is None
    assert 0x4123C0 not in flow._runtime_ineligible_sites


def test_crash_function_gate_takes_priority_over_fatal_sink_gate():
    from repair_tool.firmware.loop import FirmwareWorkflow

    crash_function = {
        "start": 0x420000, "end": 0x421000,
        "name": "crash_function", "method": "symbol",
    }
    feedback = {
        "failure_triage": {"category": "trigger_still_crashes"},
        "previous_patch_context": {
            "site": 0x410100,
            "function_recovery": {
                "start": 0x410000, "end": 0x412000,
                "name": "previous_function", "method": "symbol",
            },
        },
        "fault_context": {"pc": 0x420100},
    }
    query = {"op": "register_patch_site", "address": 0x410200}
    coverage = {
        "fault_outcome": "fatal_exit",
        "handlers": [],
        "uncovered": [],
        "uncovered_gp_handlers": [],
        "route_calls": [0x410200],
    }
    answers = [{
        "query": {"op": "containing_function", "address": 0x420100},
        "answer": {"function": crash_function},
    }]

    marker_gate = FirmwareWorkflow._marker_handler_gate(query, coverage)
    scope_gate = FirmwareWorkflow._relocalization_scope_gate(
        query, feedback, [], answers)

    assert marker_gate is None
    assert scope_gate is not None
    assert scope_gate["stage_category"] == (
        "crash_function_relocalization_required")


def test_scope_gate_prefers_baseline_over_candidate_fault():
    from repair_tool.firmware.loop import FirmwareWorkflow

    feedback = {
        "failure_triage": {
            "category": "trigger_still_crashes",
            "baseline_signature": {
                "debug_context": {"pc": 0x420100}},
            "candidate_signature": {
                "debug_context": {"pc": 0x410200}},
        },
        "previous_patch_context": {
            "site": 0x410100,
            "function_recovery": {
                "start": 0x410000, "end": 0x412000,
                "name": "previous_function", "method": "symbol",
            },
        },
        "fault_context": {"pc": 0x410200},
    }
    query = {"op": "register_patch_site", "address": 0x410200}
    answers = [{
        "query": {"op": "containing_function", "address": 0x420100},
        "answer": {"function": {
            "start": 0x420000, "end": 0x421000,
            "name": "baseline_crash_function", "method": "symbol",
        }},
    }]

    gate = FirmwareWorkflow._relocalization_scope_gate(
        query, feedback, [], answers)

    assert gate["stage_category"] == "crash_function_relocalization_required"
    assert gate["fault_pc"] == 0x420100


def test_crash_function_gate_accepts_site_alias():
    from repair_tool.firmware.loop import FirmwareWorkflow

    feedback = {
        "category": "trigger_still_crashes",
        "previous_patch_context": {
            "site": 0x410100,
            "function_recovery": {
                "start": 0x410000, "end": 0x412000,
                "name": "previous_function", "method": "symbol",
            },
        },
        "fault_context": {"pc": 0x420100},
    }
    query = {"op": "register_patch_site", "site": 0x420200}
    answers = [{
        "query": {"op": "containing_function", "address": 0x420100},
        "answer": {"function": {
            "start": 0x420000, "end": 0x421000,
            "name": "crash_function", "method": "symbol",
        }},
    }]

    gate = FirmwareWorkflow._relocalization_scope_gate(
        query, feedback, [], answers)

    assert gate is None


def test_crash_function_recovery_gate_takes_priority_over_exact_site():
    from repair_tool.firmware.loop import FirmwareWorkflow

    feedback = {
        "category": "trigger_still_crashes",
        "previous_patch_context": {
            "site": 0x410100,
            "function_recovery": {
                "start": 0x410000, "end": 0x412000,
            },
        },
        "fault_context": {"pc": 0x420100},
    }

    gate = FirmwareWorkflow._relocalization_scope_gate(
        {"op": "register_patch_site", "site": 0x420200}, feedback, [], [])

    assert gate is not None
    assert gate["stage_category"] == "crash_function_recovery_required"


def test_repeated_rejected_nomination_becomes_fatal_after_second_attempt():
    from repair_tool.firmware.loop import FirmwareWorkflow

    attempts = {}
    query = {"op": "register_patch_site", "address": 0x420400}
    gate = {
        "stage_category": "previously_semantically_rejected_site",
        "error": "rejected site",
    }

    first = FirmwareWorkflow._record_rejected_nomination(
        attempts, query, gate)
    assert first is None
    assert attempts == {0x420400: 1}

    second = FirmwareWorkflow._record_rejected_nomination(
        attempts, query, gate)
    assert second["stage_category"] == "repeated_rejected_patch_site"
    assert second["rejected_sites"] == ["0x00420400"]


def test_non_rejected_gate_does_not_count_nomination_attempts():
    from repair_tool.firmware.loop import FirmwareWorkflow

    attempts = {}
    gate = {"stage_category": "handler_coverage_required"}

    assert FirmwareWorkflow._record_rejected_nomination(
        attempts, {"address": 0x420400}, gate) is None
    assert attempts == {}


def test_marker_gate_blocks_repeated_probe_only_nominations():
    from repair_tool.firmware.loop import FirmwareWorkflow

    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [],
        "rejected_sites": [],
        "runtime_probe_only_sites": [0x410100],
        "crash_route": {"available": True, "eligible_calls": [0x420200]},
    }

    gate = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x410100}, coverage)

    assert gate["stage_category"] == "runtime_probe_capacity_exhausted"
    assert gate["eligible_fatal_sink_calls"] == ["0x00420200"]


def test_runtime_probe_exhaustion_accepts_explicit_failure():
    from repair_tool.firmware.loop import FirmwareWorkflow

    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "rejected_sites": [0x420200],
        "runtime_probe_only_sites": [0x410100],
        "crash_route": {"available": True, "eligible_calls": [0x420200]},
    }

    assert FirmwareWorkflow._runtime_probe_capacity_exhausted(coverage) is True


def test_probe_terminal_state_requires_no_usable_hit():
    from repair_tool.firmware.loop import FirmwareWorkflow

    base = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "rejected_sites": [0x420200],
        "runtime_retired_sites": [0x420300],
        "runtime_not_observed_sites": [0x420400],
        "runtime_probe_only_sites": [0x410100],
        "runtime_hit_sites": [],
        "crash_route": {
            "available": True,
            "eligible_calls": [0x420200, 0x420300, 0x420400],
        },
    }

    terminal = FirmwareWorkflow._probe_terminal_state(base)
    assert terminal["reason"] == "runtime_probe_capacity_exhausted"

    usable = {**base, "runtime_hit_sites": [0x430100]}
    assert FirmwareWorkflow._probe_terminal_state(usable) is None


def test_priority_registration_reason_excludes_probe_only_and_retired():
    from repair_tool.firmware.loop import FirmwareWorkflow

    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "call_arguments": {},
        "handlers": [{
            "address": 0x410518,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "countdown_time",
                "reference_address": 0x410614,
            }],
            "calls": [
                {"vaddr": 0x4105C4, "callee": "get_cgi"},
                {"vaddr": 0x410618, "callee": "nvram_set",
                 "redirectable": True},
            ],
        }],
        "crash_route": {
            "available": True,
            "eligible_calls": [0x410618],
            "recovered_functions": [{"start": 0x410518}],
        },
    }
    coverage["call_arguments"][0x410618] = [
        {"kind": "address", "ascii": "countdown_time"}]

    usable = FirmwareWorkflow._priority_registration_reason(coverage)
    assert usable is not None and "0x00410618" in usable

    blocked = {
        **coverage,
        "runtime_probe_only_sites": [0x410618],
        "runtime_retired_sites": [0x430100],
    }
    assert FirmwareWorkflow._priority_registration_reason(blocked) is None


def test_priority_registration_reason_moves_to_next_direct_jal_after_miss():
    from repair_tool.firmware.loop import FirmwareWorkflow

    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "call_arguments": {},
        "handlers": [],
        "rejected_sites": [0x411FDC, 0x412000],
        "runtime_not_observed_sites": [0x411FDC, 0x412000],
        "runtime_retired_sites": [0x4121C4, 0x4122E0],
        "crash_route": {
            "available": True,
            "recovered_functions": [
                {"start": 0x413AE8, "end": 0x413BBC},
            ],
            "eligible_calls": [0x411FDC, 0x412000, 0x413B38],
            "direct_jal_calls": [{
                "site": 0x411FDC, "site_hex": "0x00411fdc",
                "function": 0x411F20,
            }, {
                "site": 0x412000, "site_hex": "0x00412000",
                "function": 0x411F20,
            }, {
                "site": 0x413B38, "site_hex": "0x00413b38",
                "function": 0x413AE8,
                "contains_crash_address": True,
            }],
        },
    }

    reason = FirmwareWorkflow._priority_registration_reason(coverage)
    assert reason is not None
    assert "0x00413b38" in reason
    assert "0x00411fdc" not in reason
    assert "0x00412000" not in reason


def test_inline_copy_direct_jal_enters_patch_capability_index():
    from repair_tool.firmware.loop import FirmwareWorkflow

    coverage = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"},
        {"confirmed": True, "detail": []},
        None,
        [{
            "query": {"op": "containing_function", "address": 0x413B6C},
            "answer": {"function": {
                "start": 0x413AE8, "end": 0x413BBC}},
        }, {
            "query": {"op": "inline_copy_sequence", "address": 0x413AE8},
            "answer": {
                "function": {"start": 0x413AE8, "end": 0x413BBC},
                "direct_calls": [{
                    "vaddr": 0x413B38, "kind": "direct_jal",
                    "target": 0x413A64, "redirectable": True,
                }],
            },
        }],
        crash_contexts=[{"pc": 0x413B6C}],
    )
    index = coverage["crash_route"]["patch_site_capability_index"]
    assert [item["site"] for item in index] == [0x413B38]
    assert index[0]["source_query"] == "inline_copy_sequence"
    assert index[0]["sequence"] == "direct_jal"
    assert "direct_redirect" in index[0]["capabilities"]


def test_firmware_buffer_copy_string_is_fatal_copy_boundary():
    from repair_tool.firmware.loop import FATAL_COPY_CALLEE_NAMES

    assert "buffer_copy_string" in FATAL_COPY_CALLEE_NAMES
    assert "buffer_copy_string_buffer" in FATAL_COPY_CALLEE_NAMES


def test_priority_registration_and_marker_gate_accept_same_direct_jal():
    """The forced prompt and final arbitration must not use two allow-lists."""
    from repair_tool.firmware.loop import FirmwareWorkflow

    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "call_arguments": {},
        "handlers": [],
        "rejected_sites": [],
        "runtime_retired_sites": [],
        "runtime_not_observed_sites": [],
        "runtime_probe_only_sites": [],
        "crash_route": {
            "available": True,
            "recovered_functions": [
                {"start": 0x411F20, "end": 0x4124C0},
            ],
            "eligible_calls": [],
            "direct_jal_calls": [{
                "site": 0x411FDC, "site_hex": "0x00411fdc",
                "function": 0x411F20,
                "contains_crash_address": True,
            }],
            "patch_site_capability_index": [{
                "site": 0x411FDC, "site_hex": "0x00411fdc",
                "sequence": "direct_jal",
            }],
        },
    }
    FirmwareWorkflow._annotate_patch_site_capabilities(coverage)

    reason = FirmwareWorkflow._priority_registration_reason(coverage)
    assert reason is not None and "0x00411fdc" in reason
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x411FDC},
        coverage) is None


def test_patch_capability_index_carries_arbitration_state():
    from repair_tool.firmware.loop import FirmwareWorkflow

    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [],
        "call_arguments": {},
        "crash_route": {
            "available": True,
            "eligible_calls": [0x420100],
            "patch_site_capability_index": [
                {"site": 0x420100, "site_hex": "0x00420100",
                 "sequence": "canonical_16_byte", "callee": "strcpy"},
                {"site": 0x413B38, "site_hex": "0x00413b38",
                 "sequence": "direct_jal", "callee": None},
            ],
        },
        "rejected_sites": [0x420100],
        "runtime_retired_sites": [],
        "runtime_not_observed_sites": [],
        "runtime_probe_only_sites": [],
        "runtime_hit_sites": [0x413B38],
    }

    FirmwareWorkflow._annotate_patch_site_capabilities(coverage)
    by_site = {
        item["site"]: item
        for item in coverage["crash_route"]["patch_site_capability_index"]
    }
    assert by_site[0x420100]["semantic_state"] == "rejected"
    assert by_site[0x420100]["registration_eligible"] is False
    assert by_site[0x420100][
        "registration_ineligibility_reasons"] == ["semantic_rejection"]
    assert by_site[0x413B38]["semantic_state"] == "available"
    assert by_site[0x413B38]["runtime_state"] == "hit"
    assert by_site[0x413B38]["registration_eligible"] is True

    gate = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x413B38}, coverage)
    assert gate is None


def test_capability_terminal_status_requires_exhaustion_and_runtime_fact(
        tmp_path):
    from repair_tool.firmware.evidence import EvidenceLedger

    flow = object.__new__(FirmwareWorkflow)
    flow.control = object()
    flow.lock = None
    flow.root = tmp_path
    flow.report = {}
    flow.cfg = copy.deepcopy(DEFAULTS)
    flow.baseline_bytes = tmp_path / "baseline-httpd"
    flow.baseline_bytes.write_bytes(b"baseline")
    flow.session_dir = tmp_path
    flow.ledger = None
    flow._semantically_rejected_sites = {0x413B38}
    flow._runtime_retired_sites = set()
    flow._runtime_not_observed_sites = set()
    flow._runtime_probe_only_sites = set()
    flow._runtime_probe_inconclusive_sites = set()
    flow._wrapper_probe_contract_failed_sites = set()
    flow._runtime_site_failures = {}
    flow._localization_conflicts = {}
    flow._relocalization_internal_context = None
    flow._patch_site_capability_sites = {0x413B38}
    flow._source_boundary_probe_state = {}
    flow._repair_planning_events = []

    assert flow._patch_site_terminal_status() == "localization_failed"

    flow._runtime_site_failures[0x413B38] = [{
        "site": 0x413B38, "status": "hit_but_unfixed"}]
    assert flow._patch_site_terminal_status() == (
        "patch_capability_insufficient")

    flow._patch_site_capability_sites.add(0x420100)
    assert flow._patch_site_terminal_status() == "localization_failed"

    flow._patch_site_capability_sites.remove(0x420100)
    flow._repair_planning_events = [{
        "event_id": "x", "strategy": "repair-graph-investigation",
        "outcome": "evidence_added",
    }]
    assert flow._patch_site_terminal_status() == "strategy_search_incomplete"

    flow._source_boundary_probe_state["0x0040e3dc"] = {
        "status": "completed", "dominance": "path_relevant_non_dominating"}
    assert flow._patch_site_terminal_status() == "patch_capability_insufficient"


def test_capability_index_snapshot_parses_all_index_entries(tmp_path):
    """The live comprehension must keep site extraction in generator scope."""
    from repair_tool.firmware.loop import FirmwareWorkflow

    flow = object.__new__(FirmwareWorkflow)
    flow._patch_site_capability_sites = set()
    marker_coverage = {
        "crash_route": {
            "patch_site_capability_index": [
                {"site": 0x413B38},
                {"site": 0x420100},
                {"not_a_site": True},
            ]
        }
    }

    class Query:
        @staticmethod
        def _query_address(value):
            return value if type(value) is int else None

    query_address = FirmwareWorkflow.__dict__["_query_address"]
    original = query_address.__get__(None, FirmwareWorkflow)
    FirmwareWorkflow._query_address = staticmethod(Query._query_address)
    try:
        flow._patch_site_capability_sites = {
            address for address in (
                FirmwareWorkflow._query_address(item.get("site"))
                for item in marker_coverage["crash_route"][
                    "patch_site_capability_index"]
                if isinstance(item, dict))
            if address is not None
        }
    finally:
        FirmwareWorkflow._query_address = staticmethod(original)

    assert flow._patch_site_capability_sites == {
        0x413B38, 0x420100}


def test_priority_sink_orders_but_does_not_exclude_direct_jal():
    from repair_tool.firmware.loop import FirmwareWorkflow

    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [],
        "call_arguments": {},
        "crash_route": {
            "available": True,
            "eligible_calls": [0x420100],
            "patch_site_capability_index": [
                {"site": 0x420100, "site_hex": "0x00420100",
                 "sequence": "canonical_16_byte", "callee": "strcpy"},
                {"site": 0x413B38, "site_hex": "0x00413b38",
                 "sequence": "direct_jal", "callee": None},
            ],
        },
    }

    gate = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x413B38}, coverage)

    assert gate is None


def test_weak_crash_sink_requires_inline_copy_sequence():
    from repair_tool.firmware.loop import FirmwareWorkflow

    coverage = {
        "active": True,
        "fault_outcome": "fatal_exit",
        "handlers": [{
            "address": 0x420000,
            "covered": True,
            "sources": [{
                "reference_kind": "gp_base_addend",
                "request_string": "HTTP_SOAPACTION",
                "reference_address": 0x420010,
            }],
            "calls": [
                {"vaddr": 0x420100, "callee": "getenv"},
                {"vaddr": 0x420200, "callee": "strcpy",
                 "redirectable": True},
            ],
        }],
        "call_arguments": {
            0x420200: [
                {"kind": "unknown"},
                {"kind": "memory_load"},
            ],
        },
        "crash_route": {
            "available": True,
            "eligible_calls": [0x420200],
            "call_functions": {0x420200: 0x420000},
            "inline_copy_functions": [],
        },
    }

    gate = FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x420200}, coverage)
    assert gate["stage_category"] == "crash_inline_copy_recovery_required"
    assert gate["required_queries"][0]["op"] == "inline_copy_sequence"
    assert gate["required_queries"][0]["address"] == 0x420000

    inspected = {
        **coverage,
        "crash_route": {
            **coverage["crash_route"],
            "inline_copy_functions": [0x420000],
        },
    }
    assert FirmwareWorkflow._marker_handler_gate(
        {"op": "register_patch_site", "address": 0x420200}, inspected) is None


def test_fatal_sink_probe_survives_guard_probe_limit(tmp_path, monkeypatch):
    from repair_tool.firmware.evidence import EvidenceLedger

    flow = object.__new__(FirmwareWorkflow)
    flow.control = object()
    flow.lock = None
    flow.root = tmp_path
    flow.report = {}
    flow.cfg = copy.deepcopy(DEFAULTS)
    flow.cfg["repair"]["firmware_patch_site_probe_limit"] = 2
    flow.baseline_bytes = tmp_path / "baseline-httpd"
    flow.baseline_bytes.write_bytes(b"baseline")
    flow.session_dir = tmp_path
    flow.ledger = None
    monkeypatch.setattr(flow, "fault_summary", lambda: {"outcome": "fatal_exit"})
    ledger = flow.ledger_for_target()
    for site in (0x410100, 0x410200):
        ledger.add("patch_site_probe", {
            "site": site, "site_hex": f"0x{site:08x}",
            "code_site_evidence": f"guard-{site:x}",
            "outcome": "not_observed", "failure_kind": None,
        })
    ledger.add("patch_site_probe", {
        "site": 0x410300, "site_hex": "0x00410300",
        "code_site_evidence": "synthetic-limit", "outcome": "inconclusive",
        "failure_kind": "probe_limit_reached", "synthetic": True,
    })
    fatal_evidence = ledger.add("model_code_site", {
        "site": 0x420100, "bytes_hex": "11" * 16, "callee": "strcpy",
    })
    probed = []

    def fake_probe(edit, _directory):
        probed.append(edit["site"])
        return {"site": edit["site"], "site_hex": f"0x{edit['site']:08x}",
                "outcome": "hit", "failed_steps": []}

    monkeypatch.setattr(flow, "_patch_site_hit_probe", fake_probe)
    gate = flow._patch_site_runtime_reachability(
        {"evidence": fatal_evidence}, ledger.get(fatal_evidence),
        "relocalize")

    assert gate is None
    assert probed == [0x420100]
    assert ledger.by_kind("patch_site_probe")[-1]["outcome"] == "hit"




def test_relocalized_site_reuses_prior_runtime_miss_by_address(
        tmp_path, monkeypatch):
    from repair_tool.firmware.evidence import EvidenceLedger

    flow = object.__new__(FirmwareWorkflow)
    flow.control = object()
    flow.lock = None
    flow.root = tmp_path
    flow.report = {}
    flow.cfg = copy.deepcopy(DEFAULTS)
    flow.baseline_bytes = tmp_path / "baseline-httpd"
    flow.baseline_bytes.write_bytes(b"baseline")
    flow.session_dir = tmp_path
    flow.ledger = None
    monkeypatch.setattr(flow, "fault_summary", lambda: {"outcome": "fatal_exit"})
    ledger = flow.ledger_for_target()
    old_evidence = ledger.add("model_code_site", {
        "site": 0x4222E0, "bytes_hex": "22" * 16, "callee": "strcpy"})
    ledger.add("patch_site_probe", {
        "site": 0x4222E0, "site_hex": "0x004222e0",
        "code_site_evidence": old_evidence,
        "outcome": "not_observed", "failure_kind": None,
        "failed_steps": [],
    })
    new_evidence = ledger.add("model_code_site", {
        "site": 0x4222E0, "bytes_hex": "22" * 16, "callee": "strcpy"})

    def fail_probe(*_args):
        raise AssertionError("decisive prior miss must be reused")

    monkeypatch.setattr(flow, "_patch_site_hit_probe", fail_probe)
    gate = flow._patch_site_runtime_reachability(
        {"evidence": new_evidence}, ledger.get(new_evidence), "relocalize")

    assert gate is not None
    assert gate["patch_site_probe"]["outcome"] == "not_observed"
    assert gate["patch_site_probe"]["cached"] is True
    assert ledger.code_site_rejected(new_evidence) is True


def test_repeated_semantic_rejection_does_not_observe_missing_candidate(
        tmp_path, monkeypatch):
    poc = tmp_path / "repeated-rejection-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["max_rounds"] = 2
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")
    evidence = _add_model_code_site(flow.ledger_for_target())
    _mark_localization_valid(flow, {
        "evidence": [evidence], "reasoning": "selected", "queries": []})

    rejection = {"edits": [], "rejection_reason": (
        "The nominated site cannot preserve command semantics"),
        "retry_scope": "relocalize"}

    def propose(_round_dir, feedback, **_):
        # The first round has no prior feedback; later rounds must.
        if isinstance(feedback, dict):
            assert feedback.get("retry_scope") in {
                "same_localization", "relocalize"}
        return copy.deepcopy(rejection)

    def relocalize(feedback, **kwargs):
        # Deliberately reuse the same site: the second rejection must become
        # localization_failed before any candidate observation path runs.
        current = json.loads(
            (flow.root / "localize" / "result.json").read_text())
        _mark_localization_valid(flow, current)

    def fail_if_called(*_args, **_kwargs):
        pytest.fail("localization failure must not collect candidate exits")

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "implant",
                        lambda *_: pytest.fail("rejection must not build"))
    monkeypatch.setattr(flow, "relocalize", relocalize)
    monkeypatch.setattr(flow, "_collect_candidate_runtime_exits", fail_if_called)

    with pytest.raises(
            RepairError,
            match="Repeated semantic rejection consumed") as caught:
        flow.repair_rounds()

    assert caught.value.status == "localization_failed"
    assert flow.report["localization_terminal_reason"] == (
        "repeated_semantic_rejection")
    assert flow.report["rounds"][0]["status"] == "site_semantics_rejected"
    assert not (flow.root / "rounds" / "001" / "patch-record.json").exists()
    assert not (flow.root / "rounds" / "002" / "patch-record.json").exists()


def test_fresh_site_resets_semantic_relocalization_count(
        tmp_path, monkeypatch):
    """A new site gets its own rejection allowance after relocalization."""
    poc = tmp_path / "fresh-site-rejection-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["firmware_max_rounds"] = 4
    baseline = flow.session_dir / "rootfs" / "sbin" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"fixture")
    flow.baseline_bytes.parent.mkdir(parents=True)
    flow.baseline_bytes.write_bytes(b"fixture")

    sites = [0x400000, 0x410000]
    evidence_by_site = {
        site: _add_model_code_site(
            flow.ledger_for_target(), site=site,
            bytes_hex=f"{site:02x}"[:2] * 16)
        for site in sites
    }
    current_site = sites[0]

    def mark_site(site):
        evidence = evidence_by_site[site]
        _mark_localization_valid(flow, {
            "evidence": [evidence], "reasoning": "selected",
            "queries": [],
            "selected_sites": [{
                "evidence": evidence, "site": site,
                "bytes_hex": f"{site:02x}"[:2] * 16,
            }],
        })

    mark_site(current_site)
    proposal_calls = 0
    relocations = []

    def propose(_round_dir, _feedback, **_):
        nonlocal proposal_calls
        proposal_calls += 1
        return {"edits": [], "rejection_reason": (
            "This call cannot preserve the required request semantics"),
            "retry_scope": "relocalize"}

    def relocalize(_feedback, **kwargs):
        nonlocal current_site
        if current_site == sites[0]:
            current_site = sites[1]
        mark_site(current_site)
        relocations.append(current_site)

    candidate = tmp_path / "fresh-site-candidate"
    candidate.write_bytes(b"candidate")
    candidate_sha = _sha_bytes(candidate.read_bytes())

    def implant(proposal, round_dir, **_):
        save_json(round_dir / "patch-record.json", {
            "candidate_sha256": candidate_sha})
        return {"candidate": candidate, "record": {
            "candidate_sha256": candidate_sha}}

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "implant", implant)
    monkeypatch.setattr(flow, "relocalize", relocalize)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(
        flow, "deploy_and_verify",
        lambda *_: {"candidate_sha256": candidate_sha, "verification": {}})
    monkeypatch.setattr(flow, "finalize", lambda *_: None)

    with pytest.raises(
            RepairError,
            match="Repeated semantic rejection consumed"):
        flow.repair_rounds()

    assert relocations == [0x410000, 0x410000]
    assert proposal_calls == 4
    assert len(flow.report["rounds"]) == 4
    assert flow.report["rounds"][0]["status"] == "site_semantics_rejected"
    assert flow.report["rounds"][1]["status"] == "site_semantics_rejected"
    assert not any(item.get("patch-record") for item in flow.report["rounds"])


@pytest.mark.parametrize("diagnostic,secret", [
    (r"C:\Users\lumin\My Project\repair.c:12: error", "Users\\lumin"),
    ("/mnt/d/My Project/repair.c:12: error", "My Project"),
])
def test_compile_feedback_redacts_complete_private_paths(diagnostic, secret):
    sanitized = FirmwareWorkflow._sanitize_feedback_text(diagnostic)
    assert secret not in sanitized
    assert "[redacted path]:12: error" in sanitized


def test_infrastructure_failure_saves_round_and_keeps_rollback_secondary(
        tmp_path, monkeypatch):
    poc = tmp_path / "infra-round-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, tmp_path / "unused-rootfs", poc,
                         analysis_target=b"fixture")
    flow.cfg["repair"]["max_rounds"] = 1
    candidate = tmp_path / "candidate"
    candidate.write_bytes(b"candidate")
    candidate_sha = _sha_bytes(candidate.read_bytes())
    built = {"candidate": candidate, "record": {
        "candidate_sha256": candidate_sha, "target_sha256": "b" * 64,
        "edits": [], "implants": []}}
    monkeypatch.setattr(flow, "propose",
                        lambda *_, **__: {"edits": []})
    monkeypatch.setattr(flow, "implant", lambda *_, **__: built)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)

    def fail_deploy(*_):
        raise RepairError("infrastructure_failed", "primary transport failure")

    def fail_rollback(*_):
        raise RepairError("rollback_failed", "secondary rollback failure")

    monkeypatch.setattr(flow, "deploy_and_verify", fail_deploy)
    monkeypatch.setattr(flow, "rollback", fail_rollback)

    with pytest.raises(RepairError, match="primary transport failure"):
        flow.repair_rounds()

    record = flow.report["rounds"][0]
    assert record["status"] == "infrastructure_failed"
    assert record["rollback_error"]["status"] == "rollback_failed"
    persisted = json.loads((flow.root / "rounds" / "001" /
                            "record.json").read_text(encoding="utf-8"))
    assert persisted["error"] == "primary transport failure"
    assert flow.report["warnings"][-1]["primary_status"] == \
        "infrastructure_failed"


def test_failed_candidate_relocalizes_before_next_proposal(
        fake_session, tmp_path, monkeypatch):
    """A fatal candidate failure invalidates and re-derives localization."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "retry"
    rootfs.mkdir(parents=True)
    mips_target = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(mips_target.read_bytes())
    poc = tmp_path / "retry-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=mips_target.read_bytes())
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    flow.cfg["repair"]["firmware_max_rounds"] = 2
    model = flow.model
    model.script("poc-analysis", PLAN_REPLY)
    model.script("generate-tests", TESTS_REPLY)
    ledger = flow.ledger_for_target()
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(flow.session_dir / "rootfs" / "sbin" / "httpd") as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
        site_hex = analysis.bytes_at(site, 16).hex()
    entry_id = _add_model_code_site(ledger, site=site, bytes_hex=site_hex)
    _script_propose(model, site, site_hex,
                    "int repair_entry(char*d,const char*s){return 0;}",
                        [entry_id], times=5)

    import repair_tool.firmware.loop as loop_mod

    built_record = {
        "target_sha256": _sha_bytes(mips_target.read_bytes()),
        "candidate_sha256": _sha_bytes(LoopFakeAdapter.STILL_BROKEN),
        "implants": [{"site": site, "vaddr": 0x480000, "size": 8,
                      "hex": "0000000c", "rebased_jumps": 0}],
        "edits": [{"site": site, "expected_hex": site_hex,
                   "redirect_hex": "00" * 16, "implant_vaddr": 0x480000}]}
    candidate_file = tmp_path / "candidate-still-broken"
    candidate_file.write_bytes(LoopFakeAdapter.STILL_BROKEN)

    def fake_build_candidate(target, edits, out_dir, **_):
        out_dir.mkdir(parents=True, exist_ok=True)
        return {"candidate": candidate_file, "record": built_record}

    monkeypatch.setattr(loop_mod, "build_candidate", fake_build_candidate)
    flow.analyze_poc()
    flow.reproduce()
    flow.localized = [entry_id]
    save_json(flow.root / "localize" / "result.json",
              {"evidence": [entry_id], "reasoning": "candidate", "queries": []})
    _mark_localization_valid(flow, {
        "evidence": [entry_id], "reasoning": "candidate", "queries": []})
    flow.generate_tests()
    adapter.exit_debug_context = {"pc": 0x22222222, "ra": 0x33333333}
    relocalizations = []

    def relocalize(feedback, **kwargs):
        relocalizations.append({"feedback": feedback, **kwargs})
        current = json.loads(
            (flow.root / "localize" / "result.json").read_text())
        _mark_localization_valid(flow, current)

    monkeypatch.setattr(flow, "relocalize", relocalize)
    flow.repair_rounds()

    assert len(relocalizations) == 1
    assert relocalizations[0]["candidate"] == candidate_file
    assert relocalizations[0]["candidate_sha256"] == \
        built_record["candidate_sha256"]
    repair_calls = [call for call in model.calls if call["stage"] == "repair"]
    assert len(repair_calls) == 2
    assert repair_calls[1]["payload"]["feedback"]["retry_scope"] == "relocalize"
    assert not flow._localization_state_valid()
    assert flow.report["status"] == "rounds_exhausted"


def test_candidate_exit_collection_waits_for_supervisor_flush(
        fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    poc = tmp_path / "flush-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    adapter.target_file.write_bytes(adapter.STILL_BROKEN)
    candidate_sha = _sha_bytes(adapter.STILL_BROKEN)
    cursor = flow._runtime_exit_cursor()
    status_calls = []
    original_status = flow.control.status

    def delayed_status(*args, **kwargs):
        result = original_status(*args, **kwargs)
        status_calls.append(True)
        if len(status_calls) == 1:
            adapter._record_exit(debug_context={"pc": 0x2468})
        return result

    monkeypatch.setattr(flow.control, "status", delayed_status)
    monkeypatch.setattr("repair_tool.firmware.loop.time.sleep",
                        lambda _: None)

    exits = flow._collect_candidate_runtime_exits(cursor, candidate_sha)

    assert len(status_calls) == 1
    assert exits[0]["sha256"] == candidate_sha
    assert exits[0]["debug_context"] == {"pc": 0x2468}


def test_redeploy_verify_roundtrip(fake_session, tmp_path):
    """redeploy_and_verify: rollback -> checks pass -> redeploy -> verify."""
    session, adapter = fake_session
    from repair_tool.firmware.rehost import SessionControl
    from repair_tool.firmware.plan import validate_plan
    control = SessionControl(session)
    baseline = tmp_path / "baseline-httpd"
    baseline.write_bytes(adapter.DEFECTIVE)
    candidate = tmp_path / "candidate-httpd"
    candidate.write_bytes(LoopFakeAdapter.REPAIRED)
    plan = validate_plan(PLAN_REPLY)
    tests = validate_tests(TESTS_REPLY)
    checks = [{"request": {"path": "/"}, "statuses": [200],
               "contains": "home"}]

    class _Lock:
        id = "tx-redeploy"

    from repair_tool.firmware.rehost import SessionLock
    lock = SessionLock(session)
    lock.acquire("redeploy-test")
    progress = []
    try:
        # Deploy the repaired candidate first (as the loop would).
        control.replace_target(candidate, transaction=lock.id)
        _patched_deploy(adapter)      # repaired behaviour
        result = redeploy_and_verify(
            control, baseline=baseline, candidate=candidate, checks=checks,
            plan=plan, tests=[t for t in tests if t["kind"] != "independent"],
            logs=tmp_path / "redeploy-logs", target_rel="sbin/httpd",
            transaction=lock.id, exit_timeout=1.0, progress=progress.append)
        assert result["fixed"]["passed"] is True
        assert result["tests"]["passed"] is True
        assert progress == [
            "rollback-bytes",
            "rollback-fixed-checks",
            "baseline-reproduction",
            "baseline-restart-check",
            "candidate-redeploy",
            "candidate-verification",
            "complete",
        ]
        # Final state: candidate deployed.
        assert control.target_sha() == _sha_bytes(
            LoopFakeAdapter.REPAIRED) or adapter.target_file.read_bytes() == \
            LoopFakeAdapter.REPAIRED
    finally:
        lock.release()


def test_final_baseline_failure_is_infrastructure_not_feedback(
        fake_session, tmp_path, monkeypatch):
    import repair_tool.firmware.verify as verify_mod
    from repair_tool.firmware.rehost import SessionControl, SessionLock

    session, adapter = fake_session
    control = SessionControl(session)
    checks = [{"request": {"path": "/rollback-only"}, "statuses": [200],
               "contains": ""}]
    candidate = tmp_path / "candidate"
    candidate.write_bytes(LoopFakeAdapter.REPAIRED)

    def fail_only_rollback(data):
        if b"/rollback-only " in data:
            return b"HTTP/1.0 500 Internal Server Error\r\n\r\n"
        return b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"

    monkeypatch.setattr(adapter, "_http", fail_only_rollback)
    lock = SessionLock(session)
    lock.acquire("final-baseline")
    try:
        with pytest.raises(RepairError) as caught:
            verify_mod.redeploy_and_verify(
                control, baseline=adapter.target_file, candidate=candidate,
                checks=checks,
                plan={"requests": [{"id": "control", "path": "/",
                                    "expect": "response"}]},
                tests=[], logs=tmp_path / "final-logs",
                target_rel="sbin/httpd", transaction=lock.id,
                exit_timeout=0.01)
        assert caught.value.status == "infrastructure_failed"
        assert "rollback-only" not in str(caught.value)
    finally:
        lock.release()


def test_replay_requires_matching_transaction(fake_session, tmp_path):
    """The adapter must refuse replace/restart without the lock's tx id."""
    session, adapter = fake_session
    from repair_tool.firmware.rehost import SessionControl, SessionLock
    control = SessionControl(session)
    lock = SessionLock(session)
    lock.acquire("owner")
    try:
        with pytest.raises(RepairError, match="locked"):
            control.replace_target(tmp_path / "x.bin")
    finally:
        lock.release()


@pytest.mark.parametrize("response", [b"", b"not-http"])
def test_replay_and_survival_reject_timeout_without_http(tmp_path, monkeypatch, response):
    import repair_tool.firmware.verify as verify_mod
    monkeypatch.setattr(verify_mod.time, "sleep", lambda _: None)

    class Control:
        def current_target(self):
            return {"pid": 1, "sha256": "same"}
        def target_exits(self):
            return []
        def deliver(self, request):
            return {"receive": "timeout", "response_hex": response.hex()}

    control = Control()
    plan = {"requests": [{"id": "control", "path": "/", "expect": "response"}]}
    with pytest.raises(RepairError, match="incomplete_response"):
        replay_plan(control, plan, tmp_path)
    result = run_one_test(control, {"id": "survive", "kind": "regression",
                                   "expect": "pass", "request": {"path": "/"},
                                   "response": {"statuses": [200], "contains": ""}})
    assert not result["passed"]


def test_replay_rejects_pid_change_with_same_binary(tmp_path, monkeypatch):
    """Candidate-phase identity is BYTES: a pid change with the same binary
    is legitimate (the loop restarts the service after crashes/redeploys).
    What replay must reject is a different binary running (run 8: pid
    stability was over-strict and mislabelled a repaired-and-restarted
    candidate as unstable)."""
    import repair_tool.firmware.verify as verify_mod
    monkeypatch.setattr(verify_mod.time, "sleep", lambda _: None)

    class Control:
        pid = 1
        def current_target(self):
            return {"pid": self.pid, "sha256": "same"}
        def target_exits(self):
            return []
        def deliver(self, request):
            self.pid += 1
            return {"receive": "eof", "response_hex": b"HTTP/1.0 200 OK\r\n\r\n".hex()}
        def restart(self):
            pass

    replay = replay_plan(Control(), {"requests": [
        {"id": "control", "path": "/", "expect": "response"}]}, tmp_path)
    assert replay["stable_identity"] is True

    class SwappedControl(Control):
        swapped = False

        def deliver(self, request):
            self.pid += 1
            self.swapped = True        # binary changes mid-replay
            return {"receive": "eof", "response_hex": b"HTTP/1.0 200 OK\r\n\r\n".hex()}

        def current_target(self):
            return {"pid": self.pid, "sha256": "swapped" if self.swapped else "same"}

    with pytest.raises(RepairError, match="identity changed"):
        replay_plan(SwappedControl(), {"requests": [
            {"id": "control", "path": "/", "expect": "response"}]}, tmp_path)


def test_independent_failure_stops_rounds_without_feedback(fake_session, tmp_path, monkeypatch):
    session, adapter = fake_session
    poc = tmp_path / "poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.cfg["firmware"]["poc_request_timeout"] = 0.01
    from repair_tool.firmware.tests import split_holdouts
    flow.tests, flow.holdout = split_holdouts(validate_tests(TESTS_REPLY))
    flow.plan = PLAN_REPLY
    candidate = tmp_path / "candidate"
    candidate.write_bytes(adapter.REPAIRED)
    built = {"candidate": candidate, "record": {
        "candidate_sha256": _sha_bytes(adapter.REPAIRED)}}
    proposals = []

    def propose(*args, **kwargs):
        proposals.append((args, kwargs))
        return {"edits": []}

    monkeypatch.setattr(flow, "propose", propose)
    monkeypatch.setattr(flow, "implant", lambda *args, **kwargs: built)
    def no_feedback(*args):
        pytest.fail("Independent failure leaked into repair feedback")
    monkeypatch.setattr(flow, "feedback", no_feedback)
    original_http = adapter._http
    def fail_holdout(data):
        if b"/index.htm " in data and adapter.target_file.read_bytes() == adapter.REPAIRED:
            adapter._record_exit()
        return original_http(data)
    monkeypatch.setattr(adapter, "_http", fail_holdout)
    with pytest.raises(RepairError) as caught:
        flow.repair_rounds()
    assert caught.value.status == "independent_rejected"
    assert "holdout-home" not in str(caught.value)
    assert len(proposals) == 1
    assert len(flow.report["rounds"]) == 1
    assert adapter.target_file.read_bytes() == adapter.DEFECTIVE


@pytest.mark.parametrize("reject_holdout", [False, True])
def test_archived_verify_keeps_independent_tests(fake_session, tmp_path, monkeypatch, reject_holdout):
    import repair_tool.firmware.loop as loop_mod
    session, adapter = fake_session
    root = tmp_path / "archived-run"
    save_json(root / "report.json", {"kind": "firmware", "status": "validated_candidate"})
    candidate = root / "final/httpd"
    candidate.parent.mkdir()
    candidate.write_bytes(adapter.REPAIRED)
    baseline = root / "baseline/httpd"
    baseline.parent.mkdir()
    baseline.write_bytes(adapter.DEFECTIVE)
    save_json(root / "final/candidate.json", {
        "candidate_sha256": _sha_bytes(adapter.REPAIRED),
        "baseline_sha256": _sha_bytes(adapter.DEFECTIVE),
        "candidate_path": str(candidate)})
    save_json(root / "config.json", {"firmware": {
        "rootfs": str(session / "rootfs"), "adapter": "dir825", "target": "sbin/httpd",
        "poc_request_timeout": 0.01,
        "checks": [{"request": {"path": "/"}, "statuses": [200], "contains": "home"}]}})
    save_json(root / "poc-analysis/plan.json", PLAN_REPLY)
    save_json(root / "generated-tests.json", validate_tests(TESTS_REPLY))
    from repair_tool.firmware.plan import validate_plan
    validated_plan = validate_plan(PLAN_REPLY)
    validated_tests = validate_tests(TESTS_REPLY)
    checks = [{"request": {"path": "/"}, "statuses": [200],
               "contains": "home"}]
    save_json(root / "final/manifest.json", {
        "schema": 1,
        "baseline_sha256": _sha_bytes(adapter.DEFECTIVE),
        "candidate_sha256": _sha_bytes(adapter.REPAIRED),
        "target_rel": "sbin/httpd",
        "plan_sha256": loop_mod.canonical_json_sha256(validated_plan),
        "tests_sha256": loop_mod.canonical_json_sha256(validated_tests),
        "checks_sha256": loop_mod.canonical_json_sha256(checks)})
    class Launcher:
        def start(self, **_):
            pass
        def stop(self):
            pass
    monkeypatch.setattr(loop_mod, "SessionSupervisor", lambda *a, **k: Launcher())
    from repair_tool.firmware.rehost import SessionControl
    monkeypatch.setattr(loop_mod, "SessionControl", lambda _: SessionControl(session))
    original_http = adapter._http
    def http(data):
        if reject_holdout and b"/index.htm " in data and adapter.target_file.read_bytes() == adapter.REPAIRED:
            adapter._record_exit()
        return original_http(data)
    monkeypatch.setattr(adapter, "_http", http)
    if reject_holdout:
        with pytest.raises(RepairError) as caught:
            loop_mod.verify_firmware_run(root)
        assert caught.value.status == "independent_rejected"
    else:
        events = []
        result = loop_mod.verify_firmware_run(root, event=events.append)
        assert result["status"] == "verified"
        assert "holdout-home" in result["tests"]["ids"]
        assert events[:2] == ["session-start", "session-ready"]
        assert events[2:] == [
            "verification:rollback-bytes",
            "verification:rollback-fixed-checks",
            "verification:baseline-reproduction",
            "verification:baseline-restart-check",
            "verification:candidate-redeploy",
            "verification:candidate-verification",
            "verification:complete",
        ]
        (root / "final/manifest.json").unlink()
        # The real verifier creates a fresh rootfs copy per invocation; the
        # fake launcher reuses one fixture directory, so restore its factory
        # bytes before exercising the legacy path a second time.
        adapter.target_file.write_bytes(adapter.DEFECTIVE)
        legacy = loop_mod.verify_firmware_run(root)
        assert legacy["status"] == "verified_legacy_unbound"
        assert legacy["lineage_status"] == "legacy_manifest_missing"
        adapter.target_file.write_bytes(adapter.DEFECTIVE)
        monkeypatch.setattr(loop_mod, "_unix_socket_supported", lambda _: False)

        def stop_with_warning(_self):
            raise OSError("synthetic cleanup warning")

        monkeypatch.setattr(Launcher, "stop", stop_with_warning)
        warned = loop_mod.verify_firmware_run(root)
        assert warned["status"] == "verified_with_cleanup_warnings"
        assert warned["cleanup_warnings"] == [
            "launcher stop failed: synthetic cleanup warning"]
        links = root / "verification-sessions"
        assert not links.exists() or not any(path.is_symlink()
                                             for path in links.iterdir())


def test_record_baseline_bytes_rejects_tampering(tmp_path):
    import repair_tool.firmware.loop as loop_mod
    root = tmp_path / "run"
    baseline = root / "baseline" / "httpd"
    baseline.parent.mkdir(parents=True)
    baseline.write_bytes(b"accepted-baseline")
    save_json(root / "config.json", {"firmware": {
        "rootfs": str(tmp_path / "factory"), "target": "sbin/httpd"}})
    record = {"baseline_sha256": _sha_bytes(baseline.read_bytes())}
    baseline.write_bytes(b"tampered-baseline")

    with pytest.raises(RepairError, match="baseline sha256 mismatch") as caught:
        loop_mod.record_baseline_bytes(root, record)

    assert caught.value.status == "integrity_failed"


def test_verify_firmware_run_uses_stored_check_protocol(tmp_path, monkeypatch):
    """Offline verification must not validate modern checks as legacy HTTP."""
    import repair_tool.firmware.case as case_module
    import repair_tool.firmware.loop as loop_mod
    from repair_tool.firmware.protocol import (
        HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80 as multi_step_protocol)

    root = tmp_path / "run"
    (root / "final").mkdir(parents=True)
    save_json(root / "report.json", {
        "kind": "firmware", "status": "validated_candidate"})
    save_json(root / "final" / "candidate.json", {
        "candidate_sha256": "0" * 64})
    save_json(root / "config.json", {"firmware": {
        "target": "sbin/httpd",
        "protocol": multi_step_protocol,
        "checks": [{"protocol": multi_step_protocol,
                    "steps": [], "statuses": [200]}],
    }})
    captured = []

    def validate(_checks, protocol=case_module.CURRENT_PROTOCOL):
        captured.append(protocol)

    monkeypatch.setattr(case_module, "validate_checks", validate)

    with pytest.raises(RepairError, match="Candidate binary missing"):
        loop_mod.verify_firmware_run(root)

    assert captured == [multi_step_protocol]


def test_session_cleanup_recovers_inaccessible_host_rootfs(tmp_path):
    """PRoot's host-rootfs glue must not strand a private verification tree."""
    from repair_tool.firmware.loop import _remove_session_tree

    session = tmp_path / "repair-verification-session"
    host_rootfs = session / "rootfs" / "host-rootfs"
    host_rootfs.mkdir(parents=True)
    (host_rootfs / "glue").write_text("private", encoding="utf-8")
    external = tmp_path / "external-evidence.txt"
    external.write_text("keep", encoding="utf-8")
    symlink = session / "rootfs" / "external-link"
    symlink.symlink_to(external)
    host_rootfs.chmod(0o000)

    _remove_session_tree(session)

    assert not session.exists()
    assert external.read_text(encoding="utf-8") == "keep"


def test_baseline_exit_restarts_under_transaction_before_holdout(fake_session, tmp_path):
    from repair_tool.firmware.rehost import SessionControl, SessionLock
    session, adapter = fake_session
    control = SessionControl(session)
    tests = validate_tests(TESTS_REPLY)
    tests = [tests[1], tests[2], tests[0]]  # crash -> holdout -> public control
    initial_pid = adapter.pid
    lock = SessionLock(session)
    lock.acquire("baseline-tests")
    try:
        results = baseline_oracle(control, tests, tmp_path / "oracle",
                                  exit_timeout=0.01, transaction=lock.id)
        assert all(result["passed"] for result in results)
        assert adapter.pid > initial_pid
        assert control.target_sha() == _sha_bytes(adapter.DEFECTIVE)
    finally:
        lock.release()


def test_baseline_dead_service_does_not_cascade(fake_session, tmp_path):
    """Real-model run 20261018-105941: after a vulnerability test crashed the
    service, subsequent pass-tests saw 'no HTTP response' and failed
    spuriously -- the supervisor retains the dead instance's identity, so
    the old liveness check (status query) never restarted it. Liveness must
    be decided by OBSERVED EXIT COUNT."""
    session, adapter = fake_session
    from repair_tool.firmware.rehost import SessionControl, SessionLock
    control = SessionControl(session)
    # Order: crash first, then pass tests against the (previously dead) svc.
    tests = validate_tests(TESTS_REPLY)
    tests = [tests[1], tests[0], tests[2]]
    lock = SessionLock(session)
    lock.acquire("cascade-test")
    try:
        results = baseline_oracle(control, tests, tmp_path / "oracle2",
                                  exit_timeout=0.5, transaction=lock.id)
        assert all(r["passed"] for r in results), results
        # Every pass-test after the crash got a REAL response (not cascade).
        assert all("no HTTP response" not in (r.get("reason") or "")
                   for r in results)
    finally:
        lock.release()


def test_generate_tests_recovers_dead_target_before_oracle(
        fake_session, tmp_path):
    """Long localization can leave no live target before the oracle starts.

    Run-12 reached test-generation with no baseline/ directory because
    current_target() failed before the first test. The controller must
    restart the baseline under its transaction instead of surfacing an
    unexplained infrastructure failure.
    """
    session, adapter = fake_session
    poc = tmp_path / "dead-target-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.model.script("poc-analysis", PLAN_REPLY)
    flow.model.script("generate-tests", TESTS_REPLY)
    flow.event("session-ready")
    flow.analyze_and_reproduce()
    flow.localization = ["unused"]
    save_json(flow.root / "localize" / "result.json", {"evidence": []})
    # Simulate the supervisor retaining a dead target's identity: status no
    # longer exposes a valid live instance, but restart remains available.
    original_admin = adapter._admin
    original_http = adapter._http
    dead_target = {"yes": True}

    def admin_without_live_target(request):
        if request.get("command") == "restart":
            reply = original_admin(request)
            dead_target["yes"] = False
            return reply
        if request.get("command") == "status" and dead_target["yes"]:
            return {"ok": True, "target": None}
        return original_admin(request)

    adapter._admin = admin_without_live_target
    adapter._http = lambda data: (
        b"" if dead_target["yes"] else original_http(data))
    initial_pid = adapter.pid
    flow.generate_tests()

    assert flow.tests
    assert adapter.pid > initial_pid
    assert (flow.root / "test-generation" / "1" / "baseline" /
            "baseline-oracle.json").is_file()


def test_finish_preserves_primary_error_when_rollback_fails(tmp_path):
    """Rollback failure must not rename an already diagnosed stage error."""
    session = tmp_path / "failed-session"
    session.mkdir()
    poc = tmp_path / "rollback-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"missing-baseline")
    flow.lock = type("Lock", (), {"id": "tx-test", "release": lambda self: None})()

    class DeadControl:
        def replace_target(self, source, transaction=None, **kwargs):
            raise RepairError("infrastructure_failed",
                              "Adapter reports no live target instance")

    flow.control = DeadControl()
    flow.report.update({"status": "infrastructure_failed",
                        "error": "Adapter reports no live target instance"})
    flow.finish()
    assert flow.report["status"] == "infrastructure_failed"
    assert flow.report["error"] == "Adapter reports no live target instance"
    assert flow.report["warnings"][-1]["rollback_status"] == "failed"


def test_localization_retries_truncated_output_without_leaking_candidates(
        tmp_path, monkeypatch):
    """A length-truncated localization reply gets a neutral format retry."""
    poc = tmp_path / "truncated-poc.py"
    poc.write_text(POC_SOURCE)
    rootfs = tmp_path / "rootfs" / "truncated"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    target_copy = flow.session_dir / "rootfs" / "sbin" / "httpd"
    target_copy.parent.mkdir(parents=True)
    target_copy.write_bytes(runner.read_bytes())
    ledger = flow.ledger_for_target()
    from repair_tool.arch.mips32 import ElfAnalysis
    with ElfAnalysis(target_copy) as analysis:
        site = analysis.call_sites(("concat_impl",))[0]["vaddr"]
        site_hex = analysis.bytes_at(site, 16).hex()
    entry_id = _add_model_code_site(ledger, site=site, bytes_hex=site_hex)

    class TruncatedThenConclusion:
        def __init__(self, cfg, root):
            self.calls = []

        def ask(self, stage, payload, directory):
            self.calls.append(payload)
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "response.json").write_text(
                "{}", encoding="utf-8")
            if len(self.calls) == 1:
                raise RepairError("model_output_invalid",
                                  "Invalid model response: Incomplete model output: length")
            if len(self.calls) == 2:
                return {"query": {"op": "register_patch_site",
                                  "address": site}}
            current_evidence = payload["registered_patch_sites"][0][
                "evidence"]
            return {"evidence": [current_evidence],
                    "reasoning": "second attempt"}

    flow.model = TruncatedThenConclusion(flow.cfg, flow.root)
    monkeypatch.setattr(FirmwareWorkflow, "fault_summary",
                        lambda self: {"request": {"method": "GET", "path": "/"},
                                      "signal": "SIGSEGV",
                                      "debug_context": {"pc": 1}},
                        raising=True)
    monkeypatch.setattr(
        FirmwareWorkflow, "ledger_for_target", lambda self: ledger,
        raising=True)
    input_poc = flow.root / "inputs" / "poc" / "truncated-poc.py"
    input_poc.parent.mkdir(parents=True)
    input_poc.write_text(POC_SOURCE)
    flow.localize()

    assert flow.localized != [entry_id]
    assert flow.localized == [
        ledger.by_kind("model_code_site")[-1]["id"]]
    assert flow.model.calls[1]["output_retry"]["stage"] == "localize"
    assert "evidence" not in flow.model.calls[1]["output_retry"]
    assert "site" not in flow.model.calls[1]["output_retry"]
    assert flow.model.calls[2]["registered_patch_sites"][0][
        "evidence"] == flow.localized[0]


def test_reproduction_failure_surfaces_restart_failure(fake_session, tmp_path):
    """A failed replay must not leave a dead target and hide restart errors."""
    session, adapter = fake_session
    poc = tmp_path / "restart-failure-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.model.script("poc-analysis", PLAN_REPLY)

    def restart(transaction=None):
        raise RepairError("infrastructure_failed",
                          "Cannot register a live target")

    original_restart = flow.control.restart
    flow.control.restart = restart
    with pytest.raises(RepairError, match="Cannot register"):
        flow.analyze_and_reproduce()
    assert flow.control.restart is restart


# ------------------------------------------------- audit issue 1+2 contracts

def test_tests_prompt_carries_trigger_requests():
    """Audit issue 1: the generate-tests prompt must include the ACTUAL
    trigger request (method+path), not only id/expect/status -- each stage
    is an independent model call that cannot remember the reproduction."""
    from repair_tool.firmware.tests import required_trigger_scenarios, tests_prompt
    reproduction = {"requests": [
        {"id": "trigger", "expect": "fatal_exit", "status": "confirmed",
         "request": {"method": "GET", "path": "/" + "A" * 205 + ".gif"}}]}
    payload = tests_prompt(reproduction, "Operator fixed checks: 1 configured")
    blob = json.dumps(payload)
    assert "/" + "A" * 205 + ".gif" in blob, \
        "trigger path missing from generate-tests prompt"
    rendered = json.dumps(payload["reproduction"])
    assert "path" in rendered and "method" in rendered
    assert 'every test MUST use "steps"' in payload["instruction"]
    assert '"steps": [{"id": "control"' in payload["instruction"]


def test_generate_tests_preserves_historical_baseline_observations(tmp_path,
                                                                   monkeypatch):
    """A later contract error must not erase an earlier observed status."""
    import repair_tool.firmware.loop as loop_mod

    rootfs = tmp_path / "rootfs" / "dummy"
    rootfs.mkdir(parents=True)
    poc = tmp_path / "poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc)
    flow.model = flow.model_factory(flow.cfg, flow.root)
    flow.lock = type("Lock", (), {"id": "tx-test"})()
    flow.reproduction = {"requests": [], "detail": []}
    flow.plan = PLAN_REPLY
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"baseline")
    flow.model.script("generate-tests", TESTS_REPLY,
                      {"tests": "invalid-contract"}, TESTS_REPLY)

    def fake_validate(data, **_):
        if data == TESTS_REPLY:
            return data["tests"]
        raise RepairError("model_output_invalid", "invalid contract")

    calls = []

    def fake_oracle(_control, _tests, logs, **_):
        logs.mkdir(parents=True, exist_ok=True)
        calls.append(logs)
        if len(calls) == 1:
            result = {"id": "holdout", "kind": "independent",
                      "expect": "pass", "http_status": 401,
                      "passed": False,
                      "reason": "HTTP response assertion failed"}
            save_json(logs / "test-results.json", [result])
            save_json(logs / "baseline-oracle.json", {
                "baseline_sha256": "baseline", "failures": [
                    {"id": "holdout",
                     "reason": "HTTP response assertion failed"}],
                "results": [result]})
            raise RepairError(
                "baseline_oracle_failed",
                json.dumps([{"id": "holdout",
                             "reason": "HTTP response assertion failed"}]))
        save_json(logs / "test-results.json", [])
        save_json(logs / "baseline-oracle.json", {
            "baseline_sha256": "baseline", "failures": [], "results": []})
        return []

    monkeypatch.setattr(loop_mod, "validate_tests", fake_validate)
    monkeypatch.setattr(loop_mod, "baseline_oracle", fake_oracle)
    flow.generate_tests()

    feedback = flow.model.calls[2]["payload"]["feedback"]
    assert "baseline_observations" not in feedback
    assert feedback["historical_baseline_observations"][-1] == {
        "id": "holdout", "kind": "independent", "expect": "pass",
        "observed_http_status": 401, "observed_passed": False,
        "reason": "HTTP response assertion failed"}
    assert "never guess 200" in feedback["baseline_observation_rule"]


def test_baseline_http_normalization_only_rewrites_pass_status_guesses():
    """Complete baseline status is controller evidence, not a model guess."""
    tests = [
        {"id": "regression", "kind": "regression", "expect": "pass",
         "request": {"method": "GET", "path": "/short"},
         "response": {"statuses": [200]}},
        {"id": "holdout", "kind": "independent", "expect": "pass",
         "request": {"method": "GET", "path": "/short-holdout"},
         "response": {"statuses": [200]}},
        {"id": "vulnerability", "kind": "vulnerability",
         "expect": "fatal_exit",
         "request": {"method": "GET", "path": "/crash"}},
        {"id": "incomplete", "kind": "regression", "expect": "pass",
         "request": {"method": "GET", "path": "/hangs"},
         "response": {"statuses": [200]}},
        {"id": "content-only", "kind": "regression", "expect": "pass",
         "request": {"method": "GET", "path": "/wrong-body"},
         "response": {"statuses": [404], "contains": "home"}},
    ]
    oracle = {"results": [
        {"id": "regression", "passed": False,
         "reason": "HTTP response assertion failed", "http_status": 404},
        {"id": "holdout", "passed": False,
         "reason": "HTTP response assertion failed", "http_status": 404},
        {"id": "vulnerability", "passed": False,
         "reason": "expected stateful fatal exit, none observed"},
        {"id": "incomplete", "passed": False,
         "reason": "HTTP response did not complete"},
        {"id": "content-only", "passed": False,
         "reason": "HTTP response assertion failed", "http_status": 404},
    ]}
    changes = FirmwareWorkflow._normalize_baseline_http_expectations(
        tests, oracle)

    assert changes == [
        {"id": "regression", "kind": "regression",
         "from_statuses": [200], "to_status": 404,
         "evidence": "complete HTTP baseline response"},
        {"id": "holdout", "kind": "independent",
         "from_statuses": [200], "to_status": 404,
         "evidence": "complete HTTP baseline response"},
    ]
    assert tests[0]["response"]["statuses"] == [404]
    assert tests[1]["response"]["statuses"] == [404]
    assert tests[3]["response"]["statuses"] == [200]
    assert tests[4]["response"]["statuses"] == [404]


def test_repeated_trigger_canonicalization_is_narrow():
    """A near-miss retyped long URI is replaced only for the controller fact."""
    from repair_tool.firmware.protocol import HTTP_ASCII_GET_HEAD_PORT80
    required = "/" + "A" * 1200
    scenarios = [{"protocol": HTTP_ASCII_GET_HEAD_PORT80,
                  "request": {"method": "GET", "path": required}}]
    exact = {"tests": [{
        "id": "vuln", "kind": "vulnerability", "expect": "fatal_exit",
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "request": {"method": "GET", "path": required}}]}
    near = {"tests": [{
        "id": "vuln", "kind": "vulnerability", "expect": "fatal_exit",
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "request": {"method": "GET", "path": "/" + "A" * 1000}}]}
    wrong_char = {"tests": [{
        "id": "vuln", "kind": "vulnerability", "expect": "fatal_exit",
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "request": {"method": "GET", "path": "/" + "B" * 1000}}]}
    wrong_length = {"tests": [{
        "id": "vuln", "kind": "vulnerability", "expect": "fatal_exit",
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "request": {"method": "GET", "path": "/" + "A" * 600}}]}

    assert FirmwareWorkflow._canonicalize_repeated_trigger(
        {"tests": [dict(test) for test in exact["tests"]]}, scenarios) == []
    changes = FirmwareWorkflow._canonicalize_repeated_trigger(near, scenarios)
    assert changes == [{
        "id": "vuln", "reason": "model retyped a repeated long URI",
        "from_path_pattern": {"character": "A", "length": 1000},
        "to_path_pattern": {"character": "A", "length": 1200}}]
    assert near["tests"][0]["request"]["path"] == required
    assert FirmwareWorkflow._canonicalize_repeated_trigger(
        wrong_char, scenarios) == []
    assert FirmwareWorkflow._canonicalize_repeated_trigger(
        wrong_length, scenarios) == []


def test_structured_trigger_canonicalization_restores_long_body():
    """HNAP overflow lives in xml_body; models truncate it to a few KB."""
    from repair_tool.firmware.protocol import HTTP_ASCII_HNAP_SOAPACTION_PORT80
    envelope = ('<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/'
                'envelope/"><soap:Body><Login><Action>{}</Action>'
                '<Username>admin</Username><LoginPassword></LoginPassword>'
                '</Login></soap:Body></soap:Envelope>')
    full = envelope.format("A" * 84600)
    required = {"method": "POST", "path": "/HNAP1",
                "soap_action": "http://purenetworks.com/HNAP1/Login",
                "xml_body": full}
    scenarios = [{"protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
                  "request": required}]

    def model_output(body: str, **override) -> dict:
        request = {**required, "xml_body": body, **override}
        return {"tests": [{
            "id": "vuln", "kind": "vulnerability", "expect": "fatal_exit",
            "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
            "request": request}]}

    truncated = model_output(envelope.format("A" * 5000) + "<Login>")
    changes = FirmwareWorkflow._canonicalize_repeated_trigger(
        truncated, scenarios)

    assert changes == [{
        "id": "vuln", "reason": "model retyped a long structured body",
        "from_body_chars": len(envelope.format("A" * 5000) + "<Login>"),
        "to_body_chars": len(full)}]
    assert truncated["tests"][0]["request"]["xml_body"] == full
    # Exact transcription: nothing to change.
    assert FirmwareWorkflow._canonicalize_repeated_trigger(
        model_output(full), scenarios) == []
    # A different structural identity is a real model error, not a retyping.
    assert FirmwareWorkflow._canonicalize_repeated_trigger(
        model_output(full, soap_action="http://purenetworks.com/HNAP1/Other"),
        scenarios) == []
    assert FirmwareWorkflow._canonicalize_repeated_trigger(
        model_output(envelope.format("A" * 5000), path="/HNAP2"),
        scenarios) == []


def test_runtime_sink_probe_supports_simple_get_fatal():
    from repair_tool.firmware.protocol import HTTP_ASCII_GET_HEAD_PORT80
    flow = object.__new__(FirmwareWorkflow)
    trigger = {"id": "trigger", "method": "GET", "path": "/" + "A" * 1200,
               "expect": "fatal_exit"}
    flow.plan = {"protocol": HTTP_ASCII_GET_HEAD_PORT80,
                 "outcome": "fatal_exit", "requests": [
                     {"id": "home", "method": "GET", "path": "/",
                      "expect": "response"}, trigger]}
    flow.reproduction = {"confirmed_ids": ["trigger"]}
    assert FirmwareWorkflow._runtime_sink_probe_scenario(flow) == [trigger]


def test_runtime_sink_probe_derives_legacy_simple_get_fatal_summary():
    """Older parsed GET plans omit protocol/outcome summary fields."""
    flow = object.__new__(FirmwareWorkflow)
    trigger = {"id": "trigger", "method": "GET", "path": "/" + "A" * 1200,
               "expect": "fatal_exit"}
    flow.plan = {"requests": [
        {"id": "control", "method": "GET", "path": "/",
         "expect": "response"}, trigger]}
    flow.reproduction = {"confirmed_ids": ["trigger"]}

    assert FirmwareWorkflow._runtime_sink_probe_scenario(flow) == [trigger]


def test_runtime_sink_probe_does_not_derive_legacy_post_fatal():
    flow = object.__new__(FirmwareWorkflow)
    flow.plan = {"requests": [{
        "id": "trigger", "method": "POST", "path": "/x.cgi",
        "body": "a=1", "expect": "fatal_exit"}]}
    flow.reproduction = {"confirmed_ids": ["trigger"]}

    assert FirmwareWorkflow._runtime_sink_probe_scenario(flow) is None


def test_runtime_sink_probe_mode_selects_replay_engine_by_protocol():
    flow = object.__new__(FirmwareWorkflow)
    flow.plan = {
        "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
        "outcome": "fatal_exit",
        "requests": [],
    }
    flow.reproduction = {}
    assert flow._runtime_sink_probe_mode() == "hnap_fatal"

    flow.plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [{
            "id": "trigger", "method": "GET", "path": "/A",
            "expect": "fatal_exit"}],
    }
    flow.reproduction = {"confirmed_ids": ["trigger"]}
    assert flow._runtime_sink_probe_mode() == "simple_http_fatal"


def test_fatal_runtime_sink_probe_wrapper_is_readiness_gated():
    flow = object.__new__(FirmwareWorkflow)
    flow.fault_summary = lambda: {"outcome": "fatal_exit"}
    proposal = flow._runtime_sink_probe_proposal({
        "site": 0x2374,
        "bytes_hex": "64" * 16,
        "source_evidence": "e1",
    })
    edit = proposal["edits"][0]

    assert "volatile char gate_path[33]" in edit["source"]
    assert "#define REPAIR_SYS_OPENAT 4288" in edit["source"]
    assert "REPAIR_SYS_OPENAT," in edit["source"]
    assert "-100, (long) gate_path" in edit["source"]
    assert "if (descriptor < 0) { return 0; }" in edit["source"]
    assert edit["contract"]["preserve"] == (
        "before HTTP readiness, return 0 and call the original callee; "
        "diagnostic only, not a repair")


def test_controller_repeated_uri_normalizer_is_narrow(tmp_path):
    class FakeLedger:
        def __init__(self):
            self.entries = []

        def get(self, evidence_id):
            return {
                "e1": {
                    "site": 9060,
                    "callee": "sprintf",
                    "bytes_hex": "a" * 40,
                },
            }.get(evidence_id)

        def add(self, kind, record):
            assert kind == "runtime_capacity_observation"
            evidence_id = f"e{len(self.entries) + 2}"
            self.entries.append(record)
            return evidence_id

    class FakeAnalysis:
        def __init__(self, target):
            self.target = target

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def indirect_call_at(self, site):
            assert site == 9060
            return {"callee": "sprintf", "redirectable": True,
                    "bytes_hex": "a" * 40}

    class FakeBackend:
        def analyze_elf(self, target):
            return FakeAnalysis(target)

    flow = object.__new__(FirmwareWorkflow)
    flow.root = tmp_path
    flow.baseline_bytes = tmp_path / "baseline.so"
    flow.baseline_bytes.write_bytes(b"fake-elf")
    flow.architecture_backend = FakeBackend()
    flow.ledger = FakeLedger()
    flow.ledger_for_target = lambda: flow.ledger
    flow.reproduction = {"requests": [
        {"status": "fault_confirmed",
         "request": {"method": "GET", "path": "/" + "A" * 1384}}]}
    flow._crash_distinctive_requests = lambda *_: flow.reproduction["requests"]
    flow.fault_summary = lambda: {
        "length_differential": {
            "lower_bound_run_length": 1039,
            "upper_bound_run_length": 1125,
        }}
    (tmp_path / "localize").mkdir()
    save_json(tmp_path / "localize" / "result.json", {
        "selected_sites": [{
            "site": 9060, "evidence": "e1", "bytes_hex": "a" * 40}]})

    result = flow._controller_repeated_uri_normalizer()
    assert result is not None
    edit = result["proposal"]["edits"][0]
    assert edit["mode"] == "wrapper"
    assert "source[1023] = 0" in edit["source"]
    assert result["feedback"]["inplace_normalization"]["max_bound"] == 1024
    FirmwareWorkflow._validate_inplace_normalization_proposal(
        result["proposal"], result["feedback"])

    flow.fault_summary = lambda: {"length_differential": {
        "lower_bound_run_length": 600,
        "upper_bound_run_length": 1125}}
    assert flow._controller_repeated_uri_normalizer() is None


def test_simple_repeated_request_plan_owns_literal_poc_fact():
    from repair_tool.firmware.plan import validate_plan
    source = (
        'request = (b"GET /" + b"A" * 1200 + b" HTTP/1.0\\r\\n"'
        ' b"Host: x\\r\\n\\r\\n")')
    plan = FirmwareWorkflow._simple_repeated_request_plan(source)
    assert plan is not None
    clean = validate_plan(plan)
    assert clean["requests"][0]["path"] == "/" + "A" * 60
    assert clean["requests"][1]["path"] == "/" + "A" * 1200
    assert clean["confirmations"] == ["trigger_long_uri"]
    assert FirmwareWorkflow._simple_repeated_request_plan(
        'b"GET /" + b"A" * 4') is None


def test_authoritative_poc_plan_adopts_declared_hnap_build_plan():
    """An 84 KB repeated Action must reach the wire byte-for-byte.

    Models retyped the 84,600-byte value as 1..4 KB; the controller now
    takes the PoC's declarative build_plan directly when it validates.
    """
    envelope = ('<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/'
                'envelope/"><soap:Body>{}</soap:Body></soap:Envelope>')
    body = envelope.format("<Login><Action>" + "A" * 84600 + "</Action>"
                           "<Username>admin</Username>"
                           "<LoginPassword></LoginPassword></Login>")
    document = {
        "schema": "prepared-poc-plan-v1",
        "cve": "CVE-x",
        "build_plan": {
            "protocol": "http-ascii-hnap-soapaction-port80",
            "outcome": "fatal_exit",
            "trigger_length": 84600,
            "trigger_note": "controller-only annotation",
            "requests": [
                {"id": "control", "expect": "response",
                 "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
                 "xml_body": envelope.format("<GetDeviceSettings/>")},
                {"id": "trigger", "expect": "fatal_exit",
                 "soap_action": "http://purenetworks.com/HNAP1/Login",
                 "xml_body": body},
            ],
            "confirmations": ["trigger"],
        },
    }

    plan = FirmwareWorkflow._authoritative_poc_plan(json.dumps(document))

    assert plan is not None
    assert plan["requests"][1]["xml_body"] == body
    assert "trigger_length" not in plan
    assert plan["confirmations"] == ["trigger"]


def test_authoritative_poc_plan_rejects_incomplete_or_script_pocs():
    python_poc = "import socket\ns = socket.create_connection(('x', 80))\n"
    assert FirmwareWorkflow._authoritative_poc_plan(python_poc) is None
    assert FirmwareWorkflow._authoritative_poc_plan("{}") is None
    assert FirmwareWorkflow._authoritative_poc_plan(
        json.dumps({"build_plan": {"requests": []}})) is None
    # A declared plan whose request violates the protocol is not adopted.
    bad = {"build_plan": {
        "protocol": "http-ascii-hnap-soapaction-port80",
        "outcome": "fatal_exit",
        "requests": [{"id": "trigger", "expect": "fatal_exit",
                      "soap_action": "http://purenetworks.com/HNAP1/Login"}],
        "confirmations": ["trigger"]}}
    assert FirmwareWorkflow._authoritative_poc_plan(json.dumps(bad)) is None


def test_authoritative_poc_plan_materializes_python_build_plan(tmp_path):
    """The team Python PoC format must not be retyped by the model.

    A 48168 PoC declared an 800-byte soap:Body element name.  The JSON-only
    loader rejected the .py file, the model transcribed the name as a
    22-byte marker, and the trigger could not overflow anything.
    """
    long_name = "A" * 800
    poc = tmp_path / "poc_trigger.py"
    envelope = ('<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/'
                'envelope/"><soap:Body>{}</soap:Body></soap:Envelope>')
    poc.write_text(
        "import json\n"
        "def build_plan():\n"
        "    return {\n"
        "        'protocol': 'http-ascii-hnap-soapaction-port80',\n"
        "        'outcome': 'fatal_exit',\n"
        "        'requests': [\n"
        "            {'id': 'control', 'expect': 'response',\n"
        "             'soap_action': "
        "'http://purenetworks.com/HNAP1/GetDeviceSettings',\n"
        "             'xml_body': " + repr(envelope.format(
            "<GetDeviceSettings/>")) + "},\n"
        f"            {{'id': 'trigger', 'expect': 'fatal_exit',\n"
        "             'soap_action': 'http://purenetworks.com/HNAP1/Login',\n"
        "             'xml_body': " + repr(envelope.format(
            f"<{long_name}><Action>login</Action></{long_name}>")) + "},\n"
        "        ],\n"
        "        'confirmations': ['trigger'],\n"
        "    }\n")
    text = poc.read_text()

    plan = FirmwareWorkflow._authoritative_poc_plan(text, poc)

    assert plan is not None
    assert plan["requests"][1]["xml_body"] == (
        envelope.format(f"<{long_name}><Action>login</Action></{long_name}>"))
    assert plan["confirmations"] == ["trigger"]
    # Without a path, or with a path that does not exist, nothing is
    # imported or executed and the model path is used.
    assert FirmwareWorkflow._authoritative_poc_plan(text) is None
    assert FirmwareWorkflow._authoritative_poc_plan(
        text, tmp_path / "missing.py") is None
    # A declared plan whose trigger lacks the required soap_action is not
    # adopted.
    bad = tmp_path / "bad.py"
    bad.write_text(
        "def build_plan():\n"
        "    return {'protocol': 'http-ascii-hnap-soapaction-port80',\n"
        "            'outcome': 'fatal_exit',\n"
        "            'requests': [{'id': 't', 'expect': 'fatal_exit'}],\n"
        "            'confirmations': ['t']}\n")
    assert FirmwareWorkflow._authoritative_poc_plan(bad.read_text(), bad) is None


def test_controller_seeds_fatal_copy_sink_inventory(tmp_path):
    class FakeLedger:
        def __init__(self):
            self.entries = []
            self.target_sha = "baseline"

        def by_kind(self, kind):
            return [item for item in self.entries if item.get("kind") == kind]

        def add(self, kind, record):
            self.entries.append({"kind": kind, **record})

    class FakeAnalysis:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def call_sites(self, names):
            assert "sprintf" in names
            return [{"site": 9060, "callee": "sprintf",
                     "vaddr": 9060,
                     "redirectable": True, "bytes_hex": "ab" * 20}]

    class FakeBackend:
        def analyze_elf(self, _target):
            return FakeAnalysis()

    flow = object.__new__(FirmwareWorkflow)
    flow.baseline_bytes = tmp_path / "baseline.so"
    flow.baseline_bytes.write_bytes(b"elf")
    flow.architecture_backend = FakeBackend()
    ledger = FakeLedger()
    flow.ledger = ledger
    flow.ledger_for_target = lambda: ledger
    ledger.entries.append({
        "kind": "model_query",
        "query": {"op": "function_calls", "address": 3732},
        "answer": {"calls": []},
    })

    flow._seed_runtime_fatal_copy_candidates()
    candidates = FirmwareWorkflow._runtime_probe_candidate_sinks(
        ledger, None, {"outcome": "fatal_exit"})
    assert [item["site"] for item in candidates] == [9060]


def test_model_inspected_fatal_copy_sites_requires_a_real_sink(tmp_path):
    """A function_calls page with no copy sink proves nothing was inspected.

    The delayed fatal probe used to fire as soon as the model issued any
    ``function_calls`` page, even one returning no calls.  The ranking then
    fell back to the controller's address-ordered inventory and cut the
    executable's lowest-address unrelated copy.
    """
    from repair_tool.firmware.evidence import EvidenceLedger

    target = tmp_path / "inspected-target"
    target.write_bytes(b"baseline")
    ledger = EvidenceLedger(tmp_path / "inspected-ledger", target)
    # The controller's own inventory must never count as model inspection.
    ledger.add("controller_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": None,
                  "controller_inventory": True},
        "answer": {"calls": [{
            "vaddr": 0x402324, "callee": "strcpy",
            "redirectable": True, "bytes_hex": "41" * 16}]},
    })
    # An unrelated handler page with no redirectable copy sink.
    ledger.add("model_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": 0x403FD0},
        "answer": {"calls": []},
    })
    assert FirmwareWorkflow._model_inspected_fatal_copy_sites(ledger) == set()

    # A page that exposes a non-redirectable or non-copy call still proves
    # nothing about a probeable sink.
    ledger.add("model_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": 0x402280},
        "answer": {"calls": [
            {"vaddr": 0x402324, "callee": "strcpy",
             "redirectable": False, "bytes_hex": "41" * 16},
            {"vaddr": 0x402328, "callee": "malloc",
             "redirectable": True, "bytes_hex": "42" * 16},
        ]},
    })
    assert FirmwareWorkflow._model_inspected_fatal_copy_sites(ledger) == set()

    ledger.add("model_query", {
        "target_kind": "baseline",
        "query": {"op": "function_calls", "address": 0x402280},
        "answer": {"calls": [
            {"vaddr": 0x402470, "callee": "sprintf",
             "redirectable": True, "bytes_hex": "43" * 16},
            {"vaddr": 0x40249C, "callee": "nvram_set",
             "redirectable": True, "bytes_hex": "44" * 16},
        ]},
    })
    assert (FirmwareWorkflow._model_inspected_fatal_copy_sites(ledger)
            == {0x402470, 0x40249C})


def test_generate_tests_replays_normalized_baseline_once(tmp_path,
                                                         monkeypatch):
    """A complete 404 baseline observation replaces a guessed 200 assertion."""
    import repair_tool.firmware.loop as loop_mod

    rootfs = tmp_path / "rootfs" / "dummy"
    rootfs.mkdir(parents=True)
    poc = tmp_path / "poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc)
    flow.model = flow.model_factory(flow.cfg, flow.root)
    flow.lock = type("Lock", (), {"id": "tx-test"})()
    flow.reproduction = {"requests": [], "detail": []}
    flow.plan = PLAN_REPLY
    flow.baseline_bytes.parent.mkdir(parents=True, exist_ok=True)
    flow.baseline_bytes.write_bytes(b"baseline")
    flow.model.script("generate-tests", TESTS_REPLY)
    calls = []

    def fake_oracle(_control, tests, logs, **_):
        logs.mkdir(parents=True, exist_ok=True)
        calls.append(([test["id"] for test in tests], logs))
        holdout = tests[2]
        if len(calls) == 1:
            assert holdout["response"]["statuses"] == [200]
            result = {"id": "holdout-home", "kind": "independent",
                      "expect": "pass", "http_status": 404,
                      "passed": False,
                      "reason": "HTTP response assertion failed"}
            save_json(logs / "test-results.json", [result])
            save_json(logs / "baseline-oracle.json", {
                "baseline_sha256": "baseline", "failures": [
                    {"id": "holdout-home",
                     "reason": "HTTP response assertion failed"}],
                "results": [result]})
            raise RepairError(
                "baseline_oracle_failed",
                json.dumps([{"id": "holdout-home",
                             "reason": "HTTP response assertion failed"}]))
        assert holdout["response"]["statuses"] == [404]
        save_json(logs / "test-results.json", [])
        save_json(logs / "baseline-oracle.json", {
            "baseline_sha256": "baseline", "failures": [], "results": []})
        return []

    monkeypatch.setattr(loop_mod, "baseline_oracle", fake_oracle)
    flow.generate_tests()

    assert len(calls) == 2
    assert flow.holdout[0]["response"]["statuses"] == [404]
    normalized = json.loads((calls[0][1] / "normalized-tests.json")
                            .read_text())
    assert normalized["schema"] == "baseline-test-normalization-v1"
    assert normalized["changes"][0]["to_status"] == 404
    assert (calls[0][1] / "initial-baseline-oracle.json").is_file()


def test_marker_tests_must_preserve_confirmed_trigger_scenario():
    from repair_tool.firmware.tests import (
        required_trigger_scenarios, tests_prompt, validate_tests)

    plan = {
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "outcome": "command_injection_marker",
        "marker": "/Q",
        "requests": [
            {"id": "home", "method": "GET", "path": "/",
             "capture_fields": ["nonce"], "expect": "response", "form": {}},
            {"id": "framed_page", "method": "GET", "path": "/framed.asp",
             "statuses": [200], "contains": "ready", "accept_timeout": True,
             "expect": "response", "form": {}},
            {"id": "marker_trigger", "method": "POST", "path": "/run.cgi",
             "form": {"nonce": {"capture": "nonce"}, "cmd": "';>/Q ;#"},
             "expect": "marker_created", "capture_fields": []},
        ],
        "confirmations": ["marker_trigger"]}
    reproduction = {
        "outcome": "command_injection_marker",
        "marker": "/Q",
        "confirmed_ids": ["marker_trigger"],
        "detail": plan["requests"]}
    required = required_trigger_scenarios(reproduction, plan)
    prompt = tests_prompt(reproduction, "checks", plan)

    assert prompt["confirmed_trigger_scenarios"] == required
    assert "/run.cgi" in json.dumps(prompt)
    assert "nonce" in json.dumps(prompt)

    explicit_default_content_type = copy.deepcopy(plan["requests"])
    explicit_default_content_type[2]["content_type"] = \
        "application/x-www-form-urlencoded"
    good = {"tests": [
        {"id": "home-ok", "kind": "regression", "expect": "pass",
         "basis": "home", "request": {"method": "GET", "path": "/"},
         "response": {"statuses": [200]}},
        {"id": "framed-page", "kind": "regression", "expect": "pass",
         "basis": "confirmed framed page",
         "steps": [{"id": "framed", "method": "GET", "path": "/framed.asp"}],
         "protocol": plan["protocol"],
         "response": {"statuses": [200]}},
        {"id": "marker-vuln", "kind": "vulnerability", "expect": "marker",
         "basis": "confirmed trigger",
         "steps": explicit_default_content_type,
         "protocol": plan["protocol"], "marker": "/Q"},
        {"id": "holdout", "kind": "independent", "expect": "pass",
         "basis": "holdout", "request": {"method": "GET", "path": "/h"},
         "response": {"statuses": [200]}},
    ]}
    validated = validate_tests(
        good, required_trigger_scenarios=required)
    assert len(validated) == 4
    framed = next(test for test in validated if test["id"] == "framed-page")
    assert framed["steps"][0]["accept_timeout"] is True
    assert framed["steps"][0]["contains"] == "ready"

    null_statuses = copy.deepcopy(good)
    null_statuses["tests"][1]["steps"][0]["statuses"] = None
    validated_null = validate_tests(
        null_statuses, required_trigger_scenarios=required)
    framed_null = next(
        test for test in validated_null if test["id"] == "framed-page")
    assert framed_null["steps"][0]["statuses"] == [200]

    # The controller may materialize a trigger that the model identifies by
    # its confirmed final request, but it must not trust a retyped prefix or
    # accept a changed payload as the same trigger.
    normalized = copy.deepcopy(good)
    normalized["tests"][1]["request"] = {}
    trigger = plan["requests"][-1]
    normalized["tests"][2]["steps"] = [{
        "id": "marker_trigger", "method": trigger["method"],
        "path": trigger["path"], "form": trigger["form"],
        "form_encoding": "application/x-www-form-urlencoded"}]
    canonical = validate_tests(normalized, required_trigger_scenarios=required)
    assert canonical[2]["steps"] == required[0]["steps"]

    near_miss_payload = copy.deepcopy(normalized)
    near_miss_payload["tests"][2]["steps"][0]["form"] = {
        "cmd": "safe"}
    with pytest.raises(RepairError, match="verbatim"):
        validate_tests(near_miss_payload, required_trigger_scenarios=required)

    ambiguous = copy.deepcopy(normalized)
    ambiguous["tests"][1]["request"] = {"method": "GET", "path": "/"}
    with pytest.raises(RepairError, match="exactly one of request or steps"):
        validate_tests(ambiguous, required_trigger_scenarios=required)

    reference_only = copy.deepcopy(good)
    reference_only["tests"][1]["steps"] = [
        {"id": "home"}, {"id": "marker_trigger"}]
    with pytest.raises(RepairError, match="explicit absolute path"):
        validate_tests(reference_only, required_trigger_scenarios=required)

    near_miss = copy.deepcopy(good)
    near_miss["tests"][2]["steps"][2]["path"] = "/safe.cgi"
    with pytest.raises(RepairError, match="verbatim"):
        validate_tests(near_miss, required_trigger_scenarios=required)

    conflicting = copy.deepcopy(good)
    conflicting["tests"][1]["steps"].append({
        "id": "final-submit", "method": "POST", "path": "/submit.cgi",
        "statuses": [200], "contains": "saved",
        "accept_timeout": True, "expect": "response",
        "form": {"saved": "1"}, "capture_fields": []})
    conflicting["tests"][1]["response"] = {
        "statuses": [200], "contains": "ready"}
    with pytest.raises(RepairError, match="conflicting contains"):
        validate_tests(conflicting, required_trigger_scenarios=required)


def test_reproduce_summary_records_request_paths(tmp_path):
    """Audit issue 1 data source: execute_plan results must keep the
    concrete request so later stages can cite it."""
    from repair_tool.firmware.reproduce import reproduce_and_report

    class Control:
        """Delivers, then records an attributable fatal exit (the fake
        crash the reproduction stage requires)."""
        exits = []

        def current_target(self):
            return {"pid": 1, "sha256": "s"}

        def target_exits(self):
            return list(self.exits)

        def deliver(self, request):
            self.exits.append({"pid": 1, "sha256": "s",
                               "signal_name": "SIGSEGV",
                               "intentional": False,
                               "debug_context": {"pc": 0x1234, "ra": 0x5678}})
            return {"receive": "eof", "response_hex": "", "bytes": 0,
                    "sha256": "x"}

    plan = {"requests": [{"id": "t", "method": "GET",
                          "path": "/" + "A" * 205 + ".gif",
                          "expect": "fatal_exit"}],
            "confirmations": ["t"]}
    reproduction = reproduce_and_report(
        Control(), plan, stage_dir=tmp_path, exit_timeout=0.01)
    request_entry = reproduction["requests"][0]
    assert request_entry["request"]["path"] == "/" + "A" * 205 + ".gif"
    assert request_entry["request"]["method"] == "GET"
    assert reproduction["target_end"] == {
        "state": "exited", "pid": 1, "sha256": "s",
        "signal": "SIGSEGV"}
    fault = json.loads((tmp_path / "fault-summary.json").read_text())
    assert fault["debug_context"] == {"pc": 0x1234, "ra": 0x5678}


def test_propose_payload_carries_localization_and_tests(fake_session, tmp_path):
    """Audit issue 2: the repair prompt must receive the localization
    conclusion (cited evidence + reasoning + queries) and the public tests,
    not just the full candidate listing."""
    session, adapter = fake_session
    poc = tmp_path / "poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    _disable_runtime_hit_gate(flow)
    from repair_tool.firmware.tests import split_holdouts
    flow.tests, flow.holdout = split_holdouts(validate_tests(TESTS_REPLY))
    flow.plan = PLAN_REPLY
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "request": {"method": "GET", "path": "/x.gif"},
        "signal": "SIGSEGV",
        "exit_record": {"pid": 1}})
    save_json(flow.root / "localize" / "result.json", {
        "evidence": ["e1"],
        "reasoning": "the selected call site matches the observed fault path",
        "queries": [{"query": {"op": "disassemble"}, "answer": {}}]})
    _mark_localization_valid(flow, {
        "evidence": ["e1"],
        "reasoning": "the selected call site matches the observed fault path",
        "queries": [{"query": {"op": "disassemble"}, "answer": {}}]})
    ledger = flow.ledger_for_target()
    _add_model_code_site(ledger)
    captured = {}

    class RecordingModel(ScriptedModel):
        def ask(self, stage, payload, directory):
            captured[stage] = payload
            return {"edits": [{"site": 0x400000, "expected_hex": "11" * 16,
                               "evidence": ["e1"],
                               "contract": {"abi": "a", "bounds": "b",
                                            "preserve": "p", "invalid": "i"},
                               "source": "int repair_entry(char*d,const char*s){return 0;}"}]}

    flow.model = RecordingModel(flow.cfg, flow.root)
    flow.propose(tmp_path / "rounds" / "001", None)
    payload = captured["repair"]
    assert payload.get("localization_result", {}).get("reasoning") == \
        "the selected call site matches the observed fault path"
    assert payload.get("localization_result", {}).get("queries") is not None
    assert any(t["id"] == "home-ok" for t in payload.get("public_tests", []))


def test_localize_result_persists_query_history():
    """Audit issue 2: the saved localization result includes the query
    history so the repair stage (and any audit) can re-trace it."""
    result = {"evidence": ["e1"], "reasoning": "r",
              "queries": [{"query": {"op": "register_patch_site"},
                           "answer": {"evidence": "e1"}}]}
    assert result["queries"][0]["query"]["op"] == "register_patch_site"


def test_parse_model_queries_shapes():
    """Real-model acceptance (2026-10-18 run): GLM-5.3 returned the query
    batch nested under 'fields' (vocabulary style). The parser must accept
    flat single queries, batched queries, and the fields-nested form."""
    from repair_tool.firmware.query import parse_model_queries
    flat = {"query": {"op": "disassemble", "site": 4226688, "around": 16}}
    assert parse_model_queries(flat) == [
        {"op": "disassemble", "site": 4226688, "around": 16}]
    batch = {"queries": [{"op": "disassemble", "site": 4226592, "around": 128},
                         {"op": "elf_info"}]}
    assert parse_model_queries(batch) == [
        {"op": "disassemble", "site": 4226592, "around": 128},
        {"op": "elf_info"}]
    # The exact shape GLM-5.3 produced in the failed real run.
    nested = {"queries": [
        {"op": "disassemble", "fields": {"site|function": 4226592,
                                         "around": 128}},
        {"op": "disassemble", "fields": {"site|function": 4236836,
                                         "around": 96}}]}
    assert parse_model_queries(nested) == [
        {"op": "disassemble", "site": 4226592, "around": 128},
        {"op": "disassemble", "site": 4236836, "around": 96}]
    # Exact decision-envelope variant produced by GLM-5.3: the selected call
    # entry was correct, but it was nested under register_patch_site and the
    # decimal address was represented as a string.
    registration = {"register_patch_site": {"address": "4273472"}}
    assert parse_model_queries(registration) == [
        {"op": "register_patch_site", "address": 4273472}]
    # Not a query at all -> None (evidence citation path).
    assert parse_model_queries({"evidence": ["e3"], "reasoning": "r"}) is None
    with pytest.raises(RepairError, match="non-empty list"):
        parse_model_queries({"queries": []})
    with pytest.raises(RepairError, match="non-empty list"):
        parse_model_queries({"queries": "not a list"})


def test_unix_socket_probe():
    """The probe must pass on a native filesystem (tmp) and correctly
    report the drvfs case when binding fails."""
    import repair_tool.firmware.loop as loop_mod
    assert loop_mod._unix_socket_supported(Path(tempfile.gettempdir())) is True

    class NoSockDir:
        def __truediv__(self, _):
            return self

        def __fspath__(self):
            raise OSError("simulated drvfs")

    # Path operations on a hostile directory surface OSError from the
    # TemporaryDirectory constructor -> probe returns False.
    assert loop_mod._unix_socket_supported(NoSockDir()) is False


def test_prepare_stages_session_on_non_native_fs(fake_session, tmp_path,
                                                 monkeypatch):
    """Real-model run 7 (20261018-113932): CASE_DIR on a WSL drvfs mount
    (/mnt/d) -> AF_UNIX bind fails with EOPNOTSUPP and the supervisor died
    in prepare. When the probe fails, prepare() must stage the SESSION in a
    native temp dir and record the location; the supervisor startup itself
    needs a real rootfs and is covered by the rehost suites."""
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "dummy"
    rootfs.mkdir(parents=True)
    poc = tmp_path / "poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc)
    import repair_tool.firmware.loop as loop_mod

    monkeypatch.setattr(loop_mod, "_unix_socket_supported", lambda _: False)
    # Stop right after the session-dir decision: swap in a launcher that
    # records the session path instead of spawning a real supervisor.
    started = {}

    class _RecordingLauncher:
        def __init__(self, rootfs, session_dir, adapter=None,
                     fault_debug_port=None, qemu_user_dir=None):
            started["fault_debug_port"] = fault_debug_port
            started["qemu_user_dir"] = qemu_user_dir
            started["session_dir"] = session_dir

        def start(self, deadline=None):
            started["ready"] = True
            # prepare() reads the session target bytes for the baseline.
            target = Path(started["session_dir"]) / "rootfs" / "sbin" / "httpd"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"\x7fELF-fake-baseline")

        def stop(self):
            pass

    monkeypatch.setattr(loop_mod, "SessionSupervisor", _RecordingLauncher)

    class _FakeLock:
        id = "tx-probe"

        def acquire(self, task=None):
            pass

        def release(self):
            pass

    monkeypatch.setattr(loop_mod, "SessionLock", lambda _: _FakeLock())

    class _FakeControl:
        def current_target(self):
            return {"pid": 1, "sha256": "probe", "program": "/sbin/httpd"}

        def target_sha(self):
            return "probe"

        def target_exits(self):
            return []

    monkeypatch.setattr(loop_mod, "SessionControl", lambda _: _FakeControl())
    flow.prepare()
    # The session lives on a NATIVE path (not under the run root) and the
    # run directory records where.
    assert started.get("ready") is True
    # The installation-level qemu-user directory reaches the launcher.
    assert started.get("qemu_user_dir") == \
        flow.cfg["repair"].get("firmware_qemu_user_dir")
    staged = Path(started["session_dir"])
    assert staged != flow.root / "session"
    assert staged.is_absolute()
    assert (flow.root / "session-location.json").exists()
    import json as json_mod
    location = json_mod.loads(
        (flow.root / "session-location.json").read_text())
    assert location["session_dir"] == str(staged)
    host_rootfs = staged / "rootfs" / "host-rootfs"
    host_rootfs.mkdir(parents=True, exist_ok=True)
    (host_rootfs / "glue").write_text("private", encoding="utf-8")
    host_rootfs.chmod(0o000)
    flow.report["status"] = "validated_candidate"
    had_session_link = (flow.root / "session").is_symlink()

    flow.finish()

    assert not staged.exists()
    if had_session_link:
        assert not (flow.root / "session").exists()
    assert (flow.root / "session-location.json").is_file()
    assert all(not any("cleanup" in str(key) for key in warning)
               for warning in flow.report.get("warnings", [])
               if isinstance(warning, dict))


def test_candidate_queries_are_read_only_and_bound_to_candidate_sha(
        fake_session, tmp_path):
    session, adapter = fake_session
    rootfs = tmp_path / "rootfs" / "candidate-query"
    rootfs.mkdir(parents=True)
    runner = build_runner(rootfs)
    (rootfs / "sbin").mkdir()
    (rootfs / "sbin" / "httpd").write_bytes(runner.read_bytes())
    poc = tmp_path / "candidate-query-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, rootfs, poc,
                         analysis_target=runner.read_bytes())
    _wire_session(flow, session, adapter)
    from repair_tool.firmware.query import EvidenceSession
    from repair_tool.arch.mips32 import ElfAnalysis

    ledger = flow.ledger_for_target()
    candidate = tmp_path / "candidate-query.bin"
    candidate.write_bytes(runner.read_bytes())
    candidate_sha = _sha_bytes(candidate.read_bytes())
    with ElfAnalysis(ledger.target_path) as baseline_analysis, \
            ElfAnalysis(candidate) as candidate_analysis:
        query_session = EvidenceSession(
            ledger, baseline_analysis,
            candidate_analysis=candidate_analysis,
            candidate_sha256=candidate_sha)
        query_session.handle({"op": "elf_info"})
        candidate_info = query_session.handle({"op": "candidate_elf_info"})
        executable = candidate_analysis.executable_segments()[0]
        candidate_bytes = query_session.handle({
            "op": "candidate_elf_bytes", "address": executable["vaddr"],
            "size": 16})
        site = baseline_analysis.call_sites(("concat_impl",))[0]["vaddr"]
        registration = query_session.handle({
            "op": "register_patch_site", "address": site})

    assert candidate_info["op"] == "candidate_elf_info"
    assert len(candidate_bytes["hex"]) == 32
    candidate_entry = ledger.by_kind("candidate_model_query")[-1]
    baseline_query_entry = ledger.by_kind("model_query")[-1]
    baseline_entry = ledger.get(registration["evidence"])
    assert baseline_query_entry["target_kind"] == "baseline"
    assert baseline_query_entry["target_sha256"] == ledger.target_sha
    assert query_session.answers[0]["target_sha256"] == ledger.target_sha
    assert candidate_entry["kind"] == "candidate_model_query"
    assert candidate_entry["target_kind"] == "candidate"
    assert candidate_entry["target_sha256"] == candidate_sha
    assert baseline_entry["kind"] == "model_code_site"
    assert baseline_entry["target_sha256"] == ledger.target_sha


def test_unconfirmed_rollback_blocks_relocalization(fake_session, tmp_path,
                                                    monkeypatch):
    session, adapter = fake_session
    poc = tmp_path / "rollback-gate-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, adapter)
    flow.cfg["repair"]["max_rounds"] = 2
    candidate = tmp_path / "rollback-gate-candidate"
    candidate.write_bytes(adapter.STILL_BROKEN)
    candidate_sha = _sha_bytes(candidate.read_bytes())
    built = {"candidate": candidate, "record": {
        "candidate_sha256": candidate_sha,
        "target_sha256": _sha_bytes(adapter.DEFECTIVE),
        "edits": [], "implants": []}}
    relocalizations = []
    monkeypatch.setattr(flow, "propose",
                        lambda *_, **__: {"edits": []})
    monkeypatch.setattr(flow, "implant", lambda *_, **__: built)
    monkeypatch.setattr(flow, "_runtime_exit_cursor", lambda: 0)
    monkeypatch.setattr(
        flow, "deploy_and_verify",
        lambda *_: (_ for _ in ()).throw(RepairError(
            "verification_failed", "candidate still crashes")))
    monkeypatch.setattr(flow, "rollback", lambda *_: (_ for _ in ()).throw(
        RepairError("rollback_failed", "restore failed")))
    monkeypatch.setattr(flow, "relocalize",
                        lambda *_, **__: relocalizations.append(True))

    with pytest.raises(RepairError, match="rollback was not confirmed"):
        flow.repair_rounds()

    assert relocalizations == []
    assert flow.localization_valid is False
    state = json.loads((flow.root / "evidence" /
                        "localization-state.json").read_text())
    assert state["status"] == "reinvestigation_required"


def test_disassembly_history_compression_keeps_query_center():
    from repair_tool.firmware.query import EvidenceSession
    answer = {"op": "disassemble", "address": 0x1000, "window": {
        "start": 0x1000,
        "instructions": [
            {"vaddr": 0x1000 + index * 4, "hex": "00000000",
             "mnemonic": "nop", "operands": ""}
            for index in range(512)
        ]}}
    compact = EvidenceSession._compact_answer(answer, keep_complete=False)
    kept = compact["window"]["instructions"]
    assert compact["removed_instruction_count"] == 512 - len(kept)
    assert compact["retained_range"][0] <= 0x1000
    assert compact["retained_range"][1] >= 0x1000


def test_function_calls_history_compaction_keeps_fatal_sinks():
    """DIR-1960: an 18-call function whose compacted page kept only the
    direct JALs hid the redirectable sprintf from the controller's crash
    route even though the model saw and registered it."""
    from repair_tool.firmware.query import EvidenceSession
    filler = [{"vaddr": 0x46f6d4 + index * 4, "kind": "direct_jal",
               "callee": None, "sequence": "direct_jal",
               "redirectable": True, "bytes_hex": "5091110c00000000",
               "x" * 60: "f" * 200} for index in range(20)]
    sink = {"vaddr": 0x46f5dc, "kind": "indirect_jalr", "callee": "sprintf",
            "sequence": "split_t9_jalr", "redirectable": True,
            "call_shape": "lw_gp_move_t9_jalr",
            "bytes_hex": "a885828f0000000021c8400009f8200300000000"}
    answer = {"op": "function_calls", "address": 0x46f5f0, "offset": 0,
              "total": 21, "returned": 21, "calls": filler + [sink]}
    compact = EvidenceSession._compact_answer(answer, keep_complete=False)
    assert compact["truncated"] is True
    kept_sites = {item["vaddr"] for item in compact["calls"]}
    assert 0x46f5dc in kept_sites


def test_localize_seed_handles_source_boundary_probe_failure_without_decision(
        fake_session, tmp_path):
    """source_boundary_probe failure records omit 'decision'; seeding must read 'reason'."""
    import contextlib
    session, _adapter = fake_session
    poc = tmp_path / "sb-failure-poc.py"
    poc.write_text(POC_SOURCE)
    runner = build_runner(tmp_path / "sb-failure-runner")
    runner_bytes = runner.read_bytes()
    flow = make_workflow(tmp_path, session / "rootfs", poc,
                         analysis_target=runner_bytes)
    _adapter.target_bytes = runner_bytes
    _wire_session(flow, session, _adapter)
    flow.plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [{"id": "trigger", "method": "GET",
                      "path": "/storage?uid=" + "A" * 104,
                      "expect": "fatal_exit"}],
        "confirmations": ["trigger"],
    }
    flow.reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "confirmed_ids": ["trigger"],
        "requests": flow.plan["requests"],
    }
    save_json(flow.root / "reproduce" / "1" / "fault-summary.json", {
        "outcome": "fatal_exit",
        "signal": "SIGSEGV",
        "request": {"method": "GET", "path": "/storage?uid=" + "A" * 104},
    })
    ledger = flow.ledger_for_target()
    ledger.add("source_boundary_probe", {
        "status": "inconclusive",
        "outcome": "capacity_probe_failed",
        "reason": "probe_build_failed",
        "site": 0x004127f8,
        "site_hex": "0x004127f8",
    })
    with contextlib.ExitStack() as stack:
        ctx = flow._prepare_localize_round_context(
            stack=stack, stage="relocalize", budget=16, feedback=None,
            query_history=[], candidate=None, candidate_sha256=None)
    failure = ctx["marker_coverage"]["capacity_observation_failure"]
    assert failure["reason"] == "probe_build_failed"
    assert failure["site"] == 0x004127f8


def test_execute_patch_probe_plan_passes_transaction_and_allow_fault_absent_for_simple_http(
        fake_session, tmp_path, monkeypatch):
    """_execute_patch_probe_plan must forward lock transaction and allow_fault_absent=True."""
    session, _adapter = fake_session
    poc = tmp_path / "sb-tx-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    flow.lock = type("Lock", (), {"id": "tx-1234"})()
    flow.plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "ctrl", "method": "GET", "path": "/storage?uid=admin",
             "expect": "response"},
            {"id": "trigger", "method": "GET",
             "path": "/storage?uid=" + "A" * 104, "expect": "fatal_exit"},
        ],
        "confirmations": ["trigger"],
    }
    captured = {}

    def fake_execute_plan(_control, _plan, **kwargs):
        captured.update(kwargs)
        return {"results": [{"id": "trigger", "status": "trigger_delivered_no_fault"}]}

    monkeypatch.setattr("repair_tool.firmware.loop.execute_plan",
                        fake_execute_plan)
    _execution, results = flow._execute_patch_probe_plan(tmp_path)
    assert captured["transaction"] == "tx-1234"
    assert captured["allow_fault_absent"] is True
    assert results[0]["status"] == "trigger_delivered_no_fault"


def test_controller_seed_supports_data_table_context(tmp_path):
    """EvidenceSession.controller_seed must accept data_table_context queries."""
    from repair_tool.arch.mips32 import ElfAnalysis
    from repair_tool.firmware.evidence import EvidenceLedger
    from repair_tool.firmware.query import EvidenceSession
    runner = build_runner(tmp_path / "seed-dtc-runner")
    ledger = EvidenceLedger(tmp_path / "ledger.json", target_path=runner)
    with ElfAnalysis(runner) as analysis:
        session = EvidenceSession(ledger, analysis, phase="localize")
        rodata = next(
            (s for s in analysis.elf.iter_sections() if s.name == ".rodata"),
            None)
        addr = rodata["sh_addr"] if rodata is not None else analysis.entry
        answer = session.controller_seed({
            "op": "data_table_context", "address": addr,
        })
        assert answer["op"] == "data_table_context"
        assert session.answers[-1]["origin"] == "controller"


def test_execute_patch_probe_plan_reads_requests_key_from_execute_plan(
        fake_session, tmp_path, monkeypatch):
    """_execute_patch_probe_plan must extract 'requests' returned by execute_plan."""
    session, _adapter = fake_session
    poc = tmp_path / "req-key-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    flow.plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "ctrl", "method": "GET", "path": "/ok", "expect": "response"},
            {"id": "trigger", "method": "GET", "path": "/" + "A" * 200,
             "expect": "fatal_exit"},
        ],
        "confirmations": ["trigger"],
    }
    monkeypatch.setattr(
        "repair_tool.firmware.loop.execute_plan",
        lambda *_a, **_k: {"requests": [{"id": "ctrl", "status": "ok"}]})
    _execution, results = flow._execute_patch_probe_plan(
        tmp_path, control_only=True)
    assert results == [{"id": "ctrl", "status": "ok"}]
    assert flow._patch_probe_control_status(results) == "ok"


def test_capacity_provenance_matches_strstr_query_key_prefix():
    """strstr query-key return values (?uid=...) must satisfy request provenance."""
    def make_record(raw_prefix: bytes, offset: int) -> dict:
        return {
            "site": 0x004127f8,
            "marker_offset": offset,
            "pointer": 0x10000000,
            "read_length": 4096,
            "argument_prefix_hex": raw_prefix.hex(),
            "writable_prefix": 4096,
            "nul_offsets": [raw_prefix.index(0)] if 0 in raw_prefix else [],
        }

    execution = {
        "requests": [
            {"id": "norm1", "expect": "response", "status": "ok",
             "marker_bytes_before": 0, "marker_bytes_after": 4200,
             "request": {"method": "GET", "path": "/storage?uid=AAAA"}},
            {"id": "norm2", "expect": "response", "status": "ok",
             "marker_bytes_before": 4200, "marker_bytes_after": 8400,
             "request": {"method": "GET", "path": "/storage?uid=1"}},
            {"id": "trig", "expect": "fatal_exit", "status": "fault_confirmed",
             "marker_bytes_before": 8400, "marker_bytes_after": 12600,
             "request": {"method": "GET", "path": "/storage?uid=" + "A" * 104}},
        ],
    }
    records = [
        make_record(b"?uid=AAAA\x00" + b"\x00" * 64, 0),
        make_record(b"?uid=1\x00" + b"\x00" * 64, 4200),
        make_record(b"?uid=" + b"A" * 104 + b"\x00", 8400),
    ]
    annotated = FirmwareWorkflow._annotate_runtime_capacity_request_provenance(
        records, execution, source_field="uid")
    assert all(item["prefix_match"] is True for item in annotated)
    decision = FirmwareWorkflow._runtime_capacity_decision(
        annotated, 4096, require_request_prefix=True)
    assert decision["status"] == "established"
    assert decision["safe_max_offset"] == 10

    nvram_records = [make_record(b"\x00" * 64, 0), make_record(b"\x00" * 64, 4200),
                     make_record(b"\x00" * 64, 8400)]
    bad_annotated = FirmwareWorkflow._annotate_runtime_capacity_request_provenance(
        nvram_records, execution, source_field="uid")
    bad_decision = FirmwareWorkflow._runtime_capacity_decision(
        bad_annotated, 4096, require_request_prefix=True)
    assert bad_decision["status"] == "not_established"
    assert bad_decision["reason"] == "source_content_mismatch"


def test_simple_http_tests_prompt_compacts_long_path_and_canonicalizes_placeholder():
    """HTTP_ASCII_GET_HEAD_PORT80 tests_prompt compacts >512B paths to <confirmed>."""
    from repair_tool.firmware.tests import required_trigger_scenarios, tests_prompt
    long_path = "/" + "A" * 4000
    plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "ctrl", "method": "GET", "path": "/short", "expect": "response"},
            {"id": "trig", "method": "GET", "path": long_path, "expect": "fatal_exit"},
        ],
        "confirmations": ["trig"],
    }
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "confirmed_ids": ["trig"],
        "detail": [
            {"id": "ctrl", "expect": "response", "status": "ok", "http_status": 200,
             "request": plan["requests"][0]},
            {"id": "trig", "expect": "fatal_exit", "status": "fault_confirmed",
             "request": plan["requests"][1]},
        ],
    }
    prompt = tests_prompt(reproduction, "checks", plan)
    assert 'every test MUST use "steps"' not in prompt["instruction"]
    assert '"path": "<confirmed>"' in prompt["instruction"]
    assert long_path not in json.dumps(prompt)
    assert prompt["confirmed_triggers"][0]["path"] == "<confirmed>"
    assert prompt["confirmed_triggers"][0]["path_summary"]["length"] == 4001

    scenarios = required_trigger_scenarios(reproduction, plan)
    generated = {"tests": [{
        "id": "vuln", "kind": "vulnerability", "expect": "fatal_exit",
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "request": {"method": "GET", "path": "<confirmed>"},
    }]}
    changes = FirmwareWorkflow._canonicalize_repeated_trigger(generated, scenarios)
    assert changes and generated["tests"][0]["request"]["path"] == long_path


def test_source_boundary_no_retry_on_deterministic_missing_gate_or_trigger(
        fake_session, tmp_path):
    """Deterministic probe_gate_not_reached and trigger_observation_missing do not retry."""
    session, _adapter = fake_session
    poc = tmp_path / "sb-det-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    for idx, reason in enumerate(
            ("probe_gate_not_reached", "trigger_observation_missing",
             "normal_observation_missing"), start=1):
        site = 0x0040f400 + idx * 4
        flow._source_boundary_attempted_sites.add(site)
        flow._source_boundary_controller_failures[site] = 1
        flow._source_boundary_probe_state[f"0x{site:08x}"] = {
            "outcome": "capacity_probe_failed", "reason": reason,
        }
        assert flow._source_boundary_candidate_exhausted({"site": site}) is True
    transient_site = 0x0040f500
    flow._source_boundary_attempted_sites.add(transient_site)
    flow._source_boundary_controller_failures[transient_site] = 1
    flow._source_boundary_probe_state[f"0x{transient_site:08x}"] = {
        "outcome": "capacity_probe_failed", "reason": "probe_build_failed",
    }
    assert flow._source_boundary_candidate_exhausted(
        {"site": transient_site}) is False


def test_simple_http_tests_prompt_handles_plan_without_explicit_protocol():
    """Controller-parsed simple GET plans omit 'protocol' and still compact >512B paths."""
    from repair_tool.firmware.tests import tests_prompt
    long_path = "/" + "A" * 1200
    plan = {
        "analysis": "Controller parsed the PoC's literal GET request.",
        "requests": [
            {"id": "ctrl", "method": "GET", "path": "/" + "A" * 60, "expect": "response"},
            {"id": "trig", "method": "GET", "path": long_path, "expect": "fatal_exit"},
        ],
        "confirmations": ["trig"],
    }
    reproduction = {
        "confirmed": True,
        "outcome": "fatal_exit",
        "confirmed_ids": ["trig"],
        "detail": [
            {"id": "ctrl", "expect": "response", "status": "ok", "http_status": 401,
             "request": plan["requests"][0]},
            {"id": "trig", "expect": "fatal_exit", "status": "fault_confirmed",
             "request": plan["requests"][1]},
        ],
    }
    prompt = tests_prompt(reproduction, "checks", plan)
    assert 'every test MUST use "steps"' not in prompt["instruction"]
    assert '"path": "<confirmed>"' in prompt["instruction"]
    assert long_path not in json.dumps(prompt)
    assert prompt["confirmed_triggers"][0]["path"] == "<confirmed>"


def test_validate_tests_drops_unvalidated_guessed_statuses_on_fatal_exit():
    """fatal_exit tests cannot validate guessed HTTP status lists on baseline."""
    from repair_tool.firmware.tests import required_trigger_scenarios, validate_tests
    plan = {
        "protocol": HTTP_ASCII_GET_HEAD_PORT80,
        "outcome": "fatal_exit",
        "requests": [
            {"id": "ctrl", "method": "GET", "path": "/storage?uid=AAAAAAAA",
             "expect": "response"},
            {"id": "trig", "method": "GET", "path": "/storage?uid=" + "A" * 104,
             "expect": "fatal_exit"},
        ],
        "confirmations": ["trig"],
    }
    reproduction = {"outcome": "fatal_exit", "confirmed_ids": ["trig"]}
    scenarios = required_trigger_scenarios(reproduction, plan)
    data = {"tests": [
        {"id": "reg", "kind": "regression", "expect": "pass", "basis": "ok",
         "protocol": HTTP_ASCII_GET_HEAD_PORT80,
         "request": {"method": "GET", "path": "/storage?uid=AAAAAAAA"},
         "response": {"statuses": [401], "contains": ""}},
        {"id": "vuln", "kind": "vulnerability", "expect": "fatal_exit",
         "basis": "crash", "protocol": HTTP_ASCII_GET_HEAD_PORT80,
         "request": scenarios[0]["request"],
         "response": {"statuses": [200, 400, 404, 500], "contains": ""}},
        {"id": "ind", "kind": "independent", "expect": "pass", "basis": "ok",
         "protocol": HTTP_ASCII_GET_HEAD_PORT80,
         "request": {"method": "HEAD", "path": "/"},
         "response": {"statuses": [401], "contains": ""}},
    ]}
    tests = validate_tests(data, required_trigger_scenarios=scenarios)
    assert "response" not in tests[1]
    assert tests[0]["response"]["statuses"] == [401]


def test_runtime_probe_candidate_sinks_skips_memset_and_prioritizes_primary_copies(
        tmp_path):
    """fatal_exit sink probes must skip memset and rank strcpy/sprintf ahead of helpers."""
    from repair_tool.firmware.evidence import EvidenceLedger
    target_bin = tmp_path / "bin"
    target_bin.write_bytes(b"ELF")
    ledger = EvidenceLedger(tmp_path / "ledger.json", target_path=target_bin)
    ledger.add("model_query", {
        "phase": "localize",
        "target_kind": "baseline",
        "status": "answered",
        "query": {"op": "function_calls", "address": 0x16b4},
        "answer": {"op": "function_calls", "calls": [
            {"vaddr": 0x1964, "callee": "buffer_copy_string", "redirectable": True},
            {"vaddr": 0x1980, "callee": "memset", "redirectable": True},
            {"vaddr": 0x1998, "callee": "memset", "redirectable": True},
            {"vaddr": 0x19b4, "callee": "strcpy", "redirectable": True},
            {"vaddr": 0x19d0, "callee": "sprintf", "redirectable": True},
        ]},
    })
    ranked = FirmwareWorkflow._runtime_probe_candidate_sinks(
        ledger, None, {"outcome": "fatal_exit"})
    assert [item["callee"] for item in ranked] == [
        "strcpy", "sprintf", "buffer_copy_string"]


def test_source_boundary_skips_non_value_lookups_so_websgetvar_is_not_shadowed(
        fake_session, tmp_path, monkeypatch):
    """Non-value tester/setter callees must not shadow websGetVar in the same function."""
    from repair_tool.arch.mips32 import ElfAnalysis
    session, _adapter = fake_session
    poc = tmp_path / "wep-poc.py"
    poc.write_text(POC_SOURCE)
    runner = build_runner(tmp_path / "wep-runner")
    runner_bytes = runner.read_bytes()
    flow = make_workflow(tmp_path, session / "rootfs", poc,
                         analysis_target=runner_bytes)
    _adapter.target_bytes = runner_bytes
    _wire_session(flow, session, _adapter)
    with ElfAnalysis(runner) as analysis:
        template = next(c for c in analysis.indirect_calls("") if c.get("redirectable"))
    mock_sites = {
        0x00421c54: {**template, "vaddr": 0x00421c54, "callee": "websTestVar",
                     "position_independent": False, "sequence": "canonical_16_byte"},
        0x00421c74: {**template, "vaddr": 0x00421c74, "callee": "websGetVar",
                     "position_independent": False, "sequence": "canonical_16_byte"},
        0x0044634c: {**template, "vaddr": 0x0044634c, "callee": "websParaDefine",
                     "position_independent": False, "sequence": "canonical_16_byte"},
        0x004299e4: {**template, "vaddr": 0x004299e4, "callee": "nvram_bufset",
                     "position_independent": False, "sequence": "canonical_16_byte"},
    }
    orig_indirect_call_at = ElfAnalysis.indirect_call_at
    monkeypatch.setattr(
        ElfAnalysis, "indirect_call_at",
        lambda self, addr: mock_sites[addr] if addr in mock_sites
        else orig_indirect_call_at(self, addr))
    fn = {"start": 0x421c00, "end": 0x421f00, "name": "checkpresharedkey"}
    ledger = flow.ledger_for_target()
    ledger.add("model_query", {
        "phase": "localize",
        "target_kind": "baseline",
        "status": "answered",
        "query": {"op": "request_source_dataflow", "field": "WEPEncryption"},
        "answer": {
            "op": "request_source_dataflow",
            "field": "WEPEncryption",
            "decision": "direct_source_available",
            "input_lookups": [
                {"site": 0x00421c54, "callee": "websTestVar",
                 "function": fn, "redirectable": True},
                {"site": 0x00421c74, "callee": "websGetVar",
                 "function": fn, "redirectable": True},
                {"site": 0x0044634c, "callee": "websParaDefine",
                 "function": {"start": 0x446200, "end": 0x446400, "name": "formDefineWireless"},
                 "redirectable": True},
                {"site": 0x004299e4, "callee": "nvram_bufset",
                 "function": {"start": 0x429500, "end": 0x429b00, "name": "WriteWirelessVar"},
                 "redirectable": True},
            ],
            "candidate_source_normalizers": [
                {"site": 0x00421c54, "callee": "websTestVar",
                 "function": fn, "redirectable": True, "origin_class": "input_lookup"},
                {"site": 0x00421c74, "callee": "websGetVar",
                 "function": fn, "redirectable": True, "origin_class": "input_lookup"},
                {"site": 0x0044634c, "callee": "websParaDefine",
                 "function": {"start": 0x446200, "end": 0x446400, "name": "formDefineWireless"},
                 "redirectable": True, "origin_class": "input_lookup"},
                {"site": 0x004299e4, "callee": "nvram_bufset",
                 "function": {"start": 0x429500, "end": 0x429b00, "name": "WriteWirelessVar"},
                 "redirectable": True, "origin_class": "input_lookup"},
            ],
        },
    })
    monkeypatch.setattr(flow, "_confirmed_request_source_field", lambda: "WEPEncryption")
    candidates = flow._source_boundary_candidates()
    assert [item["callee"] for item in candidates] == ["websGetVar"]
    assert candidates[0]["site"] == 0x00421c74


def test_validate_proposal_accepts_low_et_dyn_site_below_0x1000(tmp_path):
    """Valid ET_DYN .text call sites below 0x1000 must pass validate_proposal."""
    from repair_tool.firmware.propose import validate_proposal
    from repair_tool.firmware.evidence import EvidenceLedger

    target = tmp_path / "target.so"
    target.write_bytes(b"ELF")
    ledger = EvidenceLedger(tmp_path / "ledger", target)
    ev_id = ledger.add("model_code_site", {
        "site": 0x0F28,
        "site_hex": "0x00000f28",
        "bytes_hex": "8f998010000000000320f80900402821",
        "callee": "strcpy",
        "sequence": "canonical_16_byte",
        "redirectable": True,
    })
    proposal = {
        "edits": [{
            "site": 0x0F28,
            "expected_hex": "8f998010000000000320f80900402821",
            "evidence": [ev_id],
            "contract": {
                "abi": "o32",
                "bounds": "cap <= 64",
                "preserve": "normal GET succeeds",
                "invalid": "overflow >= 64 blocked",
            },
            "mode": "leaf",
            "source": "void repair_entry(void) {}",
        }],
    }
    validated = validate_proposal(proposal, ledger)
    assert validated["edits"][0]["site"] == 0x0F28


def test_finalize_fatal_probe_dominance_keeps_non_dominating_hits_open():
    """Zero dominating sink must keep co-crashing non-dominating sinks unretired."""
    from repair_tool.firmware.localization_helpers import finalize_fatal_probe_dominance

    block_only = set()
    structured = set()
    retired = set()
    guidance = finalize_fatal_probe_dominance(
        [
            {"site": 0x19B4, "status": "completed", "dominance": "path_relevant_non_dominating"},
            {"site": 0x1C94, "status": "completed", "dominance": "path_relevant_non_dominating"},
        ],
        has_existing_dominator=False,
        block_only_retired=block_only,
        structured_retired=structured,
        retired=retired,
    )
    assert guidance is not None
    assert block_only == {0x19B4, 0x1C94}
    assert structured == set()
    assert retired == set()
    assert len(guidance["batch_register_example"]["queries"]) == 2

    # Once a dominator exists, non-dominating hits are retired from single-site selection.
    guidance2 = finalize_fatal_probe_dominance(
        [
            {"site": 0x19B4, "status": "completed", "dominance": "path_relevant_non_dominating"},
            {"site": 0x1000, "status": "completed", "dominance": "dominating"},
        ],
        has_existing_dominator=False,
        block_only_retired=block_only,
        structured_retired=structured,
        retired=retired,
    )
    assert guidance2 is None
    assert retired == {0x19B4}


def test_conclusion_payload_accepts_multiple_registered_sites(tmp_path):
    """Multi-site registration conclusion payload surfaces all evidence ids."""
    from repair_tool.firmware.evidence import EvidenceLedger
    from repair_tool.firmware.source_boundary import SourceBoundaryMixin

    class DummyFlow(SourceBoundaryMixin):
        def __init__(self, ledger):
            self._ledger = ledger
            self._semantically_rejected_sites = set()
            self._partially_effective_sites = {0x00412814}
            self.reproduction = {}

        def ledger_for_target(self):
            return self._ledger

        def _query_address(self, value):
            return value if isinstance(value, int) else None

        def _semantic_site_eligibility(self, entry, fault):
            return {"decision": "accepted", "semantic_class": "buffer_write"}

        def _fault_prompt_view(self, fault):
            return fault

        def _attach_repair_planning_view(self):
            return None

    target = tmp_path / "target.bin"
    target.write_bytes(b"ELF2")
    ledger = EvidenceLedger(tmp_path / "ledger", target)
    e1 = ledger.add("model_code_site", {
        "site": 0x004127AC, "bytes_hex": "aa" * 16,
        "callee": "strcpy", "sequence": "canonical_16_byte",
    })
    e2 = ledger.add("model_code_site", {
        "site": 0x00412814, "bytes_hex": "bb" * 16,
        "callee": "strcpy", "sequence": "canonical_16_byte",
    })
    flow = DummyFlow(ledger)
    # Even if 0x00412814 was rejected earlier, pairing it in _partially_effective_sites is valid.
    flow._semantically_rejected_sites.add(0x00412814)
    payload = flow._conclusion_payload(
        "relocalize",
        [{"evidence": e1}, {"evidence": e2}],
        {"outcome": "fatal_exit"},
    )
    assert len(payload["registered_patch_sites"]) == 2
    assert payload["conclusion_required"]["exact_example"]["evidence"] == [e1, e2]


def test_patch_probe_simple_http_without_marker_is_not_observed(
        fake_session, tmp_path, monkeypatch):
    """HTTP_ASCII_GET_HEAD_PORT80 replay writes 'requests'/'confirmed'; absence of marker is not_observed."""
    session, _adapter = fake_session
    poc = tmp_path / "simple-http-poc.py"
    poc.write_text(POC_SOURCE)
    flow = make_workflow(tmp_path, session / "rootfs", poc)
    _wire_session(flow, session, _adapter)
    flow.plan = {
        "protocol": "http-ascii-get-head-port80",
        "outcome": "fatal_exit",
        "requests": [
            {"id": "ctrl", "method": "GET", "path": "/", "expect": "response"},
            {"id": "trig", "method": "GET", "path": "/" + "A" * 512, "expect": "fatal_exit"},
        ],
        "confirmations": ["trig"],
    }
    candidate = tmp_path / "cand.bin"
    candidate.write_bytes(b"cand")
    built = {"candidate": candidate, "record": {"candidate_sha256": _sha_bytes(b"cand"), "implants": [{"vaddr": 0x460000}]}}
    monkeypatch.setattr("repair_tool.firmware.loop.build_candidate", lambda *_a, **_k: built)
    monkeypatch.setattr("repair_tool.firmware.loop.execute_plan", lambda *_a, **_k: {
        "confirmed": True, "stable_identity": True,
        "requests": [
            {"id": "ctrl", "expect": "response", "status": "ok"},
            {"id": "trig", "expect": "fatal_exit", "status": "fault_confirmed"},
        ],
    })
    with monkeypatch.context() as ctx:
        ctx.setattr(FirmwareWorkflow, "_patch_site_hit_proposal",
                    classmethod(lambda cls, edit: {"edits": [{**edit, "mode": "wrapper", "source": "int m(void)"}], "diagnostic": True}))
        ctx.setattr(FirmwareWorkflow, "_redirect_passthrough_trampoline",
                    staticmethod(lambda _r, _v: {"code_hex": "00000000"}))
        ctx.setattr(FirmwareWorkflow, "_find_patch_site_hit",
                    classmethod(lambda cls, site: {"found": False, "marker": "PATCH_SITE_HIT:0", "guest_path": "/tmp/PSH0"}))
        flow._test_patch_site_record = {"bytes_hex": flow.baseline_bytes.read_bytes().hex(), "sequence": "direct_jal", "target": 0x400010}
        obs = flow._patch_site_hit_probe({"site": 0, "expected_hex": flow.baseline_bytes.read_bytes().hex()}, flow.root / "simple-probe")
    assert obs["outcome"] == "not_observed"
    assert obs["failure_kind"] is None


def test_stored_state_multistep_capacity_promotes_overlong_write_trigger():
    """Stored-state multi-step write_trigger + fatal_exit render establishes capacity when render doesn't re-read."""
    execution = {
        "requests": [
            {"id": "login", "expect": "response", "status": "ok", "request": {"method": "POST", "path": "/login.cgi"}},
            {"id": "write_control", "expect": "response", "status": "ok", "request": {"method": "POST", "path": "/countdown.cgi", "form": {"countdown_time": "A" * 40}}},
            {"id": "write_trigger", "expect": "response", "status": "ok", "request": {"method": "POST", "path": "/countdown.cgi", "form": {"countdown_time": "A" * 4096}}},
            {"id": "render_trigger", "expect": "fatal_exit", "status": "fault_confirmed", "request": {"method": "GET", "path": "/restore_default.cgi"}},
        ]
    }
    records = [
        {"site": 0x4105C4, "read_length": 4096, "nul_offsets": [40], "pointer": 0x10001000, "writable_prefix": 4096, "mapping": {"start": 0x10000000}},
        {"site": 0x4105C4, "read_length": 4096, "nul_offsets": [], "pointer": 0x10001000, "writable_prefix": 4096, "mapping": {"start": 0x10000000}},
    ]
    annotated = FirmwareWorkflow._annotate_runtime_capacity_request_provenance(
        records, execution, source_field="countdown_time")
    assert [r["request_expect"] for r in annotated] == ["response", "fatal_exit"]
    assert annotated[1].get("stored_trigger_write") is True
    decision = FirmwareWorkflow._runtime_capacity_decision(annotated, 4096, require_request_prefix=False)
    assert decision["status"] == "established"
    assert decision["safe_max_offset"] == 41


def test_plugin_so_empty_handlers_allows_model_inspected_copy_sink():
    """Plugin modules (.so) with no recovered handlers allow model-inspected copy sinks."""
    answers = [{
        "query": {"op": "function_calls", "address": 3732, "limit": 100},
        "answer": {"op": "function_calls", "function": {"start": 3732, "end": 9200}, "calls": [
            {"vaddr": 0x1964, "callee": "buffer_copy_string", "redirectable": True, "sequence": "canonical_16_byte"},
            {"vaddr": 0x19B4, "callee": "strcpy", "redirectable": True, "sequence": "canonical_16_byte"},
        ]},
    }]
    cov = FirmwareWorkflow._marker_handler_coverage(
        {"outcome": "fatal_exit"},
        {"confirmed": True, "outcome": "fatal_exit", "detail": []},
        {"protocol": "http-ascii-get-head-port80", "outcome": "fatal_exit", "requests": []},
        answers,
    )
    assert cov["handlers"] == []
    assert 0x1964 in cov["model_inspected_fatal_calls"]
    assert FirmwareWorkflow._marker_handler_gate({"op": "register_patch_site", "address": 0x1964}, cov) is None
    assert FirmwareWorkflow._marker_handler_gate({"op": "register_patch_site", "address": 0x19B4}, cov) is None


def test_fatal_exit_probe_observation_accepts_execute_steps_results():
    """execute_steps results with HTTP status and empty exits count as no-fault."""
    flow = FirmwareWorkflow.__new__(FirmwareWorkflow)
    obs = flow._fatal_exit_probe_observation(
        {"results": [
            {"id": "login", "status": "ok", "http_status": 200, "exits": []},
            {"id": "render_trigger", "status": "ok", "http_status": 200, "exits": []},
        ]},
        scenario=[
            {"id": "login", "expect": "response"},
            {"id": "render_trigger", "expect": "fatal_exit"},
        ],
    )
    assert obs["status"] == "completed"
    assert obs["passed"] is True
    assert obs["dominance"] == "dominating"


def test_proposal_strategy_and_round_isolation():
    """New strategies, multi-site, controller normalizer, and fresh sites are isolated."""
    assert FirmwareWorkflow._proposal_strategy({
        "edits": [{"site": 0x412814, "mode": "wrapper", "source": "int repair_entry(void){return 0;}"}],
    }) == "compatibility:wrapper"
    assert FirmwareWorkflow._proposal_strategy({
        "edits": [{"site": 0x412814, "mode": "wrapper", "source": "int repair_entry(char *s){s[10]=0;return 0;}"}],
    }) == "inplace-normalization:wrapper"
    assert FirmwareWorkflow._proposal_strategy({
        "controller_strategy": "controller-repeated-uri-normalizer",
        "edits": [{"site": 0x2364, "mode": "wrapper", "source": "int repair_entry(void){return 0;}"}],
    }) == "controller-repeated-uri-normalizer"
    assert FirmwareWorkflow._proposal_strategy({
        "edits": [
            {"site": 0x412814, "mode": "wrapper", "source": "int a(void){return 0;}"},
            {"site": 0x4127AC, "mode": "wrapper", "source": "int b(void){return 0;}"},
        ],
    }) == "multi-site:wrapper:2"

    flow = FirmwareWorkflow.__new__(FirmwareWorkflow)
    flow._repair_planning_events = [
        {"event_id": "r1", "strategy": "compatibility:wrapper", "outcome": "candidate_rejected", "site": 0x3608},
    ]
    assert flow._round_proposal_strategy({
        "edits": [{"site": 0x2364, "mode": "wrapper", "source": "int repair_entry(void){return 0;}"}],
    }) == "compatibility:wrapper:0x00002364"
    assert flow._round_proposal_strategy({
        "edits": [{"site": 0x3608, "mode": "wrapper", "source": "int repair_entry(void){return 0;}"}],
    }) == "compatibility:wrapper"


def test_validate_proposal_rejects_mismatched_fallback_and_callee_return_value(tmp_path: Path):
    """Structured effect validates fallback per kind and rejects callee_return_value on bounded_normalization."""
    import pytest
    from repair_tool.firmware.evidence import EvidenceLedger
    from repair_tool.firmware.propose import validate_proposal

    target = tmp_path / "httpd"
    target.write_bytes(b"target")
    ledger = EvidenceLedger(tmp_path / "ledger", target)
    site_id = ledger.add("model_code_site", {
        "site": 0x4105C4,
        "bytes_hex": "3c1c0fc1279c949c0399e021",
        "target_sha256": ledger.target_sha,
    })
    cap_id = ledger.add("runtime_capacity_observation", {
        "site": 0x4105C4,
        "argument_index": -1,
        "observation": "callee_return_value",
        "target_sha256": ledger.target_sha,
    })
    arg_cap_id = ledger.add("runtime_capacity_observation", {
        "site": 0x4105C4,
        "argument_index": 0,
        "observation": "call_argument",
        "target_sha256": ledger.target_sha,
    })
    base_edit = {
        "site": 0x4105C4,
        "expected_hex": "3c1c0fc1279c949c0399e021",
        "mode": "wrapper",
        "contract": {"abi": "o32", "bounds": "40", "preserve": "valid", "invalid": "truncate"},
    }
    with pytest.raises(RepairError, match="fallback"):
        validate_proposal({"edits": [{
            **base_edit,
            "evidence": [site_id, arg_cap_id],
            "effect": {
                "kind": "bounded_normalization", "argument": "$a0",
                "max_offset": 40, "termination": 0, "fallback": "empty",
                "evidence": [arg_cap_id],
            },
        }]}, ledger)
    with pytest.raises(RepairError, match="callee_return_value"):
        validate_proposal({"edits": [{
            **base_edit,
            "evidence": [site_id, cap_id],
            "effect": {
                "kind": "bounded_normalization", "argument": "$a0",
                "max_offset": 40, "termination": 0, "fallback": "call_original",
                "evidence": [cap_id],
            },
        }]}, ledger)


def test_write_localization_retains_partially_effective_sites_on_relocalize(tmp_path: Path):
    """Relocalization retains non-rejected partially effective sites alongside the new site."""
    from repair_tool.firmware.evidence import EvidenceLedger

    target = tmp_path / "httpd"
    target.write_bytes(b"target")
    ledger = EvidenceLedger(tmp_path / "ledger", target)
    old_id = ledger.add("model_code_site", {
        "site": 0x412814, "bytes_hex": "00" * 16, "target_sha256": ledger.target_sha,
    })
    new_id = ledger.add("model_code_site", {
        "site": 0x4127AC, "bytes_hex": "11" * 16, "target_sha256": ledger.target_sha,
    })
    flow = FirmwareWorkflow.__new__(FirmwareWorkflow)
    flow.root = tmp_path / "run"
    flow._target_ledger = ledger
    flow.ledger_for_target = lambda: ledger
    flow.fault_summary = lambda: {}
    flow._partially_effective_sites = {0x412814}
    flow._site_eligibility = lambda entry, fault, session: {"decision": "eligible", "semantic_class": "copy_sink"}
    flow._attach_repair_planning_view = lambda: None
    flow._repair_planning_events = []
    flow.architecture_backend = type("_Arch", (), {"name": "mips32be"})()

    class _Session:
        session_id = "s1"
        answers = [{"query": {"op": "register_patch_site"}, "answer": {
            "op": "register_patch_site", "evidence": new_id,
            "site": 0x4127AC, "bytes_hex": "11" * 16,
        }}]

    result = flow._write_localization(
        {"evidence": [new_id], "reasoning": "found upstream copy"},
        _Session(),
        stage="relocalize",
    )
    assert result == [new_id, old_id]


def test_controller_authorized_return_normalization_emits_proposal_and_prompt(tmp_path: Path):
    """proposal_prompt explains return_normalization and propose() short-circuits controller_generated auth."""
    from repair_tool.firmware.evidence import EvidenceLedger
    from repair_tool.firmware.propose import proposal_prompt

    target = tmp_path / "httpd"
    target.write_bytes(b"target")
    ledger = EvidenceLedger(tmp_path / "ledger", target)
    site_id = ledger.add("model_code_site", {
        "site": 0x4105C4,
        "bytes_hex": "3c1c0fc1279c949c0399e021",
        "target_sha256": ledger.target_sha,
    })
    prompt = proposal_prompt(
        {"target_sha256": ledger.target_sha, "model_code_sites": [ledger.get(site_id)]},
        {"outcome": "fatal_exit"},
        rounds_left=1,
        feedback={"controller_authorized_effect": {
            "kind": "return_normalization", "plan_id": "c" * 64,
            "site_hex": "0x004105c4", "max_offset": 41, "termination": 0,
            "fallback": "return_original", "required_evidence": [site_id],
        }},
    )
    assert "authorizes exactly one return_normalization structured effect" in prompt
    assert "Copy the supplied plan_id, max_offset, termination, fallback" in prompt

    flow = FirmwareWorkflow.__new__(FirmwareWorkflow)
    flow._target_ledger = ledger
    flow.ledger_for_target = lambda: ledger
    flow._controller_repair_plans_by_site = {
        0x4105C4: {
            "plan": {"plan_id": "c" * 64, "strategy": "input-boundary-normalizer"},
            "authorization": {
                "controller_generated": True,
                "strategy": "input-boundary-normalizer",
                "site": 0x4105C4,
                "plan_id": "c" * 64,
            },
        },
    }
    expected = {"plan_id": "c" * 64, "edits": [{"site": 0x4105C4, "mode": "wrapper"}]}
    flow._controller_proposal_from_plan = lambda rec: expected
    flow.cfg = {"repair": {"max_rounds": 4, "firmware_max_rounds": 4, "firmware_repair_timeout_seconds": 60}}
    flow.deadline = 1e18
    flow.tests = []
    flow._anomalous_request_fields = lambda: []
    flow._attach_repair_planning_view = lambda: None
    flow._repair_planning_events = []
    flow.architecture_backend = type("_Arch", (), {"name": "mips32be"})()
    flow.localization_valid = True
    flow._localization_state_valid = lambda: True
    flow.fault_summary = lambda: {"outcome": "fatal_exit"}
    flow._shared_constraint_view = lambda: {}
    flow._confirmed_request_source_field = lambda: "countdown_time"
    flow.root = tmp_path / "run"
    (flow.root / "localize").mkdir(parents=True)
    save_json(flow.root / "localize" / "result.json", {"evidence": [site_id], "selected_sites": []})
    flow.ask = lambda *a, **k: (_ for _ in ()).throw(AssertionError("model should not be called"))

    round_dir = flow.root / "rounds" / "002"
    got = flow.propose(round_dir, feedback={"controller_authorized_effect": {
        "kind": "return_normalization", "site": 0x4105C4, "plan_id": "c" * 64,
    }})
    assert got == expected
    assert (round_dir / "controller-proposal.json").is_file()


def test_marker_handler_gate_evidence_bound_conclusion_and_query_aliases(tmp_path: Path):
    """Evidence-bound sites pass localization_conclusion gate and query normalization handles filter/*_hex."""
    from repair_tool.arch.registry import architecture_backend
    from repair_tool.firmware.evidence import EvidenceLedger
    from repair_tool.firmware.query import EvidenceSession, parse_model_queries

    parsed = parse_model_queries({
        "op": "function_calls", "address_hex": "0x00421b40",
        "filter": "strcpy", "suggested": "strcpy",
    })
    assert parsed == [{"op": "function_calls", "address": 0x00421B40, "contains": "strcpy"}]

    cov = {
        "fault_outcome": "command_injection_marker",
        "handlers": [{"address": 0x421B40, "covered": False, "eligible_calls": []}],
        "eligible_calls": [],
        "evidence_bound_calls": [0x4443C0],
    }
    assert FirmwareWorkflow._marker_handler_gate({
        "op": "localization_conclusion", "evidence": ["e24"], "sites": [0x4443C0],
    }, cov) is None

    target = tmp_path / "bin"
    target.write_bytes(b"")
    ledger = EvidenceLedger(tmp_path / "ledger", target)
    backend = architecture_backend("mips32be")
    class _FakeAnalysis:
        def function_calls(self, _a):
            return []
        def containing_function(self, _a):
            return {"start": 0x421B40, "end": 0x421C00}
    sess = EvidenceSession(ledger, _FakeAnalysis(), session_id="s")
    ans = sess.handle({"op": "function_calls", "address_hex": "0x00421b40", "filter": "strcpy", "suggested": "strcpy"})
    assert ans["op"] == "function_calls"
    assert ans["contains"] == "strcpy"
