"""Replay frozen cases in disposable interpreters and build controller-owned evidence."""
from __future__ import annotations

import base64
import hashlib
import inspect
import json
import math
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, Protocol, Self, TypeVar
from urllib.parse import urlsplit

from ..errors import RepairError
from .access_policy import (
    access_denied as _denied, baseline_access, candidate_access, exchange_completed,
    filesystem_marker_evidence, service_alive,
)
from .ep_assertions import (
    Expectation, asserted_nvram_keys, assertion_text, body_matches, has_raw_denial_assertions,
    is_vacuous_regex, protected_assertions,
    LOGOUT as _LOGOUT, policy_observation_indices as _policy_observation_indices,
    primary_index as _primary_index, regex_matches as _regex_matches,
)
from .ep_suite import (
    VALID_ROLES, CaseSpec, FrozenSuiteRecord, authenticate_frozen_suite, verify_append_only_dev_extension,
)
from .response_normalization import normalize_response_text, normalized_location, normalized_observation_digest
from .runtime_observations import (
    CRASH_SIGNAL_NAMES, KERNEL_SIGNALS, MAX_TCP_EXCHANGE_STEPS, HttpObservation, MarkerObservation,
    NvramSemanticDelta, NvramSnapshot, validate_send_metadata,
    NvramVolatilityPolicy, ProtocolObservation, ServiceLivenessObservation, effective_nvram_delta,
    is_eligible_volatile_nvram_key, nvram_deltas_match, nvram_semantic_delta, usable_response as _usable,
)
from .v3_contracts import validate_sha256
from .v3_verifier import (
    ExpectedTestInventory, NormalTrialRecord, SafetyTrialRecord,
    evaluate_check1_safety_and_state, evaluate_check2_functional_equivalence,
)
from .verification_records import VerificationRecord, as_record, require_bool

_PASSWORD = re.compile(r"""<input\b[^>]*\stype\s*=\s*["']?password\b""", re.I)


def _check_expectations(
    observations: Sequence[ProtocolObservation], nvram_delta: NvramSemanticDelta | None,
    expectations: Sequence[Expectation], *, volatility_policy: NvramVolatilityPolicy | None = None,
    policy_decision: bool | None = None,
) -> tuple[bool, str]:
    if nvram_delta is not None:
        nvram_delta = effective_nvram_delta(nvram_delta, volatility_policy)
    changed: set[str] = set()
    if nvram_delta and nvram_delta.comparable:
        for group in (nvram_delta.added, nvram_delta.removed, nvram_delta.changed,
                      nvram_delta.override_added, nvram_delta.override_removed,
                      nvram_delta.override_changed):
            changed.update(group)
    for item in expectations:
        try:
            index = item._index(len(observations))
        except ValueError:
            return False, "Unbound policy expectation"
        obs = observations[index]
        value = item.value
        if item.kind in ("body_contains", "body_regex"):
            matched = body_matches(item, assertion_text(obs))
        elif item.kind == "nvram_changed":
            matched = bool(changed) if value is None else value in changed
        elif item.kind == "status_in":
            matched = isinstance(value, tuple) and obs.status_code in value
        else:
            matched = _denied(obs) if policy_decision is None else policy_decision
        if not matched:
            return False, f"Unsatisfied {item.kind} expectation"
    return True, ""


def _protected_observations(run: _CaseRun) -> tuple[ProtocolObservation, ...]:
    observations = run.execution.observations
    if any(index >= len(observations) for index in run.protected_observation_indices):
        return ()
    return tuple(observations[index] for index in run.protected_observation_indices)


def _access_baseline_decision(run: _CaseRun, spec: CaseSpec | None = None) -> tuple[bool, str]:
    protected = _protected_observations(run)
    if not protected:
        return False, run.policy_selection_reason or "No protected exchange selected"
    paths = tuple(dict.fromkeys((*(spec.marker_paths if spec else ()), *run.filesystem_marker_paths)))
    if paths and not filesystem_marker_evidence(run.marker_before, run.marker, paths, transition=True):
        return False, "Missing fresh filesystem marker transition"
    assertions = protected_assertions(run.execution.expectations, run.protected_observation_indices)
    if not baseline_access(protected, marker_transition=bool(paths), assertions=assertions):
        return False, "Baseline lacked protected action evidence"
    return True, "Baseline protected exchange succeeded"


def _access_candidate_decision(
    run: _CaseRun, *, marker_backed: bool, response_markers: Sequence[str] = (),
) -> tuple[bool, str]:
    paths = run.filesystem_marker_paths or tuple(
        path for path in (run.marker_before.markers if run.marker_before else {})
        if not path.startswith("response:"))
    if response_markers and any(needle in text for text in _marker_texts(run.execution.observations)
                                for needle in response_markers):
        return False, "Privileged response marker observed"
    return candidate_access(
        _protected_observations(run), marker_backed=marker_backed, liveness=run.liveness,
        before=run.marker_before, after=run.marker, paths=paths,
        assertions=protected_assertions(run.execution.expectations, run.protected_observation_indices))


_MISSING_BUSINESS = "Valid case requires a positive business assertion (body_contains, body_regex, or nvram_changed)"


def _missing_post_send_reply(step: ProtocolObservation) -> bool:
    return bool(step.has_send or step.send_count) and not assertion_text(step)


def evaluate_non_vacuity(
    observations: Sequence[ProtocolObservation], nvram_delta: NvramSemanticDelta | None,
    expectations: Sequence[Expectation], *, volatility_policy: NvramVolatilityPolicy | None = None,
    policy_decision: bool | None = None, expected_policy_denied: bool = False,
) -> tuple[bool, str]:
    """Verify assertions at their exchanges and check the business response for auth walls."""
    if any(item.kind == "body_regex" and isinstance(item.value, str) and is_vacuous_regex(item.value)
           for item in expectations):
        return False, "Vacuous regex expectation"
    if not observations:
        return False, "Missing or unusable final observation"
    if any(e.observation_index is not None and e.observation_index not in range(len(observations))
           for e in expectations):
        return False, "Assertion outside the observed exchange range"
    primary = _primary_index(len(observations), expectations, observations)
    for i, step in enumerate(observations):
        usable = _usable(step)
        if step.transport in ("http", "https"):
            usable = exchange_completed(step) and (usable or any(
                e.kind == "status_in" and e.observation_index == i and step.status_code in e.value
                for e in expectations))
        elif _missing_post_send_reply(step):
            return False, "Missing post-send reply"
        elif i not in (primary, len(observations) - 1):
            usable = step.transport_ok and not step.timed_out
        else:
            usable = usable and exchange_completed(step)
        if not usable:
            if i == len(observations) - 1:
                return False, "Missing or unusable final observation"
            return False, "Unusable business observation" if i == primary else "Unusable intermediate observation"
    obs = observations[primary]
    ok, reason = _check_expectations(observations, nvram_delta, expectations,
                                     volatility_policy=volatility_policy, policy_decision=policy_decision)
    positive = ok and not _LOGOUT.search(obs.target) and any(
        item._index(len(observations)) == primary and (
            item.kind == "body_contains"
            or (item.kind == "nvram_changed" and isinstance(item.value, str) and bool(item.value.strip()))
            or (item.kind == "body_regex" and bool(obs.response_text))
            or (item.kind == "policy_denied" and expected_policy_denied is True))
        for item in expectations)
    checked_positive = {
        item._index(len(observations)) for item in expectations
        if ok and (
            item.kind == "body_contains"
            or (item.kind == "nvram_changed" and isinstance(item.value, str) and bool(item.value.strip()))
            or (item.kind == "body_regex" and bool(observations[item._index(len(observations))].response_text))
            or (item.kind == "policy_denied" and expected_policy_denied is True)
        )
    }
    # An earlier assertion must not excuse a later status-only login or error page.
    unchecked = {item._index(len(observations)) for item in expectations if item.kind == "status_in"}
    unchecked = {
        i for i in unchecked
        if i > primary and i not in checked_positive and not _LOGOUT.search(observations[i].target)
    }
    if not positive:
        unchecked.add(primary)
    for index in unchecked:
        response = observations[index]
        status = response.status_code
        redirect = status is not None and 300 <= status < 400 and any(
            k.lower() == "location" and "login" in v.lower() for k, v in response.headers.items())
        if status in (401, 403, 404) or redirect or _PASSWORD.search(response.response_text):
            return False, "Response matched generic auth-wall or error fallback without business postcondition"
    if ok and not positive:
        return False, _MISSING_BUSINESS
    return ok, reason


# -I -S excludes user configuration, site packages and the working directory.
# Redirect ordinary print() calls before loading any suite code.
_WORKER = """
import json, sys, types
sys.path.insert(0, sys.argv[1])
from repair_tool.firmware import ep_suite
sys.modules["ep_suite"] = ep_suite
pipe, sys.stdout = sys.stdout, sys.stderr
def rpc(op, data):
    print(json.dumps([op, data]), file=pipe, flush=True)
    return json.loads(sys.stdin.readline())
source, case_id, host = json.loads(sys.stdin.readline())
suite = types.ModuleType("frozen_cases")
sys.modules[suite.__name__] = suite
suite.case = ep_suite.case
suite.TargetClient = ep_suite.TargetClient
try:
    exec(compile(source, "ep_suite.py", "exec"), vars(suite))
    fn, = [f for f in vars(suite).values()
           if getattr(getattr(f, "__ep_case_spec__", None), "case_id", None) == case_id]
    fn(ep_suite.TargetClient(host, rpc))
except BaseException as exc:
    try:
        raw_msg = str(exc)
    except Exception:
        raw_msg = ""
    lines = [ln.strip() for ln in raw_msg.splitlines() if ln.strip()]
    msg = lines[0][:200] if lines else ""
    print(json.dumps(["error", {"type": type(exc).__name__, "message": msg}]), file=pipe, flush=True)
    raise
print(json.dumps(["done", {}]), file=pipe, flush=True)
"""


_Steps = tuple[tuple[str, str, str, int], ...]


@dataclass(frozen=True, slots=True)
class CaseExecution(VerificationRecord):
    """Controller trace, independent of the worker's return value."""

    observations: tuple[ProtocolObservation, ...]
    expectations: tuple[Expectation, ...]
    error: str | None = None
    timed_out: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "observations", tuple(
            as_record(o, ProtocolObservation) for o in self.observations))
        object.__setattr__(self, "expectations", tuple(
            as_record(e, Expectation) for e in self.expectations))

    @property
    def final_observation(self) -> ProtocolObservation | None:
        """Return the last actual exchange, if any."""
        return self.observations[-1] if self.observations else None

    @property
    def business_observation(self) -> ProtocolObservation | None:
        """Prefer the last asserted business response over logout cleanup."""
        if not self.observations:
            return None
        index = _primary_index(len(self.observations), self.expectations, self.observations)
        return self.observations[index]

    def _steps(self) -> _Steps:
        return tuple((o.transport, o.method, o.target, o.port) for o in self.observations)

    def _matches(self, expected: tuple[Expectation, ...], steps: _Steps | None,
                 protected: tuple[int, ...]) -> bool:
        """Ignore only unasserted intermediate HTTP calls, keeping protected steps absolute."""
        if steps is None:
            # Saved negative evidence lacks trace lengths. Never guess which assertion was final.
            return self.expectations == expected

        shifted = len(steps) != len(self.observations)

        def shape(items: tuple[Expectation, ...], trace: _Steps) -> tuple:
            count = len(trace)
            if any(e.observation_index is not None and e.observation_index not in range(count) for e in items):
                raise ValueError("Assertion outside the observed exchange range")
            indices = [e._index(count) for e in items]
            pinned = set(protected).union(i for e, i in zip(items, indices) if e.kind == "policy_denied")
            keep = pinned.union(indices)
            keep.update(i for i, step in enumerate(trace) if step[0] not in ("http", "https"))
            groups = {i: n for n, i in enumerate(sorted(keep))}
            # Require the same request when aligning shifted steps or checking a fixed policy selector.
            anchors = tuple((trace[i] if shifted or i in pinned else trace[i][0],
                             i if not shifted or i in pinned else None, i == count - 1) for i in groups)
            return anchors, tuple((e.kind, e.value, groups[i]) for e, i in zip(items, indices))

        try:
            return shape(expected, steps) == shape(self.expectations, self._steps())
        except (IndexError, ValueError):
            return False


def _exchange(session: object, op: str, args: dict[str, Any], remaining: float) -> ProtocolObservation:
    port, timeout = args["port"], args["timeout"]
    if (type(port) is not int or not 1 <= port <= 65535 or type(timeout) not in (float, int)
            or not math.isfinite(timeout) or timeout <= 0 or remaining <= 0):
        raise ValueError("Invalid request port or timeout")
    timeout = min(timeout, remaining)
    if op == "tcp_exchange":
        steps = args.get("steps")
        if (not isinstance(steps, list) or not 1 <= len(steps) <= MAX_TCP_EXCHANGE_STEPS
                or not all(isinstance(step, dict) for step in steps)):
            raise ValueError("Invalid TCP exchange steps")
        result = getattr(session, "deliver_tcp_exchange")(port, steps, timeout_seconds=timeout)
        if not isinstance(result, ProtocolObservation) or result.transport != "tcp":
            raise ValueError("Unexpected TCP exchange observation")
        return result
    body = base64.b64decode(args["body_b64"], validate=True) if "body_b64" in args else args["body"]
    scheme, method, path = op, "", ""
    headers: dict[str, str] = {}
    if op == "http":
        scheme, method, path, headers = (args[k] for k in ("scheme", "method", "path", "headers"))
        if (scheme not in ("http", "https") or not isinstance(method, str) or not isinstance(path, str)
                or not isinstance(headers, dict) or not all(isinstance(v, str) for v in headers.values())
                or not isinstance(body, (bytes, str, type(None)))):
            raise ValueError("Invalid HTTP request")
    elif op not in ("tcp", "udp") or not isinstance(body, bytes):
        raise ValueError("Invalid binary request")

    deliver = getattr(session, "deliver_protocol", None)
    if deliver:
        result = deliver(scheme=scheme, port=port, method=method, path=path, headers=headers,
                         body=body, timeout_seconds=timeout)
    elif op == "http":
        result = getattr(session, "deliver_http")(method, path, port=port, headers=headers,
                                                  body=body, scheme=scheme, timeout_seconds=timeout)
    else:
        result = getattr(session, "deliver_" + op)(port, body, timeout_seconds=timeout)
    if isinstance(result, HttpObservation):
        result = ProtocolObservation.from_http_observation(result)
    if not isinstance(result, ProtocolObservation) or result.transport != scheme:
        raise ValueError("Unexpected session observation")
    return result


def _stop_worker(worker: subprocess.Popen[str]) -> None:
    try:
        if os.name == "posix":
            os.killpg(worker.pid, signal.SIGKILL)
        else:
            worker.kill()
    except ProcessLookupError:
        pass


def _worker_stderr_tail(stderr_path: Path, limit: int = 240) -> str:
    try:
        with stderr_path.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - 4096))
            text = stream.read(4096).decode("utf-8", "replace")
    except OSError:
        return ""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1][-limit:] if lines else ""


def execute_case_isolated(
    frozen: FrozenSuiteRecord, case_spec: CaseSpec, session: object, *,
    case_timeout_seconds: float = 30.0, host: str | None = None,
) -> CaseExecution:
    """Run the verified bytes in a separate interpreter with bounded JSON-lines RPC.

    Process isolation protects controller evidence. Hostile code still requires an
    OS sandbox to restrict filesystem and network access.
    """
    if not math.isfinite(case_timeout_seconds) or case_timeout_seconds <= 0:
        raise ValueError("Invalid case timeout")
    if case_spec not in frozen.inventory.cases:
        raise ValueError("Unknown frozen case")
    source = Path(frozen.suite_path).read_bytes()
    if hashlib.sha256(source).hexdigest() != frozen.suite_sha256:
        raise ValueError("Frozen suite digest mismatch")
    if host is None:
        guest = getattr(getattr(session, "config", None), "guest_ip", "target")
        host = str(getattr(session, "host", guest)).split("/")[0]
    observations: list[ProtocolObservation] = []
    expectations: list[Expectation] = []
    deadline = time.monotonic() + case_timeout_seconds
    command = [sys.executable, "-I", "-S", "-c", _WORKER, str(Path(__file__).resolve().parents[2])]
    try:
        with tempfile.TemporaryDirectory() as cwd:
            stderr_path = Path(cwd) / "worker_stderr.log"
            with stderr_path.open("wb") as stderr_file, subprocess.Popen(
                command, cwd=cwd, env={}, start_new_session=True, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=stderr_file, text=True, encoding="utf-8",
            ) as worker:
                assert worker.stdin and worker.stdout
                timer = threading.Timer(deadline - time.monotonic(), _stop_worker, (worker,))
                timer.start()
                try:
                    reply: object = [source.decode("utf-8"), case_spec.case_id, host]
                    while True:
                        try:
                            print(json.dumps(reply), file=worker.stdin, flush=True)
                        except BrokenPipeError as exc:
                            if worker.poll() is None:
                                _stop_worker(worker)
                            detail = _worker_stderr_tail(stderr_path)
                            msg = "Worker exited or exceeded the message limit"
                            raise RuntimeError(f"{msg}: {detail}" if detail else msg) from exc
                        line = worker.stdout.readline(8 << 20)
                        if not line.endswith("\n"):
                            if worker.poll() is None:
                                _stop_worker(worker)
                            detail = _worker_stderr_tail(stderr_path)
                            msg = "Worker exited or exceeded the message limit"
                            raise RuntimeError(f"{msg}: {detail}" if detail else msg)
                        op, args = json.loads(line)
                        if not isinstance(op, str) or not isinstance(args, dict):
                            raise ValueError("Invalid RPC")
                        if op == "error":
                            err_type = args.get("type")
                            err_msg = args.get("message")
                            if worker.poll() is None:
                                try:
                                    worker.wait(timeout=min(1.0, max(0.0, deadline - time.monotonic())))
                                except subprocess.TimeoutExpired:
                                    _stop_worker(worker)
                            if isinstance(err_type, str) and err_type.isidentifier():
                                clean_lines = [
                                    ln.strip() for ln in (err_msg.splitlines() if isinstance(err_msg, str) else ())
                                    if ln.strip()
                                ]
                                detail = f"{err_type}: {clean_lines[0][:200]}" if clean_lines else err_type
                            else:
                                detail = "UnclassifiedWorkerError"
                            msg = "Worker exited or exceeded the message limit"
                            raise RuntimeError(f"{msg}: {detail}")
                        if op == "done":
                            if worker.wait(timeout=max(0, deadline - time.monotonic())):
                                detail = _worker_stderr_tail(stderr_path)
                                msg = "Worker exited unsuccessfully"
                                raise RuntimeError(f"{msg}: {detail}" if detail else msg)
                            break
                        if op.startswith("expect_"):
                            index = len(observations) - 1 if observations else None
                            if op == "expect_policy_denied" and index is None:
                                raise ValueError("expect_policy_denied requires a preceding exchange")
                            if index is None:
                                raise ValueError("An expectation requires a preceding exchange")
                            expectations.append(Expectation(op[7:], args.get("value"), index))
                            reply = {}
                        else:
                            obs = _exchange(session, op, args, deadline - time.monotonic())
                            observations.append(obs)
                            reply = dict(transport=obs.transport, status_code=obs.status_code,
                                         headers=dict(obs.headers), text=obs.response_text,
                                         raw_b64=obs.response_bytes_b64, transport_ok=obs.transport_ok,
                                         timed_out=obs.timed_out)
                finally:
                    timer.cancel()
                    _stop_worker(worker)
                    timer.join()
                    if worker.stdin is not None:
                        try:
                            worker.stdin.close()
                        except OSError:
                            pass
                        worker.stdin = None
        if time.monotonic() >= deadline:
            raise TimeoutError
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError,
            OverflowError, subprocess.SubprocessError) as exc:
        expired = time.monotonic() >= deadline
        error = "Case timeout" if expired else f"{type(exc).__name__}: {exc}"
        return CaseExecution(tuple(observations), tuple(expectations), error, expired)
    return CaseExecution(tuple(observations), tuple(expectations))


@dataclass(frozen=True, slots=True)
class _CaseRun(VerificationRecord):
    execution: CaseExecution
    nvram_before: NvramSnapshot
    nvram_after: NvramSnapshot
    delta: NvramSemanticDelta
    liveness: ServiceLivenessObservation
    marker: MarkerObservation | None
    postcondition_ok: bool
    reason: str
    normalized_digests: tuple[str, ...]
    marker_before: MarkerObservation | None = None
    protected_observation_indices: tuple[int, ...] = ()
    policy_selection_reason: str = ""
    marker_backed_access_control: bool = False
    filesystem_marker_paths: tuple[str, ...] = ()
    policy_decision: bool | None = None
    policy_decision_reason: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Allow traces captured before pre-case marker checks were recorded."""
        return super(_CaseRun, cls).from_dict({
            "marker_before": None, "protected_observation_indices": (),
            "policy_selection_reason": "", "marker_backed_access_control": False,
            "filesystem_marker_paths": (), "policy_decision": None, "policy_decision_reason": "", **data,
        })

    def __post_init__(self) -> None:
        self._strings("normalized_digests")
        self._nested("execution", CaseExecution)
        self._nested("nvram_before", NvramSnapshot)
        self._nested("nvram_after", NvramSnapshot)
        self._nested("delta", NvramSemanticDelta)
        self._nested("liveness", ServiceLivenessObservation)
        self._nested("marker", MarkerObservation, optional=True)
        self._nested("marker_before", MarkerObservation, optional=True)
        if (not isinstance(self.protected_observation_indices, (tuple, list))
                or any(type(index) is not int or index < 0 for index in self.protected_observation_indices)):
            raise ValueError("Invalid protected observation indices")
        object.__setattr__(self, "protected_observation_indices", tuple(self.protected_observation_indices))
        if self.policy_decision is not None:
            require_bool(self.policy_decision, "policy_decision")
        if type(self.policy_decision_reason) is not str or type(self.policy_selection_reason) is not str:
            raise TypeError("policy_selection_reason must be a string")
        require_bool(self.marker_backed_access_control, "marker_backed_access_control")
        if (not isinstance(self.filesystem_marker_paths, (tuple, list))
                or any(type(path) is not str or not path for path in self.filesystem_marker_paths)):
            raise ValueError("Invalid filesystem marker paths")
        object.__setattr__(self, "filesystem_marker_paths", tuple(self.filesystem_marker_paths))

    @property
    def normalized_digest(self) -> str | None:
        """Pair the selected response with its digest while retaining the whole trace."""
        if not self.normalized_digests:
            return None
        index = _primary_index(len(self.normalized_digests), self.execution.expectations,
                               self.execution.observations)
        return self.normalized_digests[index]

    def recomputed_digests(self) -> tuple[str, ...]:
        """Rebuild every step from the controller's stored observations."""
        return tuple(map(normalized_observation_digest, self.execution.observations))


def _stable_business(a: _CaseRun, b: _CaseRun) -> bool:
    left, right = a.execution.business_observation, b.execution.business_observation
    if not left or not right or not _usable(left) or not _usable(right):
        return False
    if left.transport != right.transport or left.status_code != right.status_code:
        return False
    if 300 <= (left.status_code or 0) < 400:
        return normalized_location(left.headers) == normalized_location(right.headers)
    return True


@dataclass(frozen=True, slots=True)
class ValidCaseBaseline(VerificationRecord):
    """Reference response, state and assertions backed by both calibration runs."""

    observation: ProtocolObservation | None
    normalized_digest: str | None
    nvram_before: NvramSnapshot
    nvram_after: NvramSnapshot
    postcondition_ok: bool
    stable: bool
    expectations: tuple[Expectation, ...]
    runs: tuple[_CaseRun, _CaseRun]
    normalized_digests: tuple[str, ...] = ()
    digest_version: int = 2

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Accept baselines saved before per-step digests were serialized here."""
        record = super(ValidCaseBaseline, cls).from_dict({
            "normalized_digests": (), "digest_version": 1, **data,
        })
        if record.digest_version == 1 and record.runs:
            runs = tuple(replace(run, normalized_digests=run.recomputed_digests()) for run in record.runs)
            first = runs[0]
            stable = record.stable and len(runs) == 2 and _stable_business(*runs)
            return replace(record, digest_version=2, runs=runs, stable=stable,
                           observation=first.execution.business_observation,
                           normalized_digests=first.normalized_digests, normalized_digest=first.normalized_digest)
        # Older baselines could pair logout with a replay that now selects the action.
        if ("normalized_digests" not in data and record.runs and record.observation is not None
                and _LOGOUT.search(record.observation.target)):
            reference = record.runs[0]
            business = reference.execution.business_observation
            if business is not None and business != record.observation:
                return replace(record, observation=business, normalized_digest=reference.normalized_digest)
        return record

    def _matches_expectations(self, execution: CaseExecution) -> bool:
        reference = self.runs[0]
        return execution._matches(
            self.expectations, reference.execution._steps(), reference.protected_observation_indices)

    def __post_init__(self) -> None:
        self._strings("normalized_digests")
        if type(self.digest_version) is not int or self.digest_version not in (1, 2):
            raise ValueError("Invalid digest version")
        require_bool(self.stable, "stable")
        self._nested("observation", ProtocolObservation, optional=True)
        self._nested("nvram_before", NvramSnapshot)
        self._nested("nvram_after", NvramSnapshot)
        object.__setattr__(self, "expectations", tuple(as_record(e, Expectation) for e in self.expectations))
        object.__setattr__(self, "runs", tuple(as_record(r, _CaseRun) for r in self.runs))

    def has_stable_evidence(self, volatility_policy: NvramVolatilityPolicy | None = None) -> bool:
        """Bind the selected response and every digest to both calibration traces."""
        if not (self.stable and self.observation and self.expectations and len(self.runs) == 2
                and self.normalized_digest and self.normalized_digests):
            return False
        if any(run.normalized_digests != run.recomputed_digests() for run in self.runs):
            return False
        first = self.runs[0]
        return (self.postcondition_ok and self.observation == first.execution.business_observation
                and self.nvram_before == first.nvram_before and self.nvram_after == first.nvram_after
                and self.normalized_digests == first.normalized_digests
                and self.normalized_digest == first.normalized_digest and _stable_business(*self.runs)
                and all(run.postcondition_ok and not run.execution.error and not run.execution.timed_out
                        and evaluate_non_vacuity(
                            run.execution.observations, run.delta, run.execution.expectations,
                            volatility_policy=volatility_policy)[0]
                        and run.delta == nvram_semantic_delta(run.nvram_before, run.nvram_after)
                        and run.execution.expectations == self.expectations for run in self.runs))


@dataclass(frozen=True, slots=True)
class CalibratedBaselineRecord(VerificationRecord):
    """Frozen evidence and the verification settings used during calibration."""

    frozen_suite: FrozenSuiteRecord
    baseline_sha256: str
    usable: bool
    issues: tuple[str, ...]
    valid_baselines: Mapping[str, ValidCaseBaseline]
    reproduced_case_ids: tuple[str, ...]
    baseline_normal_serial_signals: tuple[str, ...]
    vuln_class: str
    require_persistent_nvram_check: bool
    execution_isolation: Literal["shared", "partition_isolated"] = "shared"
    dev_extension_case_ids: tuple[str, ...] = ()
    nvram_volatility_policy: NvramVolatilityPolicy = NvramVolatilityPolicy()
    idle_nvram_drift_samples: tuple[tuple[str, ...], ...] = ()
    idle_nvram_sample_status: Literal["not_requested", "ok", "degraded"] = "not_requested"
    effective_baseline_path: str | None = None
    protected_observation_indices: Mapping[str, tuple[int, ...]] | None = None
    protected_observation_transports: Mapping[str, tuple[str, ...]] | None = None
    marker_backed_access_control_case_ids: tuple[str, ...] = ()
    marker_backed_access_control_marker_paths: Mapping[str, tuple[str, ...]] | None = None
    access_control_marker_paths: Mapping[str, tuple[str, ...]] | None = None
    legacy_policy: bool = False
    raw_denial_expectations: Mapping[str, tuple[Expectation, ...]] | None = None
    negative_expectations: Mapping[str, tuple[Expectation, ...]] | None = None
    _negative_steps: Mapping[str, _Steps] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict:
        """Keep negative request metadata local to live calibration and replay."""
        data = super(CalibratedBaselineRecord, self).to_dict()
        del data["_negative_steps"]
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Keep shared execution and exact state comparison for older baselines."""
        if "_negative_steps" in data:
            raise ValueError("Unexpected negative request metadata")
        backed_paths = data.get("marker_backed_access_control_marker_paths", {})
        return super(CalibratedBaselineRecord, cls).from_dict({
            "execution_isolation": "shared", "dev_extension_case_ids": (),
            "nvram_volatility_policy": NvramVolatilityPolicy(), "idle_nvram_drift_samples": (),
            "idle_nvram_sample_status": "not_requested", "effective_baseline_path": None,
            "legacy_policy": not any(key in data for key in (
                "protected_observation_indices", "protected_observation_transports",
                "marker_backed_access_control_case_ids", "marker_backed_access_control_marker_paths",
                "access_control_marker_paths")),
            "protected_observation_indices": {}, "protected_observation_transports": {},
            "marker_backed_access_control_case_ids": (),
            "marker_backed_access_control_marker_paths": {},
            "access_control_marker_paths": backed_paths, "raw_denial_expectations": {},
            "negative_expectations": None, "_negative_steps": {}, **data,
        })

    def __post_init__(self) -> None:
        validate_sha256(self.baseline_sha256, "baseline_sha256")
        object.__setattr__(self, "_negative_steps", MappingProxyType(dict(self._negative_steps)))
        self._nested("frozen_suite", FrozenSuiteRecord)
        require_bool(self.usable, "usable")
        require_bool(self.require_persistent_nvram_check, "require_persistent_nvram_check")
        if (type(self.execution_isolation) is not str
                or self.execution_isolation not in ("shared", "partition_isolated")):
            raise ValueError("Invalid execution_isolation")
        self._strings("dev_extension_case_ids")
        self._strings("marker_backed_access_control_case_ids")
        self.validate_extension()
        ids = self.dev_extension_case_ids
        inventory = self.frozen_suite.inventory
        valid_ids = {c.case_id for c in inventory.cases if c.role in VALID_ROLES}
        if ids and (inventory.dev_case_ids[-len(ids):] != ids or len(set(ids)) != len(ids)
                    or not valid_ids.issuperset(ids)):
            raise ValueError("Expected ordered, distinct appended valid Dev cases")
        self._nested("nvram_volatility_policy", NvramVolatilityPolicy)
        if self.effective_baseline_path is not None and (
                not isinstance(self.effective_baseline_path, str) or not self.effective_baseline_path.strip()):
            raise ValueError("Invalid baseline evidence path")
        if self.idle_nvram_sample_status not in ("not_requested", "ok", "degraded"):
            raise ValueError("Invalid idle NVRAM sample status")
        samples = self.idle_nvram_drift_samples
        if not isinstance(samples, (list, tuple)) or len(samples) not in (0, 2):
            raise ValueError("Expected zero or two idle NVRAM drift samples")
        normalized = tuple(NvramVolatilityPolicy(row).changed_keys for row in samples)
        independent = self.execution_isolation == "partition_isolated"
        if self.idle_nvram_sample_status == "not_requested" and normalized:
            raise ValueError("Unexpected idle NVRAM samples")
        if self.idle_nvram_sample_status == "ok" and not normalized:
            raise ValueError("Missing idle NVRAM samples")
        if self.nvram_volatility_policy.changed_keys and (not independent or self.idle_nvram_sample_status != "ok"):
            raise ValueError("NVRAM volatility requires successful independent samples")
        eligible = (set(normalized[0]) & set(normalized[1])
                    if len(normalized) == 2 and self.idle_nvram_sample_status == "ok" else set())
        if set(self.nvram_volatility_policy.changed_keys) != eligible:
            raise ValueError("NVRAM policy disagrees with idle samples")
        object.__setattr__(self, "idle_nvram_drift_samples", normalized)
        for name in ("issues", "reproduced_case_ids", "baseline_normal_serial_signals"):
            self._strings(name)
        object.__setattr__(self, "valid_baselines", MappingProxyType({
            key: as_record(v, ValidCaseBaseline)
            for key, v in self.valid_baselines.items()
        }))
        indices = {} if self.protected_observation_indices is None else self.protected_observation_indices
        transports = {} if self.protected_observation_transports is None else self.protected_observation_transports
        require_bool(self.legacy_policy, "legacy_policy")
        if not isinstance(indices, Mapping) or not isinstance(transports, Mapping) or set(indices) != set(transports):
            raise ValueError("Protected observation metadata keys differ")
        normalized_indices: dict[str, tuple[int, ...]] = {}
        normalized_transports: dict[str, tuple[str, ...]] = {}
        case_ids = {case.case_id for case in inventory.cases}
        for key, values in indices.items():
            if (key not in case_ids or not isinstance(values, (list, tuple))
                    or not values or any(type(value) is not int or value < 0 for value in values)
                    or tuple(values) != tuple(sorted(set(values)))):
                raise ValueError("Invalid protected observation indices")
            protocols = transports[key]
            if (not isinstance(protocols, (list, tuple)) or len(protocols) != len(values)
                    or any(protocol not in ("http", "https", "tcp", "udp") for protocol in protocols)):
                raise ValueError("Invalid protected observation transports")
            normalized_indices[key] = tuple(values)
            normalized_transports[key] = tuple(protocols)
        object.__setattr__(self, "protected_observation_indices", MappingProxyType(normalized_indices))
        object.__setattr__(self, "protected_observation_transports", MappingProxyType(normalized_transports))
        for name in ("raw_denial_expectations", "negative_expectations"):
            values = getattr(self, name)
            if name == "negative_expectations" and values is None:
                continue  # Legacy baselines froze only markerless raw denials.
            object.__setattr__(self, name, MappingProxyType({
                key: tuple(as_record(e, Expectation) for e in items)
                for key, items in (values or {}).items()
            }))
        if not set(self.marker_backed_access_control_case_ids).issubset(normalized_indices):
            raise ValueError("Marker-backed case lacks protected observation metadata")
        marker_paths = self.marker_backed_access_control_marker_paths
        if marker_paths is None:
            marker_paths = {}
        if (not isinstance(marker_paths, Mapping) or len(marker_paths) != len(self.marker_backed_access_control_case_ids)
                or set(marker_paths) != set(self.marker_backed_access_control_case_ids)):
            raise ValueError("Marker-backed case IDs and marker path provenance differ")
        normalized_paths: dict[str, tuple[str, ...]] = {}
        for key, paths in marker_paths.items():
            if (type(key) is not str or not key or not isinstance(paths, (list, tuple)) or not paths
                    or any(type(path) is not str or not path or path.startswith("response:") for path in paths)
                    or len(set(paths)) != len(paths)):
                raise ValueError("Invalid marker-backed filesystem path provenance")
            normalized_paths[key] = tuple(paths)
        object.__setattr__(self, "marker_backed_access_control_marker_paths", MappingProxyType(normalized_paths))
        ac_paths = normalized_paths if self.access_control_marker_paths is None else self.access_control_marker_paths
        if not isinstance(ac_paths, Mapping) or not set(ac_paths).issubset(normalized_indices):
            raise ValueError("Access-control marker path provenance lacks protected observation metadata")
        normalized_ac_paths: dict[str, tuple[str, ...]] = {}
        for key, paths in ac_paths.items():
            if (type(key) is not str or not key or not isinstance(paths, (list, tuple)) or not paths
                    or any(type(path) is not str or not path or path.startswith("response:") for path in paths)
                    or len(set(paths)) != len(paths)):
                raise ValueError("Invalid access-control filesystem path provenance")
            normalized_ac_paths[key] = tuple(paths)
        if any(normalized_ac_paths.get(key) != paths for key, paths in normalized_paths.items()):
            raise ValueError("Access-control marker path provenance disagrees with marker-backed paths")
        object.__setattr__(self, "access_control_marker_paths", MappingProxyType(normalized_ac_paths))

    def validate_policy(self) -> None:
        """Bind policy metadata to inventory roles and both retained valid-case traces."""
        indices = self.protected_observation_indices
        paths = self.marker_backed_access_control_marker_paths
        all_paths = self.access_control_marker_paths
        if self.negative_expectations is not None:
            negative_ids = {c.case_id for c in self.frozen_suite.inventory.cases if c.role not in VALID_ROLES}
            if self.negative_expectations.keys() != negative_ids or any(
                    self.negative_expectations.get(k) != v for k, v in self.raw_denial_expectations.items()):
                raise ValueError("Negative expectations disagree with calibrated cases")
        if self.vuln_class != "access_control":
            if indices or paths or all_paths or self.raw_denial_expectations:
                raise ValueError("Unexpected access-control metadata")
            return
        raw_cases = {case.case_id for case in self.frozen_suite.inventory.cases
                     if case.role not in VALID_ROLES and case.case_id not in paths
                     and set(self.protected_observation_transports.get(case.case_id, ())) & {"tcp", "udp"}}
        if raw_cases != self.raw_denial_expectations.keys():
            raise ValueError("Raw denial expectations disagree with calibrated cases")
        for spec in self.frozen_suite.inventory.cases:
            key = spec.case_id
            if self.legacy_policy and key not in self.dev_extension_case_ids:
                if key in indices or spec.policy_observation_index is not None:
                    raise ValueError("Conflicting legacy policy metadata")
                continue
            if spec.role in VALID_ROLES:
                ref = self.valid_baselines.get(key)
                runs = ref.runs if ref else ()
                required = spec.expected_policy_denied or spec.policy_observation_index is not None or any(
                    item.kind == "policy_denied" for run in runs for item in run.execution.expectations)
                if required != (key in indices):
                    raise ValueError("Valid-case policy metadata disagrees with frozen inventory")
                if not required:
                    continue
                if len(runs) != 2:
                    raise ValueError("Missing valid-case policy traces")
                for run in runs:
                    selected, _ = _policy_observation_indices(spec, run.execution.observations, run.execution.expectations)
                    if (selected != indices[key] or run.protected_observation_indices != selected
                            or tuple(obs.transport for obs in _protected_observations(run))
                            != self.protected_observation_transports[key]):
                        raise ValueError("Protected metadata disagrees with valid-case traces")
                    if (paths.get(key, ()) != run.filesystem_marker_paths
                            or all_paths.get(key, ()) != paths.get(key, ())
                            or (key in paths and not filesystem_marker_evidence(
                                run.marker_before, run.marker, paths[key], transition=True))):
                        raise ValueError("Marker provenance disagrees with valid-case traces")
            if key not in indices or not set(spec.marker_paths).issubset(all_paths.get(key, ())):
                raise ValueError("Missing frozen access-control provenance")

    def preserves_policy(self, original: CalibratedBaselineRecord) -> bool:
        """Compare original policy evidence exactly, excluding only newly appended cases."""
        keys = {case.case_id for case in original.frozen_suite.inventory.cases}
        return (self.legacy_policy == original.legacy_policy
                and self._negative_steps == original._negative_steps
                and self.negative_expectations == original.negative_expectations
                and tuple(k for k in self.marker_backed_access_control_case_ids if k in keys)
                == original.marker_backed_access_control_case_ids
                and all({k: v for k, v in getattr(self, name).items() if k in keys} == getattr(original, name)
                        for name in ("protected_observation_indices", "protected_observation_transports",
                                     "marker_backed_access_control_marker_paths", "access_control_marker_paths",
                                     "raw_denial_expectations")))

    def validate_extension(self) -> None:
        """Require exact agreement with the frozen inventory's Dev extension."""
        extension = self.frozen_suite.inventory.dev_extension
        if self.dev_extension_case_ids != (extension.appended_dev_case_ids if extension else ()):
            raise ValueError("Dev suffix disagrees with extension provenance")


def _marker_response_complete(obs: ProtocolObservation) -> bool:
    """Require a reply beyond any bytes already buffered at the final send."""
    if obs.send_count or any(k.lower() == "x-post-send-offset" for k in obs.headers):
        offsets = validate_send_metadata(obs)
        if offsets is not None:
            if obs.peer_closed and obs.receive == "complete":
                return exchange_completed(obs)
            if obs.response_bytes_len <= offsets[1] and not obs.unconsumed_tail_b64:
                return False
        elif obs.send_count:
            return False
    if obs.transport in ("http", "https"):
        return exchange_completed(obs)
    if not _usable(obs) or obs.receive == "eof_empty":
        return False
    return exchange_completed(obs)


def _marker_texts(trace: Sequence[ProtocolObservation]) -> Iterator[str]:
    for obs in trace:
        yield obs.response_text
        if obs.unconsumed_tail_b64:
            # A marker or UTF-8 character can straddle the final delimiter.
            tail = base64.b64decode(obs.unconsumed_tail_b64, validate=True)
            yield (obs.raw_bytes() + tail).decode("utf-8", "replace")


def _markers(
    fs: MarkerObservation | None, spec: CaseSpec,
    observations: Sequence[ProtocolObservation] | ProtocolObservation | None,
) -> MarkerObservation | None:
    if not spec.response_marker_substrings:
        return fs
    trace = (observations,) if isinstance(observations, ProtocolObservation) else observations or ()
    markers = dict(fs.markers) if fs else {}
    texts = tuple(_marker_texts(trace))
    for needle in spec.response_marker_substrings:
        present = any(needle in text for text in texts)
        markers[f"response:{needle}"] = {"present": present, "size": len(needle) if present else None}
    complete = bool(trace and (not fs or (fs.available and fs.complete))
                    and all(_marker_response_complete(obs) for obs in trace))
    return MarkerObservation(True, complete, any(m["present"] for m in markers.values()), markers)


_UNAVAILABLE = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})


class _Runtime(Protocol):
    def check_service_alive(self, *, serial_offset: int) -> ServiceLivenessObservation:
        """Collect independent service health after the current case."""
        ...


from contextvars import ContextVar
from functools import wraps

from .runtime_observations import ReadinessSpec

_Session = TypeVar("_Session", bound=_Runtime)


# Suite and causal replay callbacks share a legacy keyword interface. Scope the
# additional probe to one invocation, including nested replays and early exits.
_active_readiness: ContextVar[ReadinessSpec | None] = ContextVar("liveness_readiness", default=None)


def with_liveness_readiness(run: Callable) -> Callable:
    """Allow a legacy runner to supply readiness to the checks it invokes."""
    @wraps(run)
    def invoke(*args, liveness_readiness: ReadinessSpec | None = None, **kwargs):
        if liveness_readiness is None:
            return run(*args, **kwargs)
        token = _active_readiness.set(liveness_readiness)
        try:
            return run(*args, **kwargs)
        finally:
            _active_readiness.reset(token)

    return invoke


def _check_alive(
    session: _Runtime, offset: int, *, probe_path: str | None, port: int | None,
    process_name: str | None, liveness_readiness: ReadinessSpec | None = None,
) -> ServiceLivenessObservation:
    check: Callable[..., ServiceLivenessObservation] = session.check_service_alive
    options: dict[str, str | int | ReadinessSpec] = {}
    if liveness_readiness is None:
        liveness_readiness = _active_readiness.get()
    if liveness_readiness is not None:
        options["readiness"] = liveness_readiness
    if probe_path is not None:
        options["probe_path"] = probe_path
    if port is not None:
        options["port"] = port
    if process_name is not None:
        options["process_name"] = process_name
    if options:
        params = inspect.signature(check).parameters
        if not any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            accepted = (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
            options = {k: v for k, v in options.items() if k in params and params[k].kind in accepted}
    return check(serial_offset=offset, **options)


def _run_case(
    frozen: FrozenSuiteRecord, spec: CaseSpec, session: _Session,
    case_timeout_seconds: float, host: str | None, *,
    default_marker_paths: Sequence[str] = (), liveness_probe_path: str | None = None,
    liveness_port: int | None = None, process_name: str | None = None,
    liveness_readiness: ReadinessSpec | None = None,
    volatility_policy: NvramVolatilityPolicy | None = None,
    policy_required: bool = False,
    marker_backed: bool = False, baseline_signals: tuple[str, ...] = (),
    vuln_class: str = "access_control", legacy_policy: bool = False,
) -> _CaseRun:
    snapshot = getattr(session, "snapshot_nvram", lambda: _UNAVAILABLE)
    offset = getattr(session, "serial_offset", lambda: 0)()
    before = snapshot()
    valid = spec.role in VALID_ROLES
    paths = spec.marker_paths
    if not valid:
        paths = tuple(dict.fromkeys((*paths, *default_marker_paths)))
    check_markers: Callable[[Sequence[str]], MarkerObservation] | None = (
        getattr(session, "check_markers") if paths else None)
    marker_before = check_markers(paths) if check_markers and (not valid or bool(spec.marker_paths)) else None
    execution = execute_case_isolated(frozen, spec, session, case_timeout_seconds=case_timeout_seconds,
                                      host=host)
    if spec.post_probe_settle_seconds:
        time.sleep(spec.post_probe_settle_seconds)
    after = snapshot()
    delta = nvram_semantic_delta(before, after)
    obs = execution.business_observation if valid else execution.final_observation
    marker_after = _markers(check_markers(paths) if check_markers else None, spec, execution.observations)
    live = _check_alive(session, offset, probe_path=liveness_probe_path, port=liveness_port,
                        liveness_readiness=liveness_readiness,
                        process_name=process_name)
    live = apply_baseline_liveness(live, vuln_class=vuln_class, baseline_normal_signals=baseline_signals)
    explicit = any(item.kind == "policy_denied" for item in execution.expectations)
    required = policy_required or spec.expected_policy_denied or explicit
    indices: tuple[int, ...] = ()
    reason = ""
    if required or spec.policy_observation_index is not None:
        indices, reason = _policy_observation_indices(spec, execution.observations, execution.expectations)
        if (legacy_policy and not indices and obs and not explicit
                and spec.policy_observation_index is None):
            indices, reason = (len(execution.observations) - 1,), "legacy final exchange"
    run = _CaseRun(
        execution, before, after, delta, live, marker_after, False, reason,
        tuple(map(normalized_observation_digest, execution.observations)),
        marker_before=marker_before, protected_observation_indices=indices,
        policy_selection_reason=reason, marker_backed_access_control=marker_backed,
        filesystem_marker_paths=tuple(paths))
    if execution.error or not obs:
        return replace(run, reason=execution.error or "No exchange")
    if reason and not indices:
        return run
    if required:
        decision, explanation = _access_candidate_decision(run, marker_backed=marker_backed)
        run = replace(run, policy_decision=decision, policy_decision_reason=explanation)
    targets = _protected_observations(run) if required else (obs,)
    if spec.expected_status_codes and any(o.status_code not in spec.expected_status_codes for o in targets):
        return replace(run, reason="Unexpected protected status code" if required else "Unexpected status code")
    if valid:
        ok, reason = evaluate_non_vacuity(
            execution.observations, delta, execution.expectations, volatility_policy=volatility_policy,
            policy_decision=run.policy_decision, expected_policy_denied=spec.expected_policy_denied)
    else:
        ok, reason = _check_expectations(execution.observations, delta, execution.expectations,
                                         volatility_policy=volatility_policy, policy_decision=run.policy_decision)
    if required and not run.policy_decision and ok:
        ok, reason = False, run.policy_decision_reason
    return replace(run, postcondition_ok=ok, reason=reason)


def _ordered_cases(frozen: FrozenSuiteRecord) -> list[CaseSpec]:
    def tier(case: CaseSpec) -> int:
        return 0 if case.role in VALID_ROLES else (1 if case.role == "invalid_repro" else 2)

    return sorted(frozen.inventory.cases, key=tier)


def _run_suite(
    frozen: FrozenSuiteRecord, session: _Session, reset_state_fn: Callable[[_Session], object] | None,
    case_timeout_seconds: float, host: str | None, *,
    default_marker_paths: Sequence[str] = (), liveness_probe_path: str | None = None,
    liveness_port: int | None = None, process_name: str | None = None,
    case_ids: Sequence[str] | None = None,
    volatility_policy: NvramVolatilityPolicy | None = None,
    runs_out: dict[CaseSpec, _CaseRun] | None = None,
    policy_required: bool = False,
    baseline: CalibratedBaselineRecord | None = None,
    recover_session: Callable[[_Session], _Session] | None = None,
) -> dict[CaseSpec, _CaseRun]:
    signals = _partition_signal_map(baseline) if baseline else {}
    cases = _ordered_cases(frozen)
    if case_ids is not None:
        selected = set(case_ids)
        cases = [case for case in cases if case.case_id in selected]
        if len(cases) != len(case_ids):
            raise ValueError("Unknown or duplicate case ID")
    runs: dict[CaseSpec, _CaseRun] = runs_out if runs_out is not None else {}
    for index, spec in enumerate(cases):
        if runs and reset_state_fn:
            reset_state_fn(session)
        runs[spec] = _run_case(
            frozen, spec, session, case_timeout_seconds, host,
            default_marker_paths=default_marker_paths, liveness_probe_path=liveness_probe_path,
            liveness_port=liveness_port, process_name=process_name, volatility_policy=volatility_policy,
            policy_required=policy_required and spec.role not in VALID_ROLES,
            marker_backed=spec.case_id in getattr(baseline, "marker_backed_access_control_case_ids", ()),
            baseline_signals=signals.get(spec.case_id, ()),
            vuln_class=baseline.vuln_class if baseline else "access_control",
            legacy_policy=policy_required and getattr(baseline, "legacy_policy", False),
        )
        if (recover_session is not None and spec.role not in VALID_ROLES
                and not runs[spec].liveness.service_alive_after
                and any(remaining.role not in VALID_ROLES for remaining in cases[index + 1:])):
            session = recover_session(session)
    return runs


def _reproduced(run: _CaseRun, vuln_class: str, spec: CaseSpec | None = None) -> bool:
    obs, live = run.execution.final_observation, run.liveness
    if run.execution.error:
        return False
    if ((spec is not None and spec.policy_observation_index is not None)
            or any(item.kind == "policy_denied" for item in run.execution.expectations)):
        indices, _ = _policy_observation_indices(spec, run.execution.observations, run.execution.expectations)
        if not indices:
            return False
    if vuln_class == "access_control":
        return _access_baseline_decision(run, spec)[0]
    if (not obs or obs.receive == "handshake_incomplete"
            or obs.headers.get("X-Handshake-Status") == "incomplete"):
        return False
    if vuln_class == "buffer_overflow":
        return (not obs.transport_ok or obs.timed_out
                or obs.receive in {"eof", "eof_empty", "reset", "timeout", "upstream_error"}
                or bool(live.serial_crash_signals) or (live.available and not live.service_alive_after))
    if vuln_class in ("command_injection", "unrestricted_command"):
        before, after = run.marker_before, run.marker
        if not after or not after.available or not after.any_present:
            return False
        return any(
            entry["present"] and (path.startswith("response:") or (
                before is not None and before.available and before.complete
                and path in before.markers and not before.markers[path]["present"]))
            for path, entry in after.markers.items()
        )
    return _usable(obs) and obs.status_code is not None and 200 <= obs.status_code < 300


_run_suite = with_liveness_readiness(_run_suite)


def execute_single_case_reproduction(
    frozen: FrozenSuiteRecord, case_id: str, session: _Session, *,
    vuln_class: str, case_timeout_seconds: float = 30.0, host: str | None = None,
    default_marker_paths: Sequence[str] = (), liveness_probe_path: str | None = None,
    liveness_port: int | None = None, process_name: str | None = None,
    liveness_readiness: ReadinessSpec | None = None,
) -> tuple[bool, ServiceLivenessObservation]:
    """Replay one frozen case with the same evidence collection as calibration."""
    spec = next((case for case in frozen.inventory.cases if case.case_id == case_id), None)
    if spec is None:
        raise ValueError(f"Unknown frozen case: {case_id}")
    run = _run_case(
        frozen, spec, session, case_timeout_seconds, host,
        default_marker_paths=default_marker_paths, liveness_probe_path=liveness_probe_path,
        liveness_port=liveness_port, process_name=process_name,
        liveness_readiness=liveness_readiness,
        policy_required=vuln_class == "access_control" and spec.role not in VALID_ROLES,
    )
    if run.execution.error or not run.execution.final_observation:
        raise RuntimeError(run.execution.error or "No exchange during causal replay")
    return _reproduced(run, vuln_class, spec), run.liveness


def _asserts_marker_presence(run: _CaseRun, marker_names: set[str]) -> bool:
    if not run.postcondition_ok or not marker_names:
        return False
    observations = run.execution.observations
    for item in run.execution.expectations:
        if item.kind in ("status_in", "body_contains", "body_regex"):
            obs = observations[item._index(len(observations))]
            if marker_names.intersection(urlsplit(obs.target).path.split("/")):
                return True
    return False


def _case_signals(a: _CaseRun, b: _CaseRun) -> set[str]:
    if any(not live.probe_healthy() or live.process_alive is False for live in (a.liveness, b.liveness)):
        return set()
    return set(CRASH_SIGNAL_NAMES.intersection(
        a.liveness.serial_crash_signals, b.liveness.serial_crash_signals) - KERNEL_SIGNALS)


_SAFE_WORKER_EXCEPTION = re.compile(
    r"^RuntimeError:\s*Worker exited or exceeded the message limit:\s*"
    r"(AssertionError|AttributeError|ImportError|IndexError|KeyError|LookupError|"
    r"NameError|SyntaxError|TypeError|UnboundLocalError|ValueError|ZeroDivisionError)(?:\s*:|$)"
)


def _worker_error_type(error: str | None) -> str | None:
    if not error:
        return None
    match = _SAFE_WORKER_EXCEPTION.search(error)
    return match.group(1) if match else None


def _failure_code(run: _CaseRun) -> str:
    if run.execution.timed_out:
        return "worker_timeout"
    if run.execution.error:
        return "worker_failed"
    if not run.execution.observations:
        return "no_exchange"
    if run.reason == "Response matched generic auth-wall or error fallback without business postcondition":
        obs = run.execution.business_observation
        if obs is not None and obs.status_code == 404 and not _PASSWORD.search(obs.response_text):
            return "error_fallback"
        return "auth-wall"
    return {
        "Unexpected status code": "unexpected_status",
        "Unexpected protected status code": "unexpected_protected_status",
        _MISSING_BUSINESS: _MISSING_BUSINESS,
        "Vacuous regex expectation": "vacuous_regex",
        "Missing or unusable final observation": "unusable_final_response",
        "Unusable business observation": "unusable_business_response",
        "Unusable intermediate observation": "unusable_intermediate_response",
        "Missing post-send reply": "missing_post_send_reply",
        "Unsatisfied status_in expectation": "unsatisfied_status_in",
        "Unsatisfied body_contains expectation": "unsatisfied_body_contains",
        "Unsatisfied body_regex expectation": "unsatisfied_body_regex",
        "Unsatisfied nvram_changed expectation": "unsatisfied_nvram_changed",
        "Unsatisfied policy_denied expectation": "unsatisfied_policy_denied",
    }.get(run.reason, "postcondition_failed")


def _valid_pass_diagnostic(case_id: str, pass_idx: int, run: _CaseRun) -> str:
    obs = run.execution.business_observation
    live = run.liveness
    status = obs.status_code if obs is not None else None
    safe_receives = {
        "complete", "upstream_error", "eof", "eof_empty", "reset", "timeout",
        "connect_error", "delimiter_not_found", "handshake_incomplete", "closed", "rejected",
    }
    receive = obs.receive if obs is not None and obs.receive in safe_receives else (
        "unknown" if obs is not None else "missing")
    values = (
        f"{case_id}: pass={pass_idx} status_code={json.dumps(status)} "
        f"receive={receive} http_alive={json.dumps(live.http_alive) if live.available else 'null'} "
        f"process_alive={json.dumps(live.process_alive)} "
        f"service_alive_after={json.dumps(live.service_alive_after)} "
        f"serial_crash_signals={json.dumps(sorted(CRASH_SIGNAL_NAMES.intersection(live.serial_crash_signals)), separators=(',', ':'))}"
    )
    err_type = _worker_error_type(run.execution.error)
    if err_type is not None:
        values += f" worker_error_type={err_type}"
    if live.probe_protocol != "http":
        protocol = live.probe_protocol if live.probe_protocol in {"tcp", "udp", "https"} else "unknown"
        values += (f" probe_protocol={protocol} "
                   f"probe_ok={json.dumps(live.probe_ok)}")
    return values


def _recurrent_valid_signals(
    valid_baselines: Mapping[str, ValidCaseBaseline], *, case_ids: Collection[str] | None = None,
) -> tuple[str, ...]:
    signals: set[str] = set()
    for key, baseline in valid_baselines.items():
        if (case_ids is None or key in case_ids) and len(baseline.runs) == 2:
            signals.update(_case_signals(*baseline.runs))
    return tuple(sorted(signals))


def _idle_drift(session: _Runtime, seconds: float) -> tuple[str, ...] | None:
    snapshot: Callable[[], NvramSnapshot] = getattr(session, "snapshot_nvram", lambda: _UNAVAILABLE)
    before = snapshot()
    if seconds > 0:
        time.sleep(seconds)
    after = snapshot()
    delta = nvram_semantic_delta(before, after)
    if not delta.comparable or delta.persistence_scope_before != delta.persistence_scope_after:
        return None
    return tuple(sorted(
        k for k in delta.changed if is_eligible_volatile_nvram_key(k)
        and before.keys[k].digest_alg == after.keys[k].digest_alg
        and before.keys[k].size > 0 and after.keys[k].size > 0))


def calibrate_baseline(
    frozen: FrozenSuiteRecord, session: _Session | None = None, *, baseline_sha256: str,
    vuln_class: str,
    session_factory: Callable[[], _Session | AbstractContextManager[_Session]] | None = None,
    reset_state_fn: Callable[[_Session], object] | None = None, dest_dir: Path | None = None,
    require_persistent_nvram_check: bool = True, case_timeout_seconds: float = 30.0,
    idle_nvram_sample_seconds: float | None = None,
    host: str | None = None,
    default_marker_paths: Sequence[str] = (), liveness_probe_path: str | None = None,
    liveness_port: int | None = None, process_name: str | None = None,
    liveness_readiness: ReadinessSpec | None = None,
) -> CalibratedBaselineRecord:
    """Run two passes, separating Dev and Holdout on disposable boots when possible."""
    return _calibrate(
        frozen, session, baseline_sha256=baseline_sha256, vuln_class=vuln_class,
        session_factory=session_factory, reset_state_fn=reset_state_fn, dest_dir=dest_dir,
        require_persistent_nvram_check=require_persistent_nvram_check,
        idle_nvram_sample_seconds=idle_nvram_sample_seconds,
        case_timeout_seconds=case_timeout_seconds, host=host, default_marker_paths=default_marker_paths,
        liveness_probe_path=liveness_probe_path, liveness_port=liveness_port,
        process_name=process_name, liveness_readiness=liveness_readiness,
    )


def _canonical_extension(
    parent: FrozenSuiteRecord, frozen: FrozenSuiteRecord, *, require_full_roles: bool,
) -> tuple[FrozenSuiteRecord, tuple[str, ...]]:
    """Upgrade legacy manifests only when all declarations and partitions agree."""
    source = Path(frozen.suite_path).read_bytes()
    if hashlib.sha256(source).hexdigest() != frozen.suite_sha256:
        raise ValueError("Extended suite digest mismatch")
    canonical, added = verify_append_only_dev_extension(
        parent, source.decode("utf-8"), require_full_roles=require_full_roles)
    if frozen.provenance != parent.provenance:
        raise ValueError("Extended suite provenance changed")
    if frozen.inventory not in (canonical, replace(canonical, dev_extension=None)):
        raise ValueError("Extended inventory disagrees with the frozen suite")
    return replace(frozen, inventory=canonical), added


def verified_extension_ids(
    parent: FrozenSuiteRecord, frozen: FrozenSuiteRecord, *, require_full_roles: bool,
) -> tuple[str, ...]:
    """Require the promoted inventory to retain its exact parent and partition."""
    canonical, added = _canonical_extension(parent, frozen, require_full_roles=require_full_roles)
    if frozen != canonical:
        raise ValueError("Missing canonical extension provenance")
    return added


def validate_calibration(record: CalibratedBaselineRecord, *, require_full_roles: bool) -> None:
    """Authenticate all frozen evidence required to run a candidate against this suite."""
    if not record.usable or record.issues:
        raise ValueError("Unusable calibration")
    authenticate_frozen_suite(record.frozen_suite, require_full_roles=require_full_roles)
    inventory = record.frozen_suite.inventory
    suffix = record.dev_extension_case_ids
    record.validate_extension()
    record.validate_policy()
    valid = {case.case_id for case in inventory.cases if case.role in VALID_ROLES}
    if suffix and (inventory.dev_case_ids[-len(suffix):] != suffix or not valid.issuperset(suffix)
                   or any(case.holdout and case.case_id in suffix for case in inventory.cases)):
        raise ValueError("Invalid Dev extension cases")
    if set(record.valid_baselines) != valid or any(
            not ref.has_stable_evidence(record.nvram_volatility_policy) for ref in record.valid_baselines.values()):
        raise ValueError("Incomplete valid-case calibration")
    repro = {case.case_id for case in inventory.cases
             if case.role == "invalid_repro" and case.case_id in inventory.dev_case_ids}
    if repro and repro.isdisjoint(record.reproduced_case_ids):
        raise ValueError("Missing reproduced Dev invalid_repro")


def calibrate_appended_dev_cases(
    original: CalibratedBaselineRecord, extended_frozen: FrozenSuiteRecord, added_case_ids: Sequence[str],
    *, session_factory: Callable[[], _Session | AbstractContextManager[_Session]],
    reset_state_fn: Callable[[_Session], object] | None = None, dest_dir: Path,
    case_timeout_seconds: float = 30.0, default_marker_paths: Sequence[str] = (),
    liveness_probe_path: str | None = None, liveness_port: int | None = None,
    process_name: str | None = None, liveness_readiness: ReadinessSpec | None = None,
) -> CalibratedBaselineRecord:
    """Measure only the new valid Dev cases on two clean baseline sessions."""
    ids = tuple(added_case_ids)
    if not original.usable or not ids or len(set(ids)) != len(ids):
        raise ValueError("Expected a usable baseline and distinct new Dev cases")
    validate_calibration(original, require_full_roles=False)
    extended_frozen, added = _canonical_extension(
        original.frozen_suite, extended_frozen, require_full_roles=False)
    if (ids != added
            or set(ids).intersection(original.valid_baselines)
            or set(ids).intersection(original.frozen_suite.inventory.holdout_case_ids)):
        raise ValueError("Expected exactly the appended valid Dev cases")
    parent = Path(extended_frozen.suite_path).with_name("parent_frozen_suite.json")
    if not parent.exists():
        with parent.open("x", encoding="utf-8") as stream:
            json.dump(original.frozen_suite.to_dict(), stream, indent=2)
        parent.chmod(0o444)
    authenticate_frozen_suite(extended_frozen, require_full_roles=False)
    return _calibrate(
        extended_frozen, original=original, case_ids=ids,
        baseline_sha256=original.baseline_sha256, vuln_class=original.vuln_class,
        require_persistent_nvram_check=original.require_persistent_nvram_check,
        session_factory=session_factory, reset_state_fn=reset_state_fn, dest_dir=dest_dir,
        case_timeout_seconds=case_timeout_seconds, default_marker_paths=default_marker_paths,
        liveness_probe_path=liveness_probe_path, liveness_port=liveness_port,
        process_name=process_name, liveness_readiness=liveness_readiness,
    )


def _finalize_postcondition(run: _CaseRun, policy: NvramVolatilityPolicy, spec: CaseSpec) -> _CaseRun:
    if not run.postcondition_ok:
        return run
    ok, reason = evaluate_non_vacuity(
        run.execution.observations, run.delta, run.execution.expectations, volatility_policy=policy,
        policy_decision=run.policy_decision, expected_policy_denied=spec.expected_policy_denied)
    return replace(run, postcondition_ok=ok, reason=reason)


_GUEST_ERRORS = (OSError, RuntimeError, ValueError, TypeError, AttributeError, RepairError, subprocess.SubprocessError)


@contextmanager
def _calibration_session(
    session: _Session | None, factory: Callable[[], _Session | AbstractContextManager[_Session]] | None,
) -> Iterator[_Session]:
    """Leave caller-owned sessions open and release each factory guest before the next boot."""
    if factory is None:
        if session is None:
            raise ValueError("Missing baseline session")
        yield session
        return
    resources = ExitStack()
    try:
        resource = factory()
        if isinstance(resource, AbstractContextManager):
            current = resources.enter_context(resource)
        else:
            current = resource
            if callable(close := getattr(resource, "close", None)):
                resources.callback(close)
    except _GUEST_ERRORS as exc:
        raise _CalibrationInfrastructureError("guest_start_failed") from exc
    completed = False
    try:
        yield current
        completed = True
    finally:
        failure = (None, None, None) if completed else sys.exc_info()
        try:
            resources.__exit__(*failure)
        except _GUEST_ERRORS as exc:
            if completed:
                raise _CalibrationInfrastructureError("guest_close_failed") from exc


class _CalibrationInfrastructureError(RuntimeError):
    """A factory-owned guest could not be started or released during calibration."""


def _calibrate(
    frozen: FrozenSuiteRecord, session: _Session | None = None, *, baseline_sha256: str,
    vuln_class: str,
    session_factory: Callable[[], _Session | AbstractContextManager[_Session]] | None = None,
    reset_state_fn: Callable[[_Session], object] | None = None, dest_dir: Path | None = None,
    require_persistent_nvram_check: bool = True, case_timeout_seconds: float = 30.0,
    idle_nvram_sample_seconds: float | None = None,
    host: str | None = None,
    default_marker_paths: Sequence[str] = (), liveness_probe_path: str | None = None,
    liveness_port: int | None = None, process_name: str | None = None,
    liveness_readiness: ReadinessSpec | None = None,
    original: CalibratedBaselineRecord | None = None, case_ids: Sequence[str] | None = None,
) -> CalibratedBaselineRecord:
    """Apply identical evidence checks to full and incremental calibration."""
    validate_sha256(baseline_sha256, "baseline_sha256")
    if (session is None) == (session_factory is None):
        raise ValueError("Supply one session or session_factory")
    if vuln_class not in ("buffer_overflow", "command_injection", "unrestricted_command", "access_control"):
        raise ValueError("Unsupported vulnerability class")

    delay = idle_nvram_sample_seconds
    if delay is not None and (type(delay) not in (int, float) or not math.isfinite(delay) or delay < 0):
        raise ValueError("idle_nvram_sample_seconds must be finite and nonnegative")
    isolated = session_factory is not None and reset_state_fn is None
    inventory = frozen.inventory
    groups: tuple[Sequence[str] | None, ...] = (case_ids,)
    if original is None and isolated and inventory.holdout_case_ids:
        groups = (inventory.dev_case_ids, inventory.holdout_case_ids)

    policy = original.nvram_volatility_policy if original else NvramVolatilityPolicy()
    samples = original.idle_nvram_drift_samples if original else ()
    status: Literal["not_requested", "ok", "degraded"] = (
        original.idle_nvram_sample_status if original else "not_requested")
    passes: list[dict[CaseSpec, _CaseRun]] = []
    sample_sessions: list[tuple[_Session, object | None]] = []
    infrastructure_issues: list[str] = []
    for attempt in range(2):
        batch: dict[CaseSpec, _CaseRun] = {}
        try:
            for index, ids in enumerate(groups):
                with ExitStack() as active:
                    current = active.enter_context(_calibration_session(session, session_factory))
                    if attempt and session_factory is None and reset_state_fn:
                        reset_state_fn(current)
                    if original is None and index == 0 and delay is not None:
                        raw_sandbox = getattr(current, "sandbox_dir", None)
                        sandbox = (Path(raw_sandbox).resolve()
                                   if isinstance(raw_sandbox, (str, os.PathLike)) else raw_sandbox)
                        reused = any(current is prior or (sandbox is not None and sandbox == directory)
                                     for prior, directory in sample_sessions)
                        sample_sessions.append((current, sandbox))
                        sample = _idle_drift(current, delay)
                        if sample is None or not isolated or reused:
                            status = "degraded"
                        elif status != "degraded":
                            status = "ok"
                        samples += (sample or (),)

                    def recover_session(_dead: _Session) -> _Session:
                        active.close()
                        return active.enter_context(_calibration_session(None, session_factory))

                    batch.update(_run_suite(
                        frozen, current, reset_state_fn, case_timeout_seconds, host,
                        default_marker_paths=default_marker_paths,
                        liveness_probe_path=liveness_probe_path, liveness_port=liveness_port,
                        process_name=process_name, volatility_policy=policy,
                        liveness_readiness=liveness_readiness, case_ids=ids,
                        policy_required=vuln_class == "access_control",
                        recover_session=recover_session if isolated else None,
                    ))
        except _CalibrationInfrastructureError as exc:
            infrastructure_issues.append(f"Calibration infrastructure failure: {exc}")
        passes.append(batch)
        if infrastructure_issues:
            break
    while len(passes) < 2:
        passes.append({})
    if original is None and delay is not None and len(samples) != 2:
        samples, status = (), "degraded"
    if original is None and status == "ok" and len(samples) == 2:
        policy = NvramVolatilityPolicy(tuple(sorted(set(samples[0]).intersection(samples[1]))))

    first, second = passes
    issues: list[str] = list(infrastructure_issues)
    valid: dict[str, ValidCaseBaseline] = {}
    reproduced: list[str] = []
    protected_indices: dict[str, tuple[int, ...]] = {}
    protected_transports: dict[str, tuple[str, ...]] = {}
    negative_expectations: dict[str, tuple[Expectation, ...]] = {}
    raw_expectations = dict(original.raw_denial_expectations) if original else {}
    marker_backed_ids: set[str] = set()
    marker_path_provenance: dict[str, tuple[str, ...]] = {}
    ac_marker_paths: dict[str, tuple[str, ...]] = {}
    if vuln_class == "access_control":
        for spec, a in first.items():
            b = second.get(spec)
            if b is None:
                issues.append(f"{spec.case_id}: missing second calibration pass")
                continue
            needs_policy = (spec.role not in VALID_ROLES or spec.policy_observation_index is not None
                            or spec.expected_policy_denied
                            or any(item.kind == "policy_denied" for item in a.execution.expectations))
            if not needs_policy:
                continue
            if a.protected_observation_indices:
                protected_indices[spec.case_id] = a.protected_observation_indices
                protected_transports[spec.case_id] = tuple(
                    a.execution.observations[index].transport for index in a.protected_observation_indices)
                other = tuple(b.execution.observations[index].transport
                              for index in b.protected_observation_indices
                              if index < len(b.execution.observations))
                if (a.protected_observation_indices != b.protected_observation_indices
                        or protected_transports[spec.case_id] != other):
                    issues.append(f"{spec.case_id}: protected observation index or transport drift")
                    continue
            else:
                issues.append(f"{spec.case_id}: {a.policy_selection_reason or 'missing protected exchange'}")
                continue
            if a.filesystem_marker_paths:
                same_paths = a.filesystem_marker_paths == b.filesystem_marker_paths
                channels_clean = same_paths and all(
                    run.marker_before is not None and run.marker is not None
                    and not run.marker_before.any_present
                    and all(m.available and m.complete and set(run.filesystem_marker_paths).issubset(m.markers)
                            for m in (run.marker_before, run.marker))
                    for run in (a, b)
                )
                marker_ok = channels_clean and all(
                    filesystem_marker_evidence(
                        run.marker_before, run.marker, run.filesystem_marker_paths, transition=True)
                    for run in (a, b)
                )
                if marker_ok:
                    marker_backed_ids.add(spec.case_id)
                    marker_path_provenance[spec.case_id] = a.filesystem_marker_paths
                    ac_marker_paths[spec.case_id] = a.filesystem_marker_paths
                elif not channels_clean:
                    issues.append(
                        f"{spec.case_id}: marker-backed access control requires complete clean pre/post "
                        "filesystem marker snapshots in both passes")
                elif spec.role != "invalid_variant":
                    issues.append(
                        f"{spec.case_id}: marker-backed access control requires complete absent-to-present "
                        "filesystem evidence in both passes")
                else:
                    ac_marker_paths[spec.case_id] = a.filesystem_marker_paths
    for spec, a in first.items():
        key = spec.case_id
        b = second.get(spec)
        if b is None:
            issues.append(f"{key}: missing second calibration pass")
            continue
        runs = (a, b)
        for run in runs:
            if not run.execution.error and run.policy_selection_reason and not run.protected_observation_indices:
                issues.append(f"{key}: {run.policy_selection_reason}")
        if spec.role not in VALID_ROLES:
            marker_names: set[str] = set()
            if vuln_class in ("command_injection", "unrestricted_command"):
                marker_names = {os.path.basename(p) for p in (*spec.marker_paths, *default_marker_paths)}
                marker_names.discard("")
            for run in runs:
                if run.execution.error or not run.execution.observations:
                    issues.append(f"{key}: {_failure_code(run)}")
                    err_type = _worker_error_type(run.execution.error)
                    if err_type is not None:
                        issues.append(f"{key}: worker_error_type={err_type}")
                elif _asserts_marker_presence(run, marker_names):
                    issues.append(
                        f"{key}: invalid-case expectation asserts exploit marker presence on baseline; "
                        "expectations in invalid cases are enforced post-repair")
            raw_denial = key not in marker_backed_ids and any(
                transport in ("tcp", "udp") for transport in protected_transports.get(key, ()))
            if a.execution.expectations != b.execution.expectations:
                label = "raw denial" if raw_denial else "negative"
                issues.append(f"{key}: unstable {label} expectations")
                continue
            negative_expectations[key] = a.execution.expectations
            if vuln_class == "access_control" and any(
                    not has_raw_denial_assertions(run.execution.observations, run.execution.expectations,
                                                  run.protected_observation_indices,
                                                  marker_backed=key in marker_backed_ids) for run in runs):
                issues.append(f"{key}: raw TCP/UDP access_control case requires calibrated filesystem "
                              "marker_paths or explicit denial assertions (expect_body_contains / "
                              "expect_body_regex) on the protected exchange. All must be non-vacuous.")
                continue
            if raw_denial:
                raw_expectations[key] = a.execution.expectations
            if all(_reproduced(run, vuln_class, spec) for run in runs):
                reproduced.append(key)
            elif vuln_class == "access_control":
                normal_ids = tuple(c.case_id for c in inventory.cases if c.role in VALID_ROLES)
                checks = ExpectedTestInventory((key,), normal_ids, frozen.provenance,
                                               require_persistent_nvram_check, "ep", policy)
                for run in runs:
                    obs = run.execution.final_observation
                    if obs is None:
                        continue  # Missing exchanges are already reported above.
                    trial = _safety_record(spec, run, obs.to_http_observation(), vuln_class, False,
                                           bool(run.execution.error))
                    if not evaluate_check1_safety_and_state(checks, (trial,), vuln_class=vuln_class).passed:
                        issues.append(f"{key}: non-reproducing case failed baseline denial checks")
                        break
            continue
        failures: list[str] = []
        failed_passes: list[tuple[int, _CaseRun]] = []
        if policy.changed_keys and original is None:
            a, b = (_finalize_postcondition(run, policy, spec) for run in runs)
            runs = (a, b)
        recurrent = tuple(sorted(_case_signals(a, b)))
        for pass_idx, run in enumerate(runs, 1):
            pass_failed = not run.postcondition_ok
            if not run.postcondition_ok:
                failures.append(_failure_code(run))
            health = apply_baseline_liveness(
                run.liveness, vuln_class=vuln_class, baseline_normal_signals=recurrent)
            if not service_alive(health):
                failures.append("Service unhealthy")
                pass_failed = True
            if pass_failed:
                failed_passes.append((pass_idx, run))
        if not _stable_business(a, b):
            failures.append("Unstable business status, transport or redirect")
        if a.execution.expectations != b.execution.expectations:
            failures.append("Unstable expectations")
        keys = asserted_nvram_keys(a.execution.expectations)
        if require_persistent_nvram_check or keys:
            _, reasons = nvram_deltas_match(
                effective_nvram_delta(a.delta, policy), effective_nvram_delta(b.delta, policy),
                asserted_keys=keys)
            if reasons:
                failures.append("nvram_state_or_digest_mismatch")
        if a.execution.business_observation is None or b.execution.business_observation is None:
            failures.append("Missing valid observation")
        issues.extend(f"{key}: {reason}" for reason in failures)
        issues.extend(_valid_pass_diagnostic(key, pass_idx, run) for pass_idx, run in failed_passes)
        valid[key] = ValidCaseBaseline(
            a.execution.business_observation, a.normalized_digest, a.nvram_before, a.nvram_after,
            a.postcondition_ok and b.postcondition_ok, not failures, a.execution.expectations, runs,
            normalized_digests=a.normalized_digests)
    isolation: Literal["shared", "partition_isolated"]
    if original is not None:
        valid = {**original.valid_baselines, **valid}
        reproduced = list(original.reproduced_case_ids)
        # Keep the original signal policy for held-out trials. Dev signals
        # are derived from the per-case traces when a holdout exists.
        signals = original.baseline_normal_serial_signals
        isolation = original.execution_isolation
        extensions = original.dev_extension_case_ids + tuple(case_ids or ())
        protected_indices = {**dict(original.protected_observation_indices), **protected_indices}
        protected_transports = {**dict(original.protected_observation_transports), **protected_transports}
        marker_backed_ids.update(original.marker_backed_access_control_case_ids)
        marker_path_provenance = {
            **dict(original.marker_backed_access_control_marker_paths), **marker_path_provenance,
        }
        ac_marker_paths = {
            **dict(original.access_control_marker_paths), **ac_marker_paths,
        }
    else:
        signals = _recurrent_valid_signals(valid)
        isolation = "partition_isolated" if isolated else "shared"
        extensions = inventory.dev_extension.appended_dev_case_ids if inventory.dev_extension else ()
        if not any(c.role == "invalid_repro" and c.case_id in inventory.dev_case_ids
                   and c.case_id in reproduced for c in first):
            issues.append("No invalid_repro reproduced in both passes on Dev")
    directory = dest_dir or Path(frozen.suite_path).parent
    path = directory.resolve() / "baseline_evidence.json"
    record = CalibratedBaselineRecord(
        frozen, baseline_sha256, not issues, tuple(dict.fromkeys(issues)), valid, tuple(reproduced),
        signals, vuln_class, require_persistent_nvram_check, execution_isolation=isolation,
        dev_extension_case_ids=extensions, nvram_volatility_policy=policy, idle_nvram_drift_samples=samples,
        idle_nvram_sample_status=status, effective_baseline_path=str(path),
        protected_observation_indices=protected_indices,
        protected_observation_transports=protected_transports,
        raw_denial_expectations=raw_expectations,
        negative_expectations=original.negative_expectations if original else negative_expectations,
        _negative_steps=original._negative_steps if original else {
            spec.case_id: run.execution._steps() for spec, run in first.items() if spec.role not in VALID_ROLES},
        marker_backed_access_control_case_ids=tuple(sorted(marker_backed_ids)),
        marker_backed_access_control_marker_paths=marker_path_provenance,
        access_control_marker_paths=ac_marker_paths,
        legacy_policy=original.legacy_policy if original else False)
    directory.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(record.to_dict(), stream, indent=2)
    path.chmod(0o444)
    return record


def apply_baseline_liveness(
    liveness: ServiceLivenessObservation,
    *,
    vuln_class: str,
    baseline_normal_signals: tuple[str, ...],
) -> ServiceLivenessObservation:
    """Discount recurring user-space signals only for otherwise live non-BOF services."""
    if (vuln_class == "buffer_overflow" or not liveness.available
            or not liveness.probe_healthy() or liveness.process_alive is False
            or (liveness.process_required is True and liveness.process_alive is not True)
            or not liveness.serial_crash_signals):
        return liveness
    ignored = set(baseline_normal_signals) - KERNEL_SIGNALS
    remaining = tuple(name for name in liveness.serial_crash_signals if name not in ignored)
    if len(remaining) == len(liveness.serial_crash_signals):
        return liveness
    return replace(liveness, serial_crash_signals=remaining, service_alive_after=not remaining)


@with_liveness_readiness
def collect_candidate_trials(
    baseline: CalibratedBaselineRecord, session: _Session, *,
    reset_state_fn: Callable[[_Session], object] | None = None, case_timeout_seconds: float = 30.0,
    host: str | None = None,
    default_marker_paths: Sequence[str] = (), liveness_probe_path: str | None = None,
    liveness_port: int | None = None, process_name: str | None = None,
    liveness_readiness: ReadinessSpec | None = None,
    case_ids: Sequence[str] | None = None,
    on_partial: Callable[[ExpectedTestInventory, list[NormalTrialRecord], list[SafetyTrialRecord]], None] | None = None,
) -> tuple[ExpectedTestInventory, list[NormalTrialRecord], list[SafetyTrialRecord], dict[str, Any]]:
    """Run only selected cases while retaining the full expected inventory for final checks.

    Use filter_trials_by_ids to evaluate a development partition in isolation.
    """
    if not baseline.usable:
        raise ValueError("Cannot verify against an unusable baseline")
    if isinstance(baseline, CalibratedBaselineRecord):
        baseline.validate_policy()
    runs: dict[CaseSpec, _CaseRun] = {}
    completed = False
    try:
        _run_suite(
            baseline.frozen_suite, session, reset_state_fn, case_timeout_seconds, host,
            default_marker_paths=default_marker_paths, liveness_probe_path=liveness_probe_path,
            liveness_port=liveness_port, process_name=process_name, case_ids=case_ids,
            volatility_policy=baseline.nvram_volatility_policy, runs_out=runs,
            policy_required=baseline.vuln_class == "access_control",
            baseline=baseline,
        )
        completed = True
    finally:
        if not completed and on_partial is not None and runs:
            inv, normal, safety, _ = _trial_records(baseline, runs)
            on_partial(inv, normal, safety)
    return _trial_records(baseline, runs)


def partition_signals(baseline: CalibratedBaselineRecord, case_ids: Collection[str]) -> tuple[str, ...]:
    """Use only recurrent signals from the selected partition when traces exist."""
    if not any(reference.runs for reference in baseline.valid_baselines.values()):
        return baseline.baseline_normal_serial_signals
    return _recurrent_valid_signals(baseline.valid_baselines, case_ids=case_ids)


def _partition_signal_map(baseline: CalibratedBaselineRecord) -> dict[str, tuple[str, ...]]:
    frozen = baseline.frozen_suite
    dev = set(frozen.inventory.dev_case_ids)
    appended = set(baseline.dev_extension_case_ids)
    original = dev - appended
    holdout = tuple(frozen.inventory.holdout_case_ids)
    signals_by_id: dict[str, tuple[str, ...]] = {}
    signals_by_id.update(dict.fromkeys(original, partition_signals(baseline, original)))
    signals_by_id.update(dict.fromkeys(appended, partition_signals(baseline, appended)))
    signals_by_id.update(dict.fromkeys(holdout, partition_signals(baseline, original | set(holdout))))
    return signals_by_id


def _safety_record(spec: CaseSpec, run: _CaseRun, http: HttpObservation, vuln_class: str,
                   marker_backed: bool, worker_failed: bool,
                   frozen_expectations: tuple[Expectation, ...] | None = None) -> SafetyTrialRecord:
    key, execution = spec.case_id, run.execution
    denied = (spec.expected_policy_denied or vuln_class == "access_control"
              or any(e.kind == "policy_denied" for e in execution.expectations))
    protected = _protected_observations(run) if denied else ()
    business = protected[0].to_http_observation() if protected else None
    policy, policy_reason = run.policy_decision, run.policy_decision_reason
    if denied and policy is None and not worker_failed:
        policy, policy_reason = _access_candidate_decision(
            run, marker_backed=marker_backed,
            response_markers=spec.response_marker_substrings)
    if worker_failed or not run.postcondition_ok:
        policy = False
        policy_reason = run.reason or policy_reason or "case postcondition failed"
    return SafetyTrialRecord(
        key, spec.site_vaddr, http, run.marker, run.liveness,
        run.nvram_before, run.nvram_after, spec.expect_rejected_cleanly,
        expected_tier2_literal_accepted=spec.expected_tier2_literal_accepted,
        expected_policy_denied=denied, policy_satisfied=policy, worker_failed=worker_failed,
        business_observation=business if len(execution.observations) > 1 else None,
        protected_observation_indices=run.protected_observation_indices if denied else (),
        policy_decision_reason=policy_reason, marker_backed_access_control=marker_backed,
        observations=tuple(o.to_http_observation() for o in execution.observations),
        marker_before=run.marker_before, filesystem_marker_paths=run.filesystem_marker_paths,
        denial_assertions=tuple(e for group in protected_assertions(
            frozen_expectations if frozen_expectations is not None else execution.expectations,
            run.protected_observation_indices) for e in group))


def _check_negative_expectations(
    baseline: CalibratedBaselineRecord, key: str, execution: CaseExecution,
) -> tuple[tuple[Expectation, ...] | None, bool]:
    """Return frozen assertions for Check 1 and the same drift verdict for causal replay."""
    frozen = getattr(baseline, "negative_expectations", None)
    if frozen is None:
        frozen = getattr(baseline, "raw_denial_expectations", {})
    expected = frozen.get(key)
    changed = expected is not None and not execution._matches(
        expected, baseline._negative_steps.get(key), baseline.protected_observation_indices.get(key, ()))
    return expected, changed


def _trial_records(
    baseline: CalibratedBaselineRecord, runs: Mapping[CaseSpec, _CaseRun],
) -> tuple[ExpectedTestInventory, list[NormalTrialRecord], list[SafetyTrialRecord], dict[str, Any]]:
    frozen = baseline.frozen_suite
    cases = _ordered_cases(frozen)
    persistent = baseline.require_persistent_nvram_check
    inventory = ExpectedTestInventory(
        tuple(c.case_id for c in cases if c.role not in VALID_ROLES),
        tuple(c.case_id for c in cases if c.role in VALID_ROLES), frozen.provenance, persistent,
        evidence_mode="ep", nvram_volatility_policy=baseline.nvram_volatility_policy)
    normal: list[NormalTrialRecord] = []
    safety: list[SafetyTrialRecord] = []
    details: dict[str, Any] = {}
    baseline_protected_indices = getattr(baseline, "protected_observation_indices", {})
    baseline_protected_transports = getattr(baseline, "protected_observation_transports", {})
    marker_backed_ids = getattr(baseline, "marker_backed_access_control_case_ids", ())
    marker_path_provenance = getattr(baseline, "marker_backed_access_control_marker_paths", {})
    ac_marker_paths = getattr(baseline, "access_control_marker_paths", marker_path_provenance)
    signals_by_id = _partition_signal_map(baseline)
    for spec, run in runs.items():
        key, execution = spec.case_id, run.execution
        if (not run.protected_observation_indices and not run.policy_selection_reason
                and (key in baseline_protected_indices or (spec.role not in VALID_ROLES
                     and baseline.vuln_class == "access_control"))):
            selected, selection_reason = _policy_observation_indices(
                spec, execution.observations, execution.expectations)
            run = replace(run, protected_observation_indices=selected,
                          policy_selection_reason=selection_reason)
        signals = signals_by_id[key]
        if signals and run.policy_decision is None:
            run = replace(run, liveness=apply_baseline_liveness(
                run.liveness, vuln_class=baseline.vuln_class, baseline_normal_signals=signals,
            ))
        frozen_expectations, expectations_changed = _check_negative_expectations(baseline, key, execution)
        if expectations_changed:
            run = replace(run, postcondition_ok=False, policy_decision=False,
                          reason="Negative expectations changed since calibration")
        details[key] = run.to_dict()
        frozen_indices = baseline_protected_indices.get(key)
        frozen_transports = baseline_protected_transports.get(key)
        # A changed expectation can move or remove the protected step. Keep the failed trial for Check 1.
        if frozen_indices is not None and not expectations_changed:
            observed_transports = tuple(
                execution.observations[index].transport for index in run.protected_observation_indices
                if index < len(execution.observations))
            if (not execution.error and (run.protected_observation_indices != frozen_indices
                    or observed_transports != frozen_transports)):
                raise ValueError(f"Protected observation index or transport drift for {key}")
        if frozen_indices is not None and run.filesystem_marker_paths != ac_marker_paths.get(key, ()):
            raise ValueError(f"Marker path provenance drift for {key}")
        obs = execution.business_observation if spec.role in VALID_ROLES else execution.final_observation
        worker_failed = bool(execution.error)
        if obs is None:
            if not expectations_changed:
                if service_alive(run.liveness) and not (run.marker and run.marker.any_present):
                    continue
                worker_failed = True
            http = HttpObservation("", "", 80, None, 0, "", {}, "worker_error", False, execution.timed_out, 0, "http")
        else:
            http = obs.to_http_observation()
        if spec.role in VALID_ROLES:
            base = baseline.valid_baselines[key]
            if not base.stable or base.observation is None:
                raise ValueError(f"Uncalibrated case {key}")
            keys = asserted_nvram_keys(base.expectations)
            normal.append(NormalTrialRecord(
                key, base.observation.to_http_observation(), http, run.liveness, worker_failed=worker_failed,
                nvram_before=run.nvram_before,
                nvram_after=run.nvram_after,
                baseline_nvram_before=base.nvram_before,
                baseline_nvram_after=base.nvram_after,
                baseline_postcondition_ok=base.postcondition_ok,
                candidate_postcondition_ok=(not worker_failed and run.postcondition_ok
                                            and base._matches_expectations(execution)),
                normalized_baseline_digest=base.normalized_digest,
                normalized_candidate_digest=run.normalized_digest,
                baseline_step_digests=base.normalized_digests,
                candidate_step_digests=run.normalized_digests,
                expected_status_codes=spec.expected_status_codes, length_tolerance=spec.length_tolerance,
                ignored_nvram_keys=spec.ignored_nvram_keys, asserted_nvram_keys=keys))
        else:
            safety.append(_safety_record(spec, run, http, baseline.vuln_class, key in marker_backed_ids,
                                         worker_failed, frozen_expectations))
    return inventory, normal, safety, details


def filter_trials_by_ids(
    inventory: ExpectedTestInventory, safety_trials: Sequence[SafetyTrialRecord],
    normal_trials: Sequence[NormalTrialRecord], case_ids: Sequence[str],
) -> tuple[ExpectedTestInventory, list[SafetyTrialRecord], list[NormalTrialRecord]]:
    """Restrict expectations and trials independently, preserving missing-case failures."""
    selected = set(case_ids)
    if selected.difference(inventory.safety_case_ids, inventory.normal_case_ids):
        raise ValueError("Unknown case ID")
    subset = replace(
        inventory, safety_case_ids=tuple(k for k in inventory.safety_case_ids if k in selected),
        normal_case_ids=tuple(k for k in inventory.normal_case_ids if k in selected))
    return (subset, [t for t in safety_trials if t.case_id in selected],
            [t for t in normal_trials if t.case_id in selected])


def dev_control_id(frozen: FrozenSuiteRecord) -> str | None:
    """Select the typical Dev case required as a causal replay control."""
    dev = set(frozen.inventory.dev_case_ids)
    return next((c.case_id for c in frozen.inventory.cases
                 if c.role == "valid_typical" and c.case_id in dev), None)


def replay_causal_cases(
    baseline: CalibratedBaselineRecord, session: _Session, *, candidate: bool,
    reset_state_fn: Callable[[_Session], object] | None = None, case_timeout_seconds: float = 30.0,
    default_marker_paths: Sequence[str] = (), liveness_probe_path: str | None = None,
    liveness_port: int | None = None, process_name: str | None = None,
) -> tuple[bool, bool | None]:
    """Check the same typical request and reproduced defect after either reboot.

    Return whether the defect behaved as required for this image and the
    independent control verdict. Run the control first in case the fault
    terminates the baseline service.
    """
    baseline.validate_policy()
    frozen = baseline.frozen_suite
    dev = set(frozen.inventory.dev_case_ids)
    repro = {c.case_id for c in frozen.inventory.cases if c.role == "invalid_repro"}
    fault = next((k for k in baseline.reproduced_case_ids if k in dev and k in repro), None)
    if fault is None:
        raise ValueError("No reproduced Dev case for causal replay")
    control = dev_control_id(frozen)
    runs = _run_suite(
        frozen, session, reset_state_fn, case_timeout_seconds, None,
        default_marker_paths=default_marker_paths, liveness_probe_path=liveness_probe_path,
        liveness_port=liveness_port, process_name=process_name,
        case_ids=(control, fault) if control else (fault,),
        volatility_policy=baseline.nvram_volatility_policy,
        policy_required=baseline.vuln_class == "access_control",
        baseline=baseline,
    )
    inventory, normal, safety, _ = _trial_records(baseline, runs)
    control_ok = None
    if control is not None:
        # Keep the fault verdict independent even if the control produced no evidence.
        observed = any(trial.case_id == control for trial in normal)
        control_ok = observed and evaluate_check2_functional_equivalence(
            replace(inventory, normal_case_ids=(control,)), normal,
        ).passed is True
    run = next(run for case, run in runs.items() if case.case_id == fault)
    fault_spec = next(case for case in frozen.inventory.cases if case.case_id == fault)
    _, changed = _check_negative_expectations(baseline, fault, run.execution)
    if changed:
        return False, control_ok
    reproduced = _reproduced(run, baseline.vuln_class, fault_spec)
    if not candidate:
        return reproduced, control_ok
    safe = evaluate_check1_safety_and_state(
        replace(inventory, safety_case_ids=(fault,)), safety, vuln_class=baseline.vuln_class,
    )
    return not reproduced and safe.passed, control_ok
