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
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, Protocol, Self, TypeVar
from urllib.parse import urlsplit

from .ep_suite import (
    VALID_ROLES, CaseSpec, FrozenSuiteRecord, authenticate_frozen_suite, verify_append_only_dev_extension,
)
from .response_normalization import normalize_response_text, normalized_observation_digest
from .runtime_observations import (
    KERNEL_SIGNALS, MAX_TCP_EXCHANGE_STEPS, http_denied, HttpObservation, MarkerObservation, NvramSemanticDelta, NvramSnapshot,
    NvramVolatilityPolicy, ProtocolObservation, ServiceLivenessObservation, effective_nvram_delta,
    is_eligible_volatile_nvram_key, nvram_deltas_match, nvram_semantic_delta, usable_response as _usable,
)
from .v3_contracts import validate_sha256
from .v3_verifier import (
    ExpectedTestInventory, NormalTrialRecord, SafetyTrialRecord,
    evaluate_check1_safety_and_state, evaluate_check2_functional_equivalence, service_alive,
)
from .verification_records import VerificationRecord, as_record, require_bool

_PASSWORD = re.compile(r"""<input\b[^>]*\stype\s*=\s*["']?password\b""", re.I)


@dataclass(frozen=True, slots=True)
class Expectation(VerificationRecord):
    """One validated postcondition received over the case pipe."""

    kind: str
    value: str | tuple[int, ...] | None = None
    observation_index: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Read legacy assertions as referring to the final exchange."""
        return super(Expectation, cls).from_dict({"observation_index": None, **data})

    def _index(self, count: int) -> int:
        index = self.observation_index
        return index if index is not None and 0 <= index < count else count - 1

    def __post_init__(self) -> None:
        if self.observation_index is not None and type(self.observation_index) is not int:
            raise TypeError("observation_index must be an integer or None")
        value = self.value
        if self.kind == "status_in":
            if isinstance(value, (tuple, list)) and value and all(
                    type(n) is int and 100 <= n <= 599 for n in value):
                object.__setattr__(self, "value", tuple(value))
                return
        elif self.kind in ("body_contains", "body_regex", "nvram_changed"):
            if isinstance(value, str) and value.strip():
                return
            if self.kind == "nvram_changed" and value is None:
                return
        elif self.kind == "policy_denied" and value is None:
            return
        raise ValueError(f"Invalid expectation {self.kind}")


def _denied(obs: ProtocolObservation) -> bool:
    if obs.status_code is not None:
        return obs.transport_ok and not obs.timed_out and http_denied(obs.status_code, obs.headers)
    if not obs.timed_out and obs.response_bytes_len == 0 and obs.receive in ("eof_empty", "closed", "rejected"):
        return True
    if obs.transport not in ("tcp", "udp"):
        return False
    text = obs.response_text
    if "X-Post-Send-Offset" in obs.headers:
        offset = int(obs.headers["X-Post-Send-Offset"])
        if not 0 <= offset <= obs.response_bytes_len:
            raise ValueError("Invalid post-send response offset")
        text = obs.raw_bytes()[offset:].decode("utf-8", "replace")
    return bool(re.search(
        r"denied|rejected|unauthorized|forbidden|failed|login\s+incorrect|"
        r"invalid\s+(?:login|password|user|credentials)|authentication\s+fail", text, re.I,
    ))


def _regex_matches(pattern: str, text: str) -> bool:
    # Never let a suite-supplied regex block the controller through backtracking.
    script = """
import json, re, sys

p, t = json.load(sys.stdin)
m = re.search(p, t)
explicit_empty = (
    t == "" and re.fullmatch(p, "") is not None and re.fullmatch(p, "nonempty") is None
)
sys.exit(0 if (m and m[0]) or explicit_empty else 1)
"""
    try:
        return subprocess.run(
            [sys.executable, "-I", "-S", "-c", script], input=json.dumps([pattern, text]),
            text=True, stderr=subprocess.DEVNULL, timeout=1,
        ).returncode == 0
    except subprocess.TimeoutExpired:
        return False


_SUCCESS = re.compile(r"\b(?:success|succeeded|ok|saved|updated|applied|accepted|complete|welcome)\b", re.I)
_FAILURE = re.compile(r"\b(?:invalid|error|fail|failed|denied|rejected|unauthorized|forbidden|bad)\b", re.I)
_LOGOUT = re.compile(r"/logout(?:\.[a-z0-9]+)?(?:$|\?)", re.I)


_INLINE_FLAGS = re.compile(r"^\(\?[aiLmsux]+\)")


def _enclosing_group(pattern: str) -> str | None:
    """Return the inner expression when one outer (...) or (?:...) wraps the full pattern."""
    if len(pattern) < 2 or not pattern.startswith("(") or not pattern.endswith(")"):
        return None
    depth = 0
    in_class = escaped = False
    for index, char in enumerate(pattern):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif in_class:
            if char == "]":
                in_class = False
        elif char == "[":
            in_class = True
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0 and index != len(pattern) - 1:
                return None
    if depth != 0:
        return None
    inner = pattern[1:-1]
    return inner[2:] if inner.startswith("?:") else inner


def _unwrap_regex(pattern: str) -> str:
    """Normalize outer whitespace, inline flags, anchors and redundant outer groups."""
    text = pattern.strip()
    while True:
        updated = _INLINE_FLAGS.sub("", text).strip()
        if len(updated) > 2 and updated.startswith("^") and updated.endswith("$") and not updated.endswith(r"\$"):
            updated = updated[1:-1].strip()
        inner = _enclosing_group(updated)
        if inner is not None:
            updated = inner.strip()
        if updated == text:
            return text
        text = updated


def is_vacuous_regex(pattern: str) -> bool:
    """Detect universal matches and top-level alternatives accepting opposite outcomes."""
    pattern = _unwrap_regex(pattern)
    if pattern in (".*", ".+", r"[\s\S]*", r"[\s\S]+"):
        return True
    if "|" not in pattern:
        return False

    # Scan delimiters without compiling or executing the suite's pattern here.
    start = depth = 0
    in_class = escaped = False
    success = failure = False
    for index, char in enumerate(pattern + "|"):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif in_class:
            if char == "]":
                in_class = False
        elif char == "[":
            in_class = True
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "|" and depth == 0:
            branch = pattern[start:index]
            positive = bool(_SUCCESS.search(branch))
            negative = bool(_FAILURE.search(branch))
            if (success and negative) or (failure and positive):
                return True
            success |= positive
            failure |= negative
            start = index + 1
    return False


def _primary_index(
    count: int, expectations: Sequence[Expectation], observations: Sequence[ProtocolObservation] | None = None,
) -> int:
    last_asserted = None
    for item in reversed(expectations):
        if item.kind in ("body_contains", "body_regex", "status_in"):
            index = item._index(count)
            if not observations or not _LOGOUT.search(observations[index].target):
                return index
            if last_asserted is None:
                last_asserted = index
    return last_asserted if last_asserted is not None else count - 1


def _check_expectations(
    observations: Sequence[ProtocolObservation], nvram_delta: NvramSemanticDelta | None,
    expectations: Sequence[Expectation], *, volatility_policy: NvramVolatilityPolicy | None = None,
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
        obs = observations[item._index(len(observations))]
        value = item.value
        if item.kind == "body_contains":
            matched = isinstance(value, str) and value in obs.response_text
        elif item.kind == "body_regex":
            matched = isinstance(value, str) and _regex_matches(value, obs.response_text)
        elif item.kind == "nvram_changed":
            matched = bool(changed) if value is None else value in changed
        elif item.kind == "status_in":
            matched = isinstance(value, tuple) and obs.status_code in value
        else:
            matched = _denied(obs)
        if not matched:
            return False, f"Unsatisfied {item.kind} expectation"
    return True, ""


def evaluate_non_vacuity(
    observations: Sequence[ProtocolObservation], nvram_delta: NvramSemanticDelta | None,
    expectations: Sequence[Expectation], *, volatility_policy: NvramVolatilityPolicy | None = None,
) -> tuple[bool, str]:
    """Verify assertions at their exchanges and check the business response for auth walls."""
    if any(item.kind == "body_regex" and isinstance(item.value, str) and is_vacuous_regex(item.value)
           for item in expectations):
        return False, "Vacuous regex expectation"
    if not observations or not _usable(observations[-1]):
        return False, "Missing or unusable final observation"
    primary = _primary_index(len(observations), expectations, observations)
    obs = observations[primary]
    if not _usable(obs):
        return False, "Unusable business observation"
    if nvram_delta is not None:
        nvram_delta = effective_nvram_delta(nvram_delta, volatility_policy)
    ok, reason = _check_expectations(observations, nvram_delta, expectations)
    changed = nvram_delta and nvram_delta.comparable and nvram_delta.has_changes
    business = ok and any(e.kind in ("body_contains", "body_regex")
                          and e._index(len(observations)) == primary for e in expectations)
    status = obs.status_code
    if status is not None and not changed and not business:
        redirect = 300 <= status < 400 and any(
            k.lower() == "location" and "login" in v.lower() for k, v in obs.headers.items())
        if status in (401, 403, 404) or redirect or _PASSWORD.search(obs.response_text):
            return False, "Response matched generic auth-wall or error fallback without business postcondition"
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
exec(compile(source, "ep_suite.py", "exec"), vars(suite))
fn, = [f for f in vars(suite).values()
       if getattr(getattr(f, "__ep_case_spec__", None), "case_id", None) == case_id]
fn(ep_suite.TargetClient(host, rpc))
print(json.dumps(["done", {}]), file=pipe, flush=True)
"""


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
                        if op == "done":
                            if worker.wait(timeout=max(0, deadline - time.monotonic())):
                                detail = _worker_stderr_tail(stderr_path)
                                msg = "Worker exited unsuccessfully"
                                raise RuntimeError(f"{msg}: {detail}" if detail else msg)
                            break
                        if op.startswith("expect_"):
                            index = len(observations) - 1 if observations else None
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

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Allow traces captured before pre-case marker checks were recorded."""
        return super(_CaseRun, cls).from_dict({"marker_before": None, **data})

    def __post_init__(self) -> None:
        self._strings("normalized_digests")
        self._nested("execution", CaseExecution)
        self._nested("nvram_before", NvramSnapshot)
        self._nested("nvram_after", NvramSnapshot)
        self._nested("delta", NvramSemanticDelta)
        self._nested("liveness", ServiceLivenessObservation)
        self._nested("marker", MarkerObservation, optional=True)
        self._nested("marker_before", MarkerObservation, optional=True)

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
            stable = record.stable and len(runs) == 2 and first.normalized_digests == runs[1].normalized_digests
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
        """Compare legacy final-response assertions with explicit indices."""
        expected, actual = self.expectations, execution.expectations
        reference_count = len(self.runs[0].execution.observations)
        actual_count = len(execution.observations)
        return len(expected) == len(actual) and all(
            (a.kind, a.value, a._index(reference_count)) == (b.kind, b.value, b._index(actual_count))
            for a, b in zip(expected, actual)
        )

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

    def has_stable_evidence(self) -> bool:
        """Bind the selected response and every digest to both calibration traces."""
        if not (self.stable and self.observation and len(self.runs) == 2
                and self.normalized_digest and self.normalized_digests):
            return False
        return (self.observation == self.runs[0].execution.business_observation
                and all(run.normalized_digests == self.normalized_digests == run.recomputed_digests()
                        and run.normalized_digest == self.normalized_digest for run in self.runs))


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

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Keep shared execution and exact state comparison for older baselines."""
        return super(CalibratedBaselineRecord, cls).from_dict({
            "execution_isolation": "shared", "dev_extension_case_ids": (),
            "nvram_volatility_policy": NvramVolatilityPolicy(), "idle_nvram_drift_samples": (),
            "idle_nvram_sample_status": "not_requested", "effective_baseline_path": None, **data,
        })

    def __post_init__(self) -> None:
        validate_sha256(self.baseline_sha256, "baseline_sha256")
        self._nested("frozen_suite", FrozenSuiteRecord)
        require_bool(self.usable, "usable")
        require_bool(self.require_persistent_nvram_check, "require_persistent_nvram_check")
        if (type(self.execution_isolation) is not str
                or self.execution_isolation not in ("shared", "partition_isolated")):
            raise ValueError("Invalid execution_isolation")
        self._strings("dev_extension_case_ids")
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
        if self.idle_nvram_sample_status == "ok" and not normalized:
            raise ValueError("Missing idle NVRAM samples")
        if self.nvram_volatility_policy.changed_keys and (not independent or self.idle_nvram_sample_status != "ok"):
            raise ValueError("NVRAM volatility requires successful independent samples")
        eligible = (set(normalized[0]) & set(normalized[1])
                    if normalized and self.idle_nvram_sample_status != "degraded" else set())
        if set(self.nvram_volatility_policy.changed_keys) != eligible:
            raise ValueError("NVRAM policy disagrees with idle samples")
        object.__setattr__(self, "idle_nvram_drift_samples", normalized)
        for name in ("issues", "reproduced_case_ids", "baseline_normal_serial_signals"):
            self._strings(name)
        object.__setattr__(self, "valid_baselines", MappingProxyType({
            key: as_record(v, ValidCaseBaseline)
            for key, v in self.valid_baselines.items()
        }))

    def validate_extension(self) -> None:
        """Require exact agreement with the frozen inventory's Dev extension."""
        extension = self.frozen_suite.inventory.dev_extension
        if self.dev_extension_case_ids != (extension.appended_dev_case_ids if extension else ()):
            raise ValueError("Dev suffix disagrees with extension provenance")


def _markers(
    fs: MarkerObservation | None, spec: CaseSpec, obs: ProtocolObservation | None,
) -> MarkerObservation | None:
    if not spec.response_marker_substrings:
        return fs
    markers = dict(fs.markers) if fs else {}
    for needle in spec.response_marker_substrings:
        present = obs is not None and needle in obs.response_text
        markers[f"response:{needle}"] = {"present": present, "size": len(needle) if present else None}
    complete = bool(obs and _usable(obs) and (not fs or fs.complete))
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
    marker_before = check_markers(paths) if check_markers and not valid else None
    execution = execute_case_isolated(frozen, spec, session, case_timeout_seconds=case_timeout_seconds,
                                      host=host)
    if spec.post_probe_settle_seconds:
        time.sleep(spec.post_probe_settle_seconds)
    after = snapshot()
    delta = nvram_semantic_delta(before, after)
    obs = execution.business_observation if valid else execution.final_observation
    marker_after = _markers(check_markers(paths) if check_markers else None, spec, obs)
    live = _check_alive(session, offset, probe_path=liveness_probe_path, port=liveness_port,
                        liveness_readiness=liveness_readiness,
                        process_name=process_name)
    if execution.error or not obs:
        ok, reason = False, execution.error or "No exchange"
    elif spec.expected_status_codes and obs.status_code not in spec.expected_status_codes:
        ok, reason = False, "Unexpected status code"
    else:
        check = evaluate_non_vacuity if valid else _check_expectations
        ok, reason = check(execution.observations, delta, execution.expectations,
                           volatility_policy=volatility_policy)
    digests = tuple(map(normalized_observation_digest, execution.observations))
    return _CaseRun(execution, before, after, delta, live, marker_after, ok, reason, digests,
                    marker_before=marker_before)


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
) -> dict[CaseSpec, _CaseRun]:
    cases = _ordered_cases(frozen)
    if case_ids is not None:
        selected = set(case_ids)
        cases = [case for case in cases if case.case_id in selected]
        if len(cases) != len(case_ids):
            raise ValueError("Unknown or duplicate case ID")
    runs: dict[CaseSpec, _CaseRun] = runs_out if runs_out is not None else {}
    for spec in cases:
        if runs and reset_state_fn:
            reset_state_fn(session)
        runs[spec] = _run_case(
            frozen, spec, session, case_timeout_seconds, host,
            default_marker_paths=default_marker_paths, liveness_probe_path=liveness_probe_path,
            liveness_port=liveness_port, process_name=process_name, volatility_policy=volatility_policy,
        )
    return runs


def _reproduced(run: _CaseRun, vuln_class: str) -> bool:
    obs, live = run.execution.final_observation, run.liveness
    if (run.execution.error or not obs or obs.receive == "handshake_incomplete"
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
    if vuln_class == "access_control" and obs.transport in ("tcp", "udp"):
        return _usable(obs) and not _denied(obs)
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
    )
    if run.execution.error or not run.execution.final_observation:
        raise RuntimeError(run.execution.error or "No exchange during causal replay")
    return _reproduced(run, vuln_class), run.liveness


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
    return set(a.liveness.serial_crash_signals).intersection(b.liveness.serial_crash_signals) - KERNEL_SIGNALS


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
    valid = {case.case_id for case in inventory.cases if case.role in VALID_ROLES}
    if suffix and (inventory.dev_case_ids[-len(suffix):] != suffix or not valid.issuperset(suffix)
                   or any(case.holdout and case.case_id in suffix for case in inventory.cases)):
        raise ValueError("Invalid Dev extension cases")
    if set(record.valid_baselines) != valid or any(
            not ref.has_stable_evidence() for ref in record.valid_baselines.values()):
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


def _finalize_postcondition(run: _CaseRun, policy: NvramVolatilityPolicy) -> _CaseRun:
    if not run.postcondition_ok:
        return run
    ok, reason = evaluate_non_vacuity(
        run.execution.observations, run.delta, run.execution.expectations, volatility_policy=policy)
    return replace(run, postcondition_ok=ok, reason=reason)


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
    resource = factory()
    if isinstance(resource, AbstractContextManager):
        with resource as current:
            yield current
        return
    try:
        yield resource
    finally:
        if callable(close := getattr(resource, "close", None)):
            close()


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
    for attempt in range(2):
        batch: dict[CaseSpec, _CaseRun] = {}
        for index, ids in enumerate(groups):
            with _calibration_session(session, session_factory) as current:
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
                batch.update(_run_suite(
                    frozen, current, reset_state_fn, case_timeout_seconds, host,
                    default_marker_paths=default_marker_paths, liveness_probe_path=liveness_probe_path,
                    liveness_port=liveness_port, process_name=process_name, volatility_policy=policy,
                    liveness_readiness=liveness_readiness, case_ids=ids,
                ))
        passes.append(batch)
    if original is None and status == "ok":
        policy = NvramVolatilityPolicy(tuple(sorted(set(samples[0]).intersection(samples[1]))))

    first, second = passes
    issues: list[str] = []
    valid: dict[str, ValidCaseBaseline] = {}
    reproduced: list[str] = []
    for spec, a in first.items():
        b = second[spec]
        key = spec.case_id
        runs = (a, b)
        if spec.role not in VALID_ROLES:
            marker_names: set[str] = set()
            if vuln_class in ("command_injection", "unrestricted_command"):
                marker_names = {os.path.basename(p) for p in (*spec.marker_paths, *default_marker_paths)}
                marker_names.discard("")
            for run in runs:
                if run.execution.error or not run.execution.observations:
                    issues.append(f"{key}: {run.execution.error or 'no exchange'}")
                elif _asserts_marker_presence(run, marker_names):
                    issues.append(
                        f"{key}: invalid-case expectation asserts exploit marker presence on baseline; "
                        "expectations in invalid cases are enforced post-repair")
            if all(_reproduced(run, vuln_class) for run in runs):
                reproduced.append(key)
            continue
        failures: list[str] = []
        if policy.changed_keys and original is None:
            a, b = (_finalize_postcondition(run, policy) for run in runs)
            runs = (a, b)
        recurrent = tuple(sorted(_case_signals(a, b)))
        for run in runs:
            if not run.postcondition_ok:
                failures.append(run.reason)
            health = apply_baseline_liveness(
                run.liveness, vuln_class=vuln_class, baseline_normal_signals=recurrent)
            if (not health.available or not health.probe_healthy() or health.process_alive is False
                    or not health.service_alive_after or health.serial_crash_signals):
                failures.append("Service unhealthy")
        if a.normalized_digests != b.normalized_digests:
            failures.append("Unstable normalized response")
        if a.execution.expectations != b.execution.expectations:
            failures.append("Unstable expectations")
        if require_persistent_nvram_check:
            _, reasons = nvram_deltas_match(
                effective_nvram_delta(a.delta, policy), effective_nvram_delta(b.delta, policy),
                ignored_keys=spec.ignored_nvram_keys, changed_only=True)
            failures.extend(reasons)
        if a.execution.business_observation is None or b.execution.business_observation is None:
            failures.append("Missing valid observation")
        issues.extend(f"{key}: {reason}" for reason in failures)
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
        idle_nvram_sample_status=status, effective_baseline_path=str(path))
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
    runs: dict[CaseSpec, _CaseRun] = {}
    completed = False
    try:
        _run_suite(
            baseline.frozen_suite, session, reset_state_fn, case_timeout_seconds, host,
            default_marker_paths=default_marker_paths, liveness_probe_path=liveness_probe_path,
            liveness_port=liveness_port, process_name=process_name, case_ids=case_ids,
            volatility_policy=baseline.nvram_volatility_policy, runs_out=runs,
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
    dev = set(frozen.inventory.dev_case_ids)
    appended = set(baseline.dev_extension_case_ids)
    original = dev - appended
    holdout = tuple(frozen.inventory.holdout_case_ids)
    signals_by_id: dict[str, tuple[str, ...]] = {}
    signals_by_id.update(dict.fromkeys(original, partition_signals(baseline, original)))
    signals_by_id.update(dict.fromkeys(appended, partition_signals(baseline, appended)))
    signals_by_id.update(dict.fromkeys(holdout, partition_signals(baseline, original | set(holdout))))
    for spec, run in runs.items():
        key, execution = spec.case_id, run.execution
        signals = signals_by_id[key]
        if signals:
            run = replace(run, liveness=apply_baseline_liveness(
                run.liveness, vuln_class=baseline.vuln_class, baseline_normal_signals=signals,
            ))
        details[key] = run.to_dict()
        obs = execution.business_observation if spec.role in VALID_ROLES else execution.final_observation
        worker_failed = bool(execution.error)
        if obs is None:
            if service_alive(run.liveness) and not (run.marker and run.marker.any_present):
                continue
            http = HttpObservation("", "", 80, None, 0, "", {}, "worker_error", False, execution.timed_out, 0, "http")
            worker_failed = True
        else:
            http = obs.to_http_observation()
        if spec.role in VALID_ROLES:
            base = baseline.valid_baselines[key]
            if not base.stable or base.observation is None:
                raise ValueError(f"Uncalibrated case {key}")
            normal.append(NormalTrialRecord(
                key, base.observation.to_http_observation(), http, run.liveness, worker_failed=worker_failed,
                nvram_before=run.nvram_before if persistent else None,
                nvram_after=run.nvram_after if persistent else None,
                baseline_nvram_before=base.nvram_before if persistent else None,
                baseline_nvram_after=base.nvram_after if persistent else None,
                baseline_postcondition_ok=base.postcondition_ok,
                candidate_postcondition_ok=(not worker_failed and run.postcondition_ok
                                            and base._matches_expectations(execution)),
                normalized_baseline_digest=base.normalized_digest,
                normalized_candidate_digest=run.normalized_digest,
                baseline_step_digests=base.normalized_digests,
                candidate_step_digests=run.normalized_digests,
                expected_status_codes=spec.expected_status_codes, length_tolerance=spec.length_tolerance,
                ignored_nvram_keys=spec.ignored_nvram_keys))
        else:
            denied = (spec.expected_policy_denied or baseline.vuln_class == "access_control"
                      or any(e.kind == "policy_denied" for e in execution.expectations))
            policy = _denied(obs) if denied and obs is not None else None
            if worker_failed or not run.postcondition_ok:
                policy = False
            safety.append(SafetyTrialRecord(
                key, spec.site_vaddr, http, run.marker, run.liveness,
                run.nvram_before, run.nvram_after, spec.expect_rejected_cleanly,
                expected_tier2_literal_accepted=spec.expected_tier2_literal_accepted,
                expected_policy_denied=denied, policy_satisfied=policy, worker_failed=worker_failed))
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
    reproduced = _reproduced(run, baseline.vuln_class)
    if not candidate:
        return reproduced, control_ok
    safe = evaluate_check1_safety_and_state(
        replace(inventory, safety_case_ids=(fault,)), safety, vuln_class=baseline.vuln_class,
    )
    return not reproduced and safe.passed, control_ok
