"""Validate and replay the case worker's declarative response assertions."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Self

from .runtime_observations import ProtocolObservation, raw_reply, validate_send_metadata

from .verification_records import VerificationRecord

if TYPE_CHECKING:
    from .ep_suite import CaseSpec


@dataclass(frozen=True, slots=True)
class Expectation(VerificationRecord):
    """One validated postcondition received over the case pipe."""

    kind: str
    value: str | tuple[int, ...] | None = None
    observation_index: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Read legacy response assertions, preserving unbound policy assertions for rejection."""
        return super(Expectation, cls).from_dict({"observation_index": None, **data})

    def _index(self, count: int) -> int:
        index = self.observation_index
        if self.kind == "policy_denied" and (index is None or not 0 <= index < count):
            raise ValueError("Unbound policy expectation")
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


LOGOUT = re.compile(r"/logout(?:\.[a-z0-9]+)?(?:$|\?)", re.I)


def primary_index(
    count: int, expectations: Sequence[Expectation], observations: Sequence[ProtocolObservation] | None = None,
) -> int:
    """Select the last business assertion before falling back to status or cleanup."""
    status = cleanup = None
    for item in reversed(expectations):
        if item.kind == "policy_denied" and item.observation_index not in range(count):
            continue  # Report this via the policy selector, even for a partial trace.
        index = item._index(count)
        if observations and LOGOUT.search(observations[index].target):
            if cleanup is None:
                cleanup = index
        elif item.kind == "status_in" or (
                item.kind == "body_regex" and observations and not observations[index].response_text):
            if status is None:
                status = index
        else:
            return index
    if status is not None:
        return status
    return cleanup if cleanup is not None else count - 1


def policy_observation_indices(
    spec: CaseSpec | None, observations: Sequence[ProtocolObservation], expectations: Sequence[Expectation],
) -> tuple[tuple[int, ...], str]:
    """Choose protected exchanges independently of response-oriented assertions."""
    selected = spec.policy_observation_index if spec is not None else None
    if selected is not None and not 0 <= selected < len(observations):
        return (), "policy_observation_index is outside the observed exchange range"
    try:
        explicit = {item._index(len(observations)) for item in expectations if item.kind == "policy_denied"}
    except ValueError:
        return (), "expect_policy_denied requires a preceding exchange in range"
    if explicit:
        if selected is not None and selected not in explicit:
            return (), "policy_observation_index conflicts with explicit policy_denied expectations"
        return tuple(sorted(explicit)), "explicit policy_denied expectations"
    if selected is not None:
        return (selected,), "case policy_observation_index"
    if not observations:
        return (), "no protected observation was recorded"
    eligible = tuple(index for index, obs in enumerate(observations)
                     if not (obs.transport == "tcp" and validate_send_metadata(obs) is None)
                     and not LOGOUT.search(obs.target))
    if len(observations) == 1 and eligible:
        return eligible, "single exchange"
    if len(eligible) == 1:
        return eligible, "unique non-cleanup exchange"
    return (), ("ambiguous protected exchange; call client.expect_policy_denied() immediately "
                "after the protected request or pass policy_observation_index")


def regex_matches(pattern: str, text: str) -> bool:
    """Run a suite regex in a time-limited subprocess and reject incidental empty matches."""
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


def asserted_nvram_keys(expectations: Sequence[Expectation]) -> tuple[str, ...]:
    """Select named mutations from the frozen assertions in execution order."""
    return tuple(dict.fromkeys(e.value for e in expectations
                               if e.kind == "nvram_changed" and isinstance(e.value, str)))


def assertion_text(obs: ProtocolObservation) -> str | None:
    """Exclude buffered banners and echoes only for completed raw sends."""
    if obs.transport in ("tcp", "udp") and bool(obs.has_send or obs.send_count):
        return raw_reply(obs.to_http_observation())
    return obs.response_text


def body_matches(item: Expectation, text: str | None) -> bool:
    """Evaluate a body assertion on the supplied response or post-send bytes."""
    if text is None or not isinstance(item.value, str):
        return False
    if item.kind == "body_contains":
        return item.value in text
    return item.kind == "body_regex" and regex_matches(item.value, text)


def protected_assertions(expectations: Sequence[Expectation], indices: Sequence[int]) -> tuple[tuple[Expectation, ...], ...]:
    """Bind raw denial assertions only to the selected exchanges that executed them."""
    return tuple(tuple(e for e in expectations if e.observation_index == i
                       and e.kind in ("body_contains", "body_regex")) for i in indices)


def admissible_denial_assertion(item: Expectation) -> bool:
    """Allow literal denial text and compilable non-vacuous body patterns."""
    if item.kind == "body_contains":
        return True
    if item.kind != "body_regex" or not isinstance(item.value, str) or is_vacuous_regex(item.value):
        return False
    try:
        re.compile(item.value)
    except re.error:
        return False
    return True


def has_raw_denial_assertions(
    observations: Sequence[ProtocolObservation], expectations: Sequence[Expectation], indices: Sequence[int],
    *, marker_backed: bool = False,
) -> bool:
    """Validate every raw denial assertion, allowing marker evidence to stand alone."""
    groups = protected_assertions(expectations, indices)
    return all((marker_backed or bool(group)) and all(admissible_denial_assertion(e) for e in group)
               for i, group in zip(indices, groups)
               if i < len(observations) and observations[i].transport in ("tcp", "udp"))
