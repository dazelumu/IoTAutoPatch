"""Exercise protocol evidence, multi-artifact preservation and deterministic decisions."""
from __future__ import annotations

import hashlib
import json
import shutil
import socket
import subprocess
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from unittest.mock import patch

import pytest

from repair_tool.firmware.local_preservation import (
    ArtifactKind, detect_artifact_kind, verify_artifact_preservation, verify_text_preservation,
)
from repair_tool.firmware.runtime_observations import (
    HttpObservation, MarkerObservation, NvramEntry, NvramSemanticDelta, NvramSnapshot,
    ProtocolObservation, ServiceLivenessObservation, Transport, nvram_deltas_match,
    nvram_semantic_delta,
)
from repair_tool.firmware.runtimes.firmae_transport import (
    deliver_protocol_in_netns, deliver_tcp_in_netns,
)
from repair_tool.firmware.v3_verifier import (
    CheckResult, ExpectedTestInventory, NormalTrialRecord, SafetyTrialRecord,
    evaluate_check1_safety_and_state, evaluate_check2_functional_equivalence,
)
from test_pr5_verifier_and_rq3 import build
from test_pr_a_firmae_live import NS, local_worker as local_worker

_Worker = Callable[..., AbstractContextManager[socket.socket]]
_HTTP = HttpObservation("GET", "/", 80, 200, 2, "ok", {}, "complete", True, False, 1.0, "http")
_ALIVE = ServiceLivenessObservation(True, True, True, (), True)
_EMPTY = NvramSnapshot(True, True, "ext4", "persistent_disk", False, {}, {})
_A = NvramEntry(2, "sha256", "a" * 64)
_B = NvramEntry(2, "sha256", "b" * 64)
_BEFORE = replace(_EMPTY, keys={"x": _A, "old": _A}, override_keys={"y": _B, "z": _A})
_AFTER = replace(_EMPTY, keys={"x": _B, "new": _A}, override_keys={"y": _A, "new": _B})
_MISSING = replace(_EMPTY, available=False, complete=False)
_INVENTORY = ExpectedTestInventory(("s",), ("n",), "business", True)
_SAFETY = SafetyTrialRecord("s", None, _HTTP, None, _ALIVE, _EMPTY, _EMPTY, True)
_NORMAL = NormalTrialRecord("n", _HTTP, _HTTP, _ALIVE)


@pytest.mark.parametrize("scheme", ["http", "https", "udp", "tcp"])
def test_protocol_conversion(scheme: Transport) -> None:
    """Preserve legacy metadata, original binary data and detached JSON."""
    raw = b"\x00\xff"
    status = None if scheme in ("udp", "tcp") else 200
    legacy = replace(_HTTP, protocol=scheme, http_status=status, headers={"a": "b"},
                     body_text=raw.decode(errors="replace"))
    obs = ProtocolObservation.from_http_observation(legacy, raw_bytes=raw)
    assert obs.raw_bytes() == raw and obs.to_http_observation() == legacy
    assert isinstance(obs.headers, MappingProxyType)
    assert ProtocolObservation.from_dict(json.loads(json.dumps(obs.to_dict()))) == obs
    assert ProtocolObservation.from_http_observation(_HTTP).raw_bytes() == b"ok"
    with pytest.raises(ValueError):
        replace(obs, response_bytes_b64=obs.response_bytes_b64 + "!")
    with pytest.raises(ValueError):
        replace(obs, response_bytes_len=3)


@pytest.mark.parametrize("scheme", ["http", "udp", "tcp"])
def test_binary_worker(local_worker: _Worker, scheme: Transport) -> None:
    """Exercise the real isolated Python worker over local paired descriptors."""
    reply = b"\x00\xff\x80"
    with local_worker(udp=scheme == "udp") as peer:
        prefix = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n" if scheme == "http" else b""
        peer.sendall(prefix + reply)
        obs = deliver_protocol_in_netns(NS, "192.0.2.1", scheme=scheme, port=80,
                                         method="POST", path="/", body=b"request")
        assert peer.recv(4096).endswith(b"request")
    assert obs.transport == scheme and obs.raw_bytes() == reply
    assert obs.response_text == reply.decode(errors="replace")


def test_tcp_legacy_view(local_worker: _Worker) -> None:
    """Surface empty TCP closes separately from nonempty replies."""
    for data in (b"ok", b""):
        with local_worker() as peer:
            peer.sendall(data)
            peer.shutdown(socket.SHUT_WR)
            obs = deliver_tcp_in_netns(NS, "192.0.2.1", 80, b"request")
            assert peer.recv(4096) == b"request"
        assert obs.protocol == "tcp" and obs.http_status is None
        assert obs.transport_ok == bool(data) and obs.body_bytes == len(data)


def test_delta_namespaces_and_roundtrip() -> None:
    """Keep exact metadata, including override mutations and removals."""
    delta = nvram_semantic_delta(_BEFORE, _AFTER)
    assert delta.has_changes and delta.comparable
    assert delta.added == {"new": _A} and delta.override_added == {"new": _B}
    assert delta.changed == {"x": _B} and delta.override_changed == {"y": _A}
    assert delta.removed == ("old",) and delta.override_removed == ("z",)
    assert isinstance(delta.changed, MappingProxyType)
    copy = NvramSemanticDelta.from_dict(json.loads(json.dumps(delta.to_dict())))
    assert nvram_deltas_match(delta, copy) == (True, ())
    incomplete = nvram_semantic_delta(_MISSING, _AFTER)
    ok, reasons = nvram_deltas_match(delta, incomplete)
    assert not ok and "incomparable" in reasons[0]


@pytest.mark.parametrize("entry", [_A, replace(_B, size=10), NvramEntry(2, "md5", "b" * 32)])
def test_delta_value_and_key_discrepancies(entry: NvramEntry) -> None:
    """Report every missing, additional and unequal mutation in stable order."""
    base = nvram_semantic_delta(_BEFORE, _AFTER)
    after = replace(_AFTER, keys={"x": _B, "extra": _A}, override_keys={"y": _A, "new": entry})
    candidate = nvram_semantic_delta(_BEFORE, after)
    ok, reasons = nvram_deltas_match(base, candidate)
    assert not ok and len(reasons) == 3
    assert "missing" in reasons[0] and "unexpected" in reasons[1]
    assert "override_added" in reasons[2] and "mismatch" in reasons[2]
    assert nvram_deltas_match(base, candidate, ignored_keys=("extra", "new")) == (True, ())


@pytest.mark.parametrize(("name", "content", "kind"), [
    ("app.php", b"\x7fELF", "elf"), ("init", b"#!/bin/sh\n", "shell"),
    ("app.service", b"#!/usr/bin/env lua\n", "lua"), ("init", b"#!/bin/php", "php"),
    ("app.service", b"[Unit]", "config"), ("app.yaml", b"x: 1", "config"),
])
def test_detection(name: str, content: bytes, kind: ArtifactKind) -> None:
    """Detect magic before names and honor interpreters for extensionless scripts."""
    assert detect_artifact_kind(Path(name), content) == kind


def test_elf_dispatch(tmp_path: Path) -> None:
    """Reuse native checks, including their binding to the patch record."""
    manifest, args = build(tmp_path)
    baseline, candidate = args["baseline_binary"], args["candidate_binary"]
    assert verify_artifact_preservation(
        baseline_file=baseline, candidate_file=candidate, patch_record=args["patch_record"],
        manifest=manifest, c_sources_by_site=args["c_sources_by_site"],
    ).passed
    assert verify_artifact_preservation(
        baseline_file=baseline, candidate_file=candidate,
    ).fail_tag == "FAIL_LOCAL_EQUIV"


@pytest.mark.parametrize(("suffix", "kind", "text"), [
    ("php", "php", "<?php echo 1; ?>"), ("sh", "shell", "#!/bin/sh\necho 1"),
    ("lua", "lua", "print(1)"), ("json", "config", '{"x":1}'),
    ("ini", "config", "[section]\nx=1"), ("conf", "config", "x=1"),
    ("cfg", "config", "x=1"),
])
def test_text_dispatch(tmp_path: Path, suffix: str, kind: ArtifactKind, text: str) -> None:
    """Bind successful checks to exact bytes even when the candidate has no suffix."""
    original, patched = tmp_path / f"file.{suffix}", tmp_path / "candidate"
    original.write_bytes(text.encode())
    patched.write_bytes(text.replace("1", "2").encode())
    result = verify_artifact_preservation(baseline_file=original, candidate_file=patched)
    if kind == "lua" and not shutil.which("luac"):
        assert not result.passed and "unavailable" in result.violations[0]
        assert not result.per_site[0]["syntax_checked"]
        return
    assert result.passed and result.baseline_sha256 == hashlib.sha256(original.read_bytes()).hexdigest()
    assert result.candidate_sha256 == hashlib.sha256(patched.read_bytes()).hexdigest()
    assert result.per_site == ({"artifact_kind": kind, "changed_lines": 2,
                                **({"safety_warnings": ()} if kind in ("php", "shell") else {}),
                                "syntax_checked": kind != "lua" or bool(shutil.which("luac")),
                                "passed": True},)


@pytest.mark.parametrize(("suffix", "body"), [
    ("sh", b"if then"), ("php", b"<?php if (true) {"), ("json", b"{"),
    ("ini", b"not-an-assignment"), ("cfg", b"# only a comment"),
    ("conf", b"x=1"), ("conf", b""), ("conf", b"x=2\x00"),
])
def test_text_rejection(tmp_path: Path, suffix: str, body: bytes) -> None:
    """Reject malformed syntax, no-ops, truncation and NULs."""
    original, patched = tmp_path / f"file.{suffix}", tmp_path / "candidate"
    original.write_bytes(b"x=1")
    patched.write_bytes(body)
    result = verify_text_preservation(baseline_file=original, candidate_file=patched)
    assert result.fail_tag == "FAIL_LOCAL_EQUIV" and not result.per_site[0]["passed"]


@pytest.mark.parametrize(("suffix", "program", "flag"), [("php", "php", "-l"), ("lua", "luac", "-p")])
def test_optional_syntax_tools(tmp_path: Path, suffix: str, program: str, flag: str) -> None:
    """Check CLI arguments and fallback behavior independently of installed tools."""
    original, patched = tmp_path / f"file.{suffix}", tmp_path / "candidate"
    original.write_text("original")
    patched.write_text("<?php echo 1;" if suffix == "php" else "print(1)")
    with patch.object(shutil, "which", return_value=program), patch.object(subprocess, "run") as run:
        run.return_value.returncode = 1
        result = verify_text_preservation(baseline_file=original, candidate_file=patched)
        assert result.fail_tag == "FAIL_LOCAL_EQUIV"
        options = ["-d", "short_open_tag=1"] if suffix == "php" else []
        assert run.call_args.args[0] == [program, *options, flag, str(patched)]
    with patch.object(shutil, "which", return_value=None):
        result = verify_text_preservation(baseline_file=original, candidate_file=patched)
        assert result.passed == result.per_site[0]["syntax_checked"] == (suffix == "php")
        if suffix == "php":
            patched.write_text("<?php }{")
            assert not verify_text_preservation(baseline_file=original, candidate_file=patched).passed


def test_diff_limits_and_callback(tmp_path: Path) -> None:
    """Count both diff sides and distinguish 80% replacement from over 80%."""
    original, patched = tmp_path / "file.lua", tmp_path / "candidate"
    lines = [f"x={n}\n" for n in range(25)]
    original.write_text("".join(lines))
    patched.write_text("".join(lines[:5]))
    result = verify_text_preservation(baseline_file=original, candidate_file=patched,
                                      max_changed_lines=19, syntax_checker=lambda *_: (True, ""))
    assert result.passed and len(result.safety_warnings) == 1
    assert "limit 19" in result.safety_warnings[0]

    def check(kind: str, path: Path) -> tuple[bool, str]:
        assert kind == "lua" and path == patched
        return False, "invalid syntax"

    result = verify_artifact_preservation(baseline_file=original, candidate_file=patched,
                                          max_changed_lines=20, syntax_checker=check)
    assert "invalid syntax" in result.violations[0]
    patched.write_text("".join(lines[:4]))
    result = verify_text_preservation(baseline_file=original, candidate_file=patched,
                                      syntax_checker=lambda *_: (True, ""))
    assert result.passed and "80%" in result.safety_warnings[0] and result.per_site[0]["syntax_checked"]


def _safety(trial: SafetyTrialRecord, kind: str = "access_control") -> CheckResult:
    return evaluate_check1_safety_and_state(_INVENTORY, [trial], vuln_class=kind)


def _normal(trial: NormalTrialRecord) -> CheckResult:
    return evaluate_check2_functional_equivalence(_INVENTORY, [trial])


def test_policy_and_denial() -> None:
    """Require independent denial evidence even when a supplied policy flag claims success."""
    trial = replace(_SAFETY, expected_policy_denied=True)
    assert _safety(trial).fail_tag == "FAIL_SAFETY"
    assert _safety(replace(trial, policy_satisfied=True)).fail_tag == "FAIL_SAFETY"
    for status in (400, 401, 403, 404, 405, 301, 302, 303, 307, 308):
        assert _safety(replace(trial, http=replace(_HTTP, http_status=status))).passed == (status in (401, 403))
    closed = replace(_HTTP, http_status=None, receive="eof_empty", body_bytes=0,
                     body_text="", transport_ok=False)
    assert _safety(replace(trial, http=closed)).fail_tag == "FAIL_SAFETY"
    for event in ("timeout", "connect_error", "reset"):
        assert _safety(replace(trial, http=replace(closed, receive=event))).fail_tag == "FAIL_SAFETY"
    for kind in ("unrestricted_command", "access_control", "command_injection", "buffer_overflow"):
        result = _safety(replace(trial, policy_satisfied=False), kind)
        assert result.fail_tag == "FAIL_SAFETY"
        if kind == "command_injection":
            assert "FAIL_INFRA" in result.details["fail_tags"]


def test_unrestricted_command_marker() -> None:
    """Enforce optional marker evidence whenever a channel is supplied."""
    kind = "unrestricted_command"
    assert _safety(_SAFETY, kind).passed
    good = MarkerObservation(True, True, False, {})
    present = MarkerObservation(True, True, True, {"/flag": {"present": True, "size": 1}})
    assert _safety(replace(_SAFETY, marker=good), kind).passed
    assert _safety(replace(_SAFETY, marker=present), kind).fail_tag == "FAIL_SAFETY"
    for bad in (replace(good, complete=False), MarkerObservation(False, False, False, {})):
        assert _safety(replace(_SAFETY, marker=bad), kind).fail_tag == "FAIL_INFRA"


@pytest.mark.parametrize("scheme", ["udp", "tcp"])
def test_non_http_functional_equivalence(scheme: str) -> None:
    """Compare successful raw replies independently of HTTP status codes."""
    base = replace(_HTTP, protocol=scheme, http_status=None, body_bytes=100)
    trial = replace(_NORMAL, baseline_http=base, patched_http=base, expected_status_codes=(200,))
    assert _normal(trial).passed
    for bad in (replace(base, body_bytes=0), replace(base, timed_out=True),
                replace(base, transport_ok=False)):
        assert _normal(replace(trial, baseline_http=bad)).fail_tag == "FAIL_INFRA"
        assert _normal(replace(trial, patched_http=bad)).fail_tag == "FAIL_FUNCTIONAL"
    assert _normal(replace(trial, patched_http=replace(base, body_bytes=116))).passed
    assert _normal(replace(trial, patched_http=replace(base, body_bytes=117))).fail_tag == "FAIL_FUNCTIONAL"
    assert _normal(replace(trial, normalized_baseline_digest="a",
                           normalized_candidate_digest="b")).fail_tag == "FAIL_FUNCTIONAL"


def test_normal_postconditions_and_state() -> None:
    """Require positive business execution and equivalent per-case state changes."""
    trial = replace(_NORMAL, baseline_nvram_before=_BEFORE, baseline_nvram_after=_AFTER,
                    nvram_before=_BEFORE, nvram_after=_AFTER, baseline_postcondition_ok=True,
                    candidate_postcondition_ok=True, normalized_baseline_digest="a",
                    normalized_candidate_digest="a")
    assert _normal(trial).passed
    assert _normal(replace(trial, baseline_postcondition_ok=False)).fail_tag == "FAIL_EVIDENCE"
    assert _normal(replace(trial, candidate_postcondition_ok=False)).fail_tag == "FAIL_FUNCTIONAL"
    assert _normal(replace(trial, normalized_candidate_digest="b")).fail_tag == "FAIL_FUNCTIONAL"
    for missing in (None, _MISSING):
        assert _normal(replace(trial, baseline_nvram_after=missing)).fail_tag == "FAIL_INFRA"
        assert _normal(replace(trial, nvram_before=missing)).fail_tag == "FAIL_INFRA"
    after = replace(_AFTER, keys={**_AFTER.keys, "x": replace(_B, digest="c" * 64)})
    changed = replace(trial, nvram_after=after)
    result = _normal(changed)
    assert result.fail_tag == "FAIL_FUNCTIONAL" and "digest" in result.reasons[0]
    assert _normal(replace(changed, ignored_nvram_keys=("x",))).passed
    assert NormalTrialRecord.from_dict(json.loads(json.dumps(trial.to_dict()))) == trial


def test_legacy_json_and_validation() -> None:
    """Default only newly introduced fields and reject non-boolean evidence."""
    for obj, new_fields in (
        (_SAFETY, ("expected_policy_denied", "policy_satisfied")),
        (_NORMAL, ("baseline_nvram_before", "baseline_nvram_after", "baseline_postcondition_ok",
                   "candidate_postcondition_ok", "normalized_baseline_digest",
                   "normalized_candidate_digest", "ignored_nvram_keys")),
    ):
        legacy = {k: v for k, v in obj.to_dict().items() if k not in new_fields}
        assert type(obj).from_dict(legacy) == obj
        with pytest.raises(ValueError):
            type(obj).from_dict({**legacy, "unknown": True})
    with pytest.raises(TypeError):
        SafetyTrialRecord.from_dict({**_SAFETY.to_dict(), "policy_satisfied": "false"})
    with pytest.raises(TypeError):
        NormalTrialRecord.from_dict({**_NORMAL.to_dict(), "baseline_postcondition_ok": 0})


def test_text_record_binding(tmp_path):
    original, patched = tmp_path / "settings.conf", tmp_path / "candidate"
    original.write_bytes(b"x=1\n")
    patched.write_bytes(b"x=2\n")
    record = dict(target_sha256=hashlib.sha256(original.read_bytes()).hexdigest(),
                  candidate_sha256=hashlib.sha256(patched.read_bytes()).hexdigest(),
                  edits=[dict(old="1", new="2")], artifact_kind="config")
    args = dict(baseline_file=original, candidate_file=patched)
    assert verify_artifact_preservation(**args, patch_record=record).passed
    for change in (dict(target_sha256="0"*64), dict(candidate_sha256="0"*64),
                   dict(edits=[dict(old="1", new="3")]), dict(artifact_kind="shell")):
        result = verify_artifact_preservation(**args, patch_record=record | change)
        assert not result.passed and result.fail_tag == "FAIL_LOCAL_EQUIV"
