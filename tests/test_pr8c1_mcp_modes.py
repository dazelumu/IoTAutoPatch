"""Check MCP mode isolation, static QA submissions and text candidate integrity."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware import iotpatch_mcp
from repair_tool.firmware.iotpatch_mcp import RepairTools, serve
from test_pr4_endpoint_coverage import call_elf

_ELF_READ = {
    "inspect_elf_overview", "list_functions", "find_xrefs", "decompile_function",
    "list_call_sites", "search_strings", "disassemble_window", "read_memory", "inspect_webroot",
}
_TEXT_READ = {"read_target_text", "inspect_webroot"}
_ROLES = dict(normal="valid_typical", edge="valid_boundary", adjacent="valid_sibling",
              observed="invalid_repro", other="invalid_variant")
_SUITE = "from repair_tool.firmware.ep_suite import case, TargetClient\n" + "".join(
    f'\n@case("{role}")\ndef {name}(client: TargetClient) -> None:\n'
    f'    client.http("GET", "/{name}")\n'
    for name, role in _ROLES.items()
)


def _rpc(server: RepairTools, method: str, **params: object) -> dict:
    request = dict(jsonrpc="2.0", id=1, method=method, params=params)
    output = BytesIO()
    serve(server, BytesIO(json.dumps(request).encode() + b"\n"), output)
    return json.loads(output.getvalue())


def _tools(server: RepairTools) -> set[str]:
    result = _rpc(server, "tools/list")["result"]
    assert "nextCursor" not in result
    listed = result["tools"]
    names = {tool["name"] for tool in listed}
    assert len(names) == len(listed) and names == set(server.active_tools())
    return names


def _submit_suite(server: RepairTools, source: str = _SUITE) -> None:
    reply = _rpc(server, "tools/call", name="submit_ep_suite",
                 arguments=dict(source=source, summary="Regression coverage"))
    digest = hashlib.sha256(source.encode()).hexdigest()
    ids = dict(dev_extension=None, dev_case_ids=["normal", "observed"], holdout_case_ids=["edge", "adjacent", "other"])
    assert reply["result"]["structuredContent"] == dict(submitted=True, valid=True,
                                                        suite_sha256=digest, **ids)
    suite = server.state / "ep_suite.py"
    assert suite.read_bytes() == source.encode()
    manifest = json.loads((server.state / "qa_submission.json").read_bytes())
    assert manifest == dict(suite_path=str(suite), suite_sha256=digest, summary="Regression coverage",
                            roles_by_case=_ROLES, inapplicable_roles={}, **ids)


def test_qa_guide() -> None:
    """Keep the independent guide complete and free of case identifiers."""
    path = Path(__file__).resolve().parents[1] / "skills" / "iot-patch-qa" / "SKILL.md"
    text = path.read_text(encoding="utf-8")
    assert all(term in text for term in (*_ROLES.values(), "submit_ep_suite",
                                         "marker_paths", "timeout", "ClientResponse"))
    assert not re.search(
        r"\b(?:CVE-\d{4}-\d+|(?:DIR|DCS|DAP)-?\d+[a-z]*|GO-?RT(?:-AC\d+)?|D-?Link|purenetworks)\b",
        text, re.IGNORECASE)


def test_default_and_mode_mismatches(tmp_path: Path) -> None:
    """Check the full ELF repair tool set and reject incompatible repair modes."""
    target, web, state = tmp_path / "target", tmp_path / "web", tmp_path / "state"
    web.mkdir()
    target.write_bytes(call_elf())
    server = RepairTools(state, target, web)
    assert _tools(server) == _ELF_READ | {
        "emit_reference_primitive", "compile_and_implant", "apply_custom_elf_patch",
        "submit_candidate",
    }
    with pytest.raises(ValueError, match="Use mode='repair' for ELF targets"):
        RepairTools(state, target, web, mode="text_repair")
    target.write_bytes(b"setting=1\n")
    with pytest.raises(ValueError, match="Use mode='text_repair' for non-ELF targets"):
        RepairTools(state, target, web)


def test_elf_qa(tmp_path: Path) -> None:
    """Reject repair calls and invalid suites, then publish without executing Python."""
    target, web = tmp_path / "target", tmp_path / "web"
    web.mkdir()
    target.write_bytes(call_elf())
    server = RepairTools(tmp_path / "state", target, web, mode="qa")
    assert _tools(server) == _ELF_READ | {"submit_ep_suite"}
    assert server.call("inspect_elf_overview", {})["sha256"] == server.digest
    for name in ("compile_and_implant", "propose_text_patch", "submit_candidate", "sandbox_smoke_test"):
        assert _rpc(server, "tools/call", name=name)["error"]["code"] == -32602
        with pytest.raises(ValueError, match="Unknown tool"):
            server.call(name, {})
    for source in ("def broken(", _SUITE.split('@case("invalid_variant")')[0],
                   _SUITE.replace('@case("invalid_repro")', '@case("invalid_repro", marker_paths=("/apply.cgi",))')):
        result = server.call("submit_ep_suite", dict(source=source, summary="Incomplete"))
        assert result["submitted"] is result["valid"] is False and result["issues"]
        assert not (server.state / "qa_submission.json").exists()
        assert not (server.state / "ep_suite.py").exists()
    _submit_suite(server, 'raise RuntimeError("must never execute")\n' + _SUITE)


@pytest.mark.parametrize(("suffix", "kind"), [(".php", "php"), (".conf", "config")])
def test_text_qa(tmp_path: Path, suffix: str, kind: str) -> None:
    """Read one-based text windows and submit a suite without loading an ELF backend."""
    target, web = tmp_path / f"target{suffix}", tmp_path / "web"
    web.mkdir()
    target.write_bytes(b"first\r\nsecond\r\nthird")
    with patch.object(iotpatch_mcp, "backend_for_target_bytes", side_effect=AssertionError):
        server = RepairTools(tmp_path / "state", target, web, mode="qa")
        assert server.backend is None
        assert _tools(server) == _TEXT_READ | {"submit_ep_suite"}
        assert server.call("read_target_text", dict(start_line=2, max_lines=1)) == dict(
            artifact_kind=kind, total_lines=3, start_line=2, end_line=2, content="2: second",
            sha256=hashlib.sha256(target.read_bytes()).hexdigest())
        for args in (dict(start_line=0), dict(start_line=4), dict(max_lines=801), dict(max_lines=0)):
            with pytest.raises(ValueError, match="Out of range"):
                server.call("read_target_text", args)
        _submit_suite(server)


def test_text_windows_and_role_exceptions(tmp_path: Path) -> None:
    """Bound default and maximum pages and preserve justified coverage exceptions."""
    web, target = tmp_path / "web", tmp_path / "settings.conf"
    web.mkdir()
    target.write_bytes(b"key=value\n" * 800 + b"x" * (1 << 20) + b"\n")
    server = RepairTools(tmp_path / "state", target, web, mode="qa")
    assert server.call("read_target_text", {})["end_line"] == 400
    assert server.call("read_target_text", {"max_lines": 800})["end_line"] == 800
    with pytest.raises(ValueError, match="window too large"):
        server.call("read_target_text", {"start_line": 801})
    exceptions = {"invalid_variant": "Only one invalid category exists"}
    source = _SUITE.split('@case("invalid_variant")')[0] + f"INAPPLICABLE_ROLES = {exceptions!r}\n"
    assert server.call("submit_ep_suite", dict(source=source, summary="Categories"))["valid"] is True
    manifest = json.loads((server.state / "qa_submission.json").read_bytes())
    assert manifest["inapplicable_roles"] == exceptions


def test_cli_qa_options(tmp_path: Path) -> None:
    """Only the controller may relax role coverage through the CLI."""
    target, web, state = tmp_path / "target.lua", tmp_path / "web", tmp_path / "state"
    web.mkdir()
    target.write_bytes(b"return 1\n")
    source = _SUITE.split('@case("invalid_variant")')[0]
    requests = [dict(jsonrpc="2.0", id=i, method="tools/call", params=dict(
        name="submit_ep_suite", arguments=dict(source=source, summary="Partial", **extra)))
        for i, extra in enumerate((dict(require_full_roles=False), {}))]
    proc = subprocess.run([sys.executable, "-m", iotpatch_mcp.__name__, "--mode", "qa", "--no-require-full-roles",
                           "--state-dir", state, "--target-binary", target, "--webroot-dir", web],
                          input="".join(json.dumps(r) + "\n" for r in requests),
                          capture_output=True, text=True, check=True, timeout=15)
    rejected, accepted = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
    assert rejected["isError"] and "Unexpected field" in rejected["content"][0]["text"]
    assert accepted["structuredContent"]["submitted"] is True


@pytest.mark.parametrize(("suffix", "kind", "original", "broken"), [
    (".sh", "shell", 'echo "old"\r\necho "other"\r\n', '"'),
    (".php", "php", '<?php echo "old"; echo "other";\n', '{'),
    (".json", "config", '{"one":"old","two":"other"}\n', ']'),
])
def test_text_repair(tmp_path: Path, suffix: str, kind: str, original: str, broken: str) -> None:
    """Gate publication on bounded edits, syntax, empty sites and unchanged candidate bytes."""
    target, web = tmp_path / f"target{suffix}", tmp_path / "web"
    web.mkdir()
    target.write_bytes(original.encode())
    server = RepairTools(tmp_path / "state", target, web, mode="text_repair")
    assert server.backend is None
    assert _tools(server) == _TEXT_READ | {"propose_text_patch", "submit_candidate"}
    assert server.call("read_target_text", {})["artifact_kind"] == kind
    for edits in ([], [dict(old="old", new="new")] * 9):
        with pytest.raises(ValueError, match="item count"):
            server.call("propose_text_patch", dict(edits=edits))
    for old, new in (("old", "old"), ('"', "'")):
        with pytest.raises(RepairError, match="no textual changes|exactly once"):
            server.call("propose_text_patch", dict(edits=[dict(old=old, new=new)]))
    failed = server.call("propose_text_patch", dict(edits=[dict(old='"old"', new=broken)]))
    assert failed["check3_passed"] is False and failed["check3_violations"]
    submit = dict(candidate_id=failed["candidate_id"], summary="Update label")
    with pytest.raises(ValueError, match="Check 3"):
        server.call("submit_candidate", submit)
    edits = [dict(old="old", new="updated", reason="Use current label")]
    result = server.call("propose_text_patch", dict(edits=edits))
    expected = original.replace("old", "updated").encode()
    digest = hashlib.sha256(expected).hexdigest()
    assert result == dict(candidate_id="cand-002", built_ok=True, check3_passed=True,
                          check3_fail_tag=None, check3_violations=[], candidate_sha256=digest,
                          size_delta_bytes=4, artifact_kind=kind, warnings=[], safety_warnings=[])
    folder = server.state / "candidates" / "cand-002"
    candidate = folder / "candidate"
    assert candidate.read_bytes() == expected and target.read_bytes() == original.encode()
    record = folder / "patch_record.json"
    assert json.loads(record.read_bytes()) == dict(artifact_kind=kind, edits=edits,
                                                  target_sha256=server.digest, candidate_sha256=digest)
    assert json.loads((folder / "check3.json").read_bytes())["passed"] is True
    submit["candidate_id"] = result["candidate_id"]
    with pytest.raises(ValueError, match="covered_sites"):
        server.call("submit_candidate", dict(submit, covered_sites=[1]))
    submission = server.state / "submission.json"
    assert not submission.exists()
    assert server.call("submit_candidate", submit)["submitted"] is True
    assert json.loads(submission.read_bytes()) == dict(
        **submit, covered_sites=[], artifact_kind=kind, candidate_path=str(candidate), candidate_sha256=digest,
        patch_record_path=str(record), c_sources_path="", rationale="")
    candidate.write_bytes(b"changed")
    with pytest.raises(ValueError, match="identity changed"):
        server.call("submit_candidate", submit)


def test_text_limit_is_advisory_only_for_v3(tmp_path):
    from repair_tool.firmware.text_edits import apply_text_edits
    from repair_tool.firmware.text_patcher import apply_text_edits as legacy_edit

    original = "".join(f"x{i}=old\n" for i in range(110))
    updated = original.replace("old", "new")
    edits = [dict(old=original, new=updated)]
    assert legacy_edit("abc", [dict(old="b", new="!")]) == "a!c"
    with pytest.raises(RepairError, match="limit 200"):
        legacy_edit(original, edits)
    result, warnings = apply_text_edits(original, edits, enforce_line_limit=False)
    assert result == updated and "220" in warnings[0]
    target, web = tmp_path / "target.conf", tmp_path / "web"
    web.mkdir()
    target.write_text(original)
    server = RepairTools(tmp_path / "state", target, web, mode="text_repair")
    result = server.call("propose_text_patch", dict(edits=edits))
    assert result["check3_passed"] and not result["check3_violations"]
    assert len(result["safety_warnings"]) == 2
    evidence = server.state / "candidates" / result["candidate_id"] / "check3.json"
    assert json.loads(evidence.read_bytes())["safety_warnings"] == result["safety_warnings"]


def _reviewer(root, before=b"x=1\n", after=b"x=2\n", summary=None):
    target, candidate, web = root / "target", root / "candidate", root / "assets"
    web.mkdir()
    target.write_bytes(before)
    candidate.write_bytes(after)
    path = None
    if summary is not None:
        path = root / "dev_summary.md"
        path.write_text(f"# Dev Verification Summary\n\n- Baseline SHA-256: {hashlib.sha256(before).hexdigest()}\n"
                        f"- Candidate SHA-256: {hashlib.sha256(after).hexdigest()}\n\n{summary}\n", encoding="utf-8")
    return RepairTools(root / "mcp_state", target, web, mode="reviewer",
                       candidate_binary=candidate, dev_summary_path=path)


_REVIEW_COMMON = {"read_artifact_bytes", "read_patch_diff", "inspect_webroot",
                  "read_dev_summary", "submit_review"}


def test_review_text_isolation(tmp_path):
    secret = "sealed-case-999"
    server = _reviewer(tmp_path, summary="## Dev Verdict\n\n- Verdict: PASS")
    summary = (tmp_path / "dev_summary.md").read_text()
    assert _tools(server) == _REVIEW_COMMON | {"read_target_text", "read_candidate_text"}
    assert server.call("read_target_text", {})["content"] == "1: x=1"
    assert server.call("read_candidate_text", {})["content"] == "1: x=2"
    assert server.call("read_candidate_text", {})["sha256"] == server.candidate_digest
    diff = server.call("read_patch_diff", {})
    assert "```diff\n--- baseline\n+++ candidate" in diff and "-x=1\n+x=2\n```" in diff
    assert f"- Candidate SHA-256: {server.candidate_digest}" in diff
    assert _rpc(server, "tools/call", name="read_patch_diff", arguments={})["result"] == {
        "content": [{"type": "text", "text": diff}], "isError": False}
    assert server.call("read_artifact_bytes", dict(offset=2, byte_length=1))["hex"] == "31"
    assert server.call("read_artifact_bytes", dict(artifact="candidate"))["hex"] == b"x=2\n".hex()
    for bad in (dict(path="../dev_summary.md"), dict(artifact="qa"), dict(byte_length=4097),
                dict(offset=-1), dict(offset=5)):
        with pytest.raises(ValueError):
            server.call("read_artifact_bytes", bad)
    (tmp_path / "dev_summary.md").write_text(secret)
    result = _rpc(server, "tools/call", name="read_dev_summary", arguments={})
    assert secret not in json.dumps(result)
    assert result["result"] == {"content": [{"type": "text", "text": summary}], "isError": False}
    for name in ("submit_candidate", "submit_ep_suite", "compile_and_implant", "propose_text_patch",
                 "apply_custom_elf_patch", "sandbox_smoke_test", "shell", "_allocate", "read_file"):
        assert _rpc(server, "tools/call", name=name, arguments={})["error"]["code"] == -32602
        with pytest.raises(ValueError, match="Unknown tool"):
            server.call(name, {})
    (server.web / "escape").symlink_to(tmp_path / "dev_summary.md")
    for path in ("../dev_summary.md", "escape", str(server.candidate)):
        with pytest.raises(RepairError):
            server.call("inspect_webroot", dict(action="read", path=path))
    assert not list(server.state.iterdir())


@pytest.mark.parametrize("decision", ["ACCEPT", "REVISE", "INCONCLUSIVE"])
def test_immutable_review_submission(tmp_path, decision):
    server = _reviewer(tmp_path)
    schema = server.active_tools()["submit_review"][1]
    assert set(schema["properties"]) == {"decision", "candidate_sha256", "feedback"}
    path = server.state / "review_submission.json"
    args = dict(decision=decision, candidate_sha256=server.candidate_digest)
    if decision != "ACCEPT":
        for feedback in ("", "   "):
            with pytest.raises(ValueError, match="Feedback"):
                server.call("submit_review", dict(args, feedback=feedback))
        args["feedback"] = "Need additional evidence."
    for override in (dict(decision="accept"), dict(candidate_sha256=server.digest),
                     dict(candidate_sha256="A"*64), dict(candidate_sha256="b"*63),
                     dict(feedback=False), dict(baseline_sha256=server.digest)):
        with pytest.raises(ValueError):
            server.call("submit_review", {**args, **override})
        assert not path.exists()
    assert server.call("submit_review", args)["submitted"]
    saved = json.loads(path.read_bytes())
    assert saved == {"feedback": "", **args, "baseline_sha256": server.digest}
    assert not path.stat().st_mode & 0o222
    with pytest.raises(ValueError, match="already submitted"):
        server.call("submit_review", dict(args, feedback="Changed"))
    assert json.loads(path.read_bytes()) == saved


@pytest.mark.parametrize("side", ["target", "candidate"])
def test_review_refuses_stale_artifact(tmp_path, side):
    server = _reviewer(tmp_path)
    assert "unavailable" in server.call("read_dev_summary", {})
    getattr(server, side).write_bytes(b"changed")
    with pytest.raises(ValueError, match="changed"):
        server.call("submit_review", dict(decision="ACCEPT", candidate_sha256=server.candidate_digest))
    assert not (server.state / "review_submission.json").exists()


def test_review_elf_windows(tmp_path):
    from test_pr4_endpoint_coverage import A

    before = call_elf()
    after = bytearray(before)
    after[0x200] ^= 1
    after[0x290:0x297] = b"patched"
    server = _reviewer(tmp_path, before, after)
    assert _tools(server) == _REVIEW_COMMON | {
        "inspect_elf_overview", "search_strings", "disassemble_window", "read_memory",
        "list_functions", "find_xrefs", "decompile_function", "list_call_sites"}
    assert not server.call("decompile_function", dict(vaddr=A))["available"]
    assert isinstance(server.call("list_call_sites", {})["sites"], list)
    assert server.call("inspect_elf_overview", {})["sha256"] == server.digest
    assert server.call("inspect_elf_overview", dict(artifact="candidate"))["sha256"] == server.candidate_digest
    assert not server.call("search_strings", dict(query="patched"))["matches"]
    assert server.call("search_strings", dict(query="patched", artifact="candidate"))["matches"]
    for side in ("baseline", "candidate"):
        window = server.call("disassemble_window", dict(start_vaddr=A, byte_length=4, artifact=side))
        assert window["disassembly"] and window["byte_length"] == 4
    with pytest.raises(ValueError):
        server.call("inspect_elf_overview", dict(artifact="other"))
    result = server.call("read_patch_diff", {})
    assert "## ELF byte edits" in result
    assert re.findall(r"### Offset (0x[0-9a-f]+)", result) == ["0x200", "0x290"]
    for label, data in (("Baseline", before), ("Candidate", after)):
        assert f"**{label}** `{data[0x200:0x201].hex()}`\n```asm\n" in result
    assert result.count("```asm\n") >= 2


def test_review_cli_pins_controller_inputs(tmp_path):
    server = _reviewer(tmp_path, summary="## Dev Verdict\n\n- Dev trials: 5")
    args = [sys.executable, "-m", iotpatch_mcp.__name__, "--mode", "reviewer",
            "--state-dir", server.state, "--target-binary", server.target, "--webroot-dir", server.web,
            "--candidate-binary", server.candidate, "--dev-summary-path", tmp_path / "dev_summary.md"]
    requests = [dict(jsonrpc="2.0", id=i, method="tools/call", params=dict(name=name, arguments={}))
                for i, name in enumerate(["read_dev_summary", "read_candidate_text", "submit_candidate"])]
    proc = subprocess.run(args, input="".join(json.dumps(r) + "\n" for r in requests),
                          text=True, capture_output=True, check=True, timeout=15)
    dev, candidate, denied = map(json.loads, proc.stdout.splitlines())
    assert dev["result"] == {"content": [{"type": "text", "text": server.read_dev_summary()}], "isError": False}
    assert json.loads(candidate["result"]["content"][0]["text"]) == candidate["result"]["structuredContent"]
    assert candidate["result"]["structuredContent"]["sha256"] == server.candidate_digest
    assert denied["error"]["code"] == -32602 and "private" not in proc.stdout
    with pytest.raises(ValueError, match="pinned candidate"):
        RepairTools(server.state, server.target, server.web, mode="reviewer")


@pytest.mark.parametrize("bad", ["baseline", "candidate", "unbound", "duplicate", "oversize", "invalid_utf8"])
def test_review_summary_rejects_invalid_evidence(tmp_path, bad):
    server = _reviewer(tmp_path, summary="## Dev Verdict")
    path = tmp_path / "dev_summary.md"
    data = path.read_bytes()
    if bad == "oversize":
        data += "试".encode() * 44000
    elif bad == "unbound":
        data = b'{"dev_total": 5}'
    elif bad == "duplicate":
        data += b"- Candidate SHA-256: " + b"0" * 64 + b"\n"
    elif bad == "invalid_utf8":
        data += b"\xff"
    else:
        digest = server.digest if bad == "baseline" else server.candidate_digest
        data = data.replace(digest.encode(), b"0" * 64)
    path.write_bytes(data)
    with pytest.raises(ValueError):
        RepairTools(server.state, server.target, server.web, mode="reviewer",
                    candidate_binary=server.candidate, dev_summary_path=path)
