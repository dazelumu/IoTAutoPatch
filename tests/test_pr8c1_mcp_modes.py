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
    "list_call_sites", "search_strings", "disassemble_window", "inspect_webroot",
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
        "sandbox_smoke_test", "submit_candidate",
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
    for source in ("def broken(", _SUITE.split('@case("invalid_variant")')[0]):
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
    """Pass the mode through stdio and require a real boolean to relax coverage."""
    target, web, state = tmp_path / "target.lua", tmp_path / "web", tmp_path / "state"
    web.mkdir()
    target.write_bytes(b"return 1\n")
    source = _SUITE.split('@case("invalid_variant")')[0]
    requests = [dict(jsonrpc="2.0", id=i, method="tools/call", params=dict(
        name="submit_ep_suite", arguments=dict(source=source, summary="Partial", require_full_roles=flag)))
        for i, flag in enumerate((0, False))]
    proc = subprocess.run([sys.executable, "-m", iotpatch_mcp.__name__, "--mode", "qa",
                           "--state-dir", state, "--target-binary", target, "--webroot-dir", web],
                          input="".join(json.dumps(r) + "\n" for r in requests),
                          capture_output=True, text=True, check=True, timeout=15)
    rejected, accepted = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
    assert rejected["isError"] and "boolean" in rejected["content"][0]["text"]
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
    assert _tools(server) == _TEXT_READ | {"propose_text_patch", "sandbox_smoke_test", "submit_candidate"}
    assert server.call("read_target_text", {})["artifact_kind"] == kind
    for edits in ([], [dict(old="old", new="new")] * 9):
        with pytest.raises(ValueError, match="item count"):
            server.call("propose_text_patch", dict(edits=edits))
    for old, new in (("old", "old"), ('"', "'")):
        with pytest.raises(RepairError, match="no textual changes|exactly once"):
            server.call("propose_text_patch", dict(edits=[dict(old=old, new=new)]))
    failed = server.call("propose_text_patch", dict(edits=[dict(old='"old"', new=broken)]))
    assert failed["check3_passed"] is False and failed["check3_violations"]
    submit = dict(candidate_id=failed["candidate_id"], covered_sites=[], summary="Update label")
    with pytest.raises(ValueError, match="Check 3"):
        server.call("submit_candidate", submit)
    edits = [dict(old="old", new="updated", reason="Use current label")]
    result = server.call("propose_text_patch", dict(edits=edits))
    expected = original.replace("old", "updated").encode()
    digest = hashlib.sha256(expected).hexdigest()
    assert result == dict(candidate_id="cand-002", built_ok=True, check3_passed=True,
                          check3_fail_tag=None, check3_violations=[], candidate_sha256=digest,
                          size_delta_bytes=4, artifact_kind=kind, warnings=[])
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
        **submit, artifact_kind=kind, candidate_path=str(candidate), candidate_sha256=digest,
        patch_record_path=str(record), c_sources_path="", rationale="")
    candidate.write_bytes(b"changed")
    with pytest.raises(ValueError, match="identity changed"):
        server.call("submit_candidate", submit)
