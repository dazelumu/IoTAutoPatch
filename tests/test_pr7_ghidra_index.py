"""Exercise optional read-only Ghidra navigation without depending on a local installation."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware import cli_patch_pipeline as pipeline
from repair_tool.firmware import ghidra_index as ghidra
from repair_tool.firmware.ghidra_index import GhidraIndex, ensure_ghidra_index, find_analyze_headless
from repair_tool.firmware.iotpatch_mcp import RepairTools
from repair_tool.storage import sha
from scripts.package import collect_files
from test_pr4_endpoint_coverage import call_elf
from test_pr6_cli_pipeline import baseline_case
from test_pr6_mcp_and_rq_metrics import _call

CODE = "int read_item(void) { /* café */ return 1; }\n"


def _manifest(digest):
    def function(entry, name, saved):
        return dict(entry=entry, entry_hex=hex(entry), end=entry+32, end_hex=hex(entry+32),
                    size=32, name=name, has_decompiled=saved, is_thunk=False, callers=[], callees=[])

    def reference(address):
        return {"from": address, "from_hex": hex(address), "type": "DATA",
                "func_entry": 256, "func_entry_hex": "0x100", "func_name": "read_item"}

    return dict(schema="ghidra-index-v1", binary_sha256=digest, language_id="test", program_name="test",
                functions=[function(512, "other", False), function(256, "read_item", True)],
                strings=[dict(vaddr=768, vaddr_hex="0x300", length=5, value="item")],
                xrefs={"0x300": [reference(260), reference(264)], "0x301": [reference(268)],
                       "0x100": [reference(272)]})


def _write(root, digest):
    (root / "decompiled").mkdir(parents=True)
    (root / "decompiled/0x100.c").write_text(CODE, encoding="utf-8")
    (root / "index.json").write_text(json.dumps(_manifest(digest)))
    return root


@pytest.fixture
def target(tmp_path):
    """Use a synthetic ELF shared with the existing MCP tests."""
    path = tmp_path / "target"
    path.write_bytes(call_elf())
    return path


@pytest.fixture
def index_dir(tmp_path, target):
    """Build a digest-bound, offline sample cache."""
    return _write(tmp_path / "cache" / sha(target), sha(target))


def test_query_bounds_and_truncation(index_dir, target):
    index = GhidraIndex.load(index_dir, expected_sha256=sha(target))
    rows = index.list_functions(limit=1)
    assert rows["truncated"] and rows["functions"][0]["entry"] == 256
    assert index.list_functions("ITEM", 256, 256)["functions"] == rows["functions"]
    assert index.list_functions("item", 257)["functions"] == []
    with pytest.raises(ValueError, match="range"):
        index.list_functions(vaddr_min=1, vaddr_max=0)
    assert index.find_xrefs(769)["xrefs"][0]["from"] == 268  # exact beats enclosing string
    assert index.find_xrefs(772, limit=1)["truncated"]
    assert index.find_xrefs(772)["xrefs"] == index.find_xrefs(768)["xrefs"]
    assert index.find_xrefs(773)["xrefs"] == []
    assert index.find_xrefs(287)["target"] == 256
    assert index.find_xrefs(288)["xrefs"] == []
    assert index.decompile_function(256)["code"] == CODE
    assert index.decompile_function(287, len(CODE))["truncated"] is False
    view = index.decompile_function(263, 35)
    assert view["code"] == CODE[:35] and view["truncated"]
    assert index.decompile_function(288)["reason"] == "function_not_found"
    assert index.decompile_function(512)["reason"] == "not_decompiled"


@pytest.mark.parametrize("field,value", [
    ("schema", "old"), ("binary_sha256", "x"*64), ("functions", {}), ("functions", [None]),
    ("strings", [{}]), ("xrefs", {"../bad": []}), ("xrefs", {"0x1": [None]}),
])
def test_invalid_manifest(index_dir, field, value):
    manifest = _manifest(index_dir.name)
    manifest[field] = value
    (index_dir / "index.json").write_text(json.dumps(manifest))
    with pytest.raises(ValueError):
        GhidraIndex.load(index_dir)


def test_stale_digest(index_dir, target, tmp_path):
    with pytest.raises(ValueError, match="digest"):
        GhidraIndex.load(index_dir, expected_sha256="0"*64)
    target.write_bytes(target.read_bytes() + b"changed")
    server = RepairTools(tmp_path / "state", target, index_dir, ghidra_index_dir=index_dir)
    assert _call(server, "list_functions") == dict(available=False, reason="ghidra_index_invalid")


@pytest.mark.parametrize("relative", ["index.json", "decompiled", "decompiled/0x100.c"])
def test_symlinks_blocked_even_after_load(index_dir, relative, tmp_path):
    index = GhidraIndex.load(index_dir)
    path = index_dir / relative
    outside = path.rename(tmp_path / "outside")
    path.symlink_to(outside)
    with pytest.raises(RepairError):
        if relative == "index.json":
            GhidraIndex.load(index_dir)
        else:
            index.decompile_function(256)


def test_cache_root_entry_symlink(tmp_path, index_dir, target):
    link = tmp_path / sha(target)
    link.symlink_to(index_dir)
    with pytest.raises(ValueError):
        GhidraIndex.load(link)
    assert ensure_ghidra_index(target, tmp_path) is None


def test_launcher_priority(tmp_path, monkeypatch):
    explicit, env, on_path = (tmp_path / name for name in ("explicit", "env", "analyzeHeadless"))
    for path in (explicit, env, on_path):
        path.touch(mode=0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("GHIDRA_HEADLESS", str(env))
    assert find_analyze_headless(explicit) == explicit
    explicit.chmod(0o600)
    assert find_analyze_headless(explicit) == env
    monkeypatch.delenv("GHIDRA_HEADLESS")
    assert find_analyze_headless() == on_path


def test_cache_hit_without_launcher(index_dir, target, monkeypatch):
    monkeypatch.setattr(ghidra, "find_analyze_headless", lambda *_: pytest.fail("cache miss"))
    assert ensure_ghidra_index(target, index_dir.parent) == index_dir


@pytest.mark.integration
def test_installed_headless_export(tmp_path, target):
    """Exercise the real post-script against a synthetic ELF when Ghidra is installed."""
    launcher = find_analyze_headless()
    if launcher is None:
        pytest.skip("analyzeHeadless is unavailable")
    digest = sha(target)
    cache = tmp_path / ".cache" / "ghidra"
    path = ensure_ghidra_index(target, cache, ghidra_headless=launcher)
    assert path == cache / digest and sha(target) == digest
    assert GhidraIndex.load(path, expected_sha256=digest).list_functions()["functions"]


def test_export_under_hidden_cache_root(tmp_path, target, monkeypatch):
    root = tmp_path / ".cache" / "ghidra"
    digest = sha(target)
    project = None

    def export(cmd, timeout):
        nonlocal project
        project = Path(cmd[1])
        assert project.is_dir()
        assert not any(part.startswith(".") for part in project.parts)
        staged = Path(cmd[-3])
        assert staged.parent.parent == root
        assert not staged.parent.name.startswith(".")
        _write(staged, digest)
        return 0

    monkeypatch.setattr(ghidra, "find_analyze_headless", lambda *_: target)
    monkeypatch.setattr(ghidra, "_run_headless", export)
    assert ensure_ghidra_index(target, root) == root / digest
    assert list(root.iterdir()) == [root / digest]
    assert project is not None and not project.exists()


@pytest.mark.parametrize("stale", [False, True])
def test_export_and_publish(tmp_path, target, stale):
    root = tmp_path / "index cache"
    directory = root / sha(target)
    if stale:
        _write(directory, "0"*64)
    launcher = tmp_path / "fake launcher"
    launcher.write_text("""#!/bin/sh
set -eu
test -d "$1"
test "$3" = -import
test -f "$4"
test "$5" = -readOnly
test "$6" = -deleteProject
test "$7" = -scriptPath
test -f "$8/ExportIotPatchIndex.java"
test "$9" = -postScript
shift 9
test "$1" = ExportIotPatchIndex.java
test "$4" = 23
mkdir "$2/decompiled"
echo 'sample' > "$2/decompiled/0x100.c"
cat > "$2/index.json" <<EOF
""" + json.dumps(_manifest("$3")) + "\nEOF\n")
    launcher.chmod(0o700)
    path = ensure_ghidra_index(target, root, ghidra_headless=launcher, decompile_budget_seconds=23)
    assert path == directory
    assert list(root.iterdir()) == [directory]
    assert GhidraIndex.load(path, expected_sha256=sha(target)).decompile_function(256)["code"] == "sample\n"


@pytest.mark.parametrize("failure", ["missing", "error", "timeout", "stale", "malformed", "changed", "no_view"])
def test_export_failure_is_optional(tmp_path, target, monkeypatch, failure):
    root = tmp_path / "cache"
    monkeypatch.setattr(ghidra, "find_analyze_headless", lambda *_: None if failure == "missing" else target)

    def run(cmd, timeout):
        assert failure != "missing"
        assert timeout == 5
        if failure == "timeout":
            raise subprocess.TimeoutExpired(cmd, 5)
        out = Path(cmd[-3])
        assert out.parent.parent == root and not (root / cmd[-2]).exists()
        _write(out, "0"*64 if failure == "stale" else cmd[-2])
        if failure == "malformed":
            (out / "index.json").write_text("{")
        if failure == "changed":
            target.write_bytes(b"changed")
        if failure == "no_view":
            (out / "decompiled/0x100.c").unlink()
        return int(failure == "error")

    monkeypatch.setattr(ghidra, "_run_headless", run)
    assert ensure_ghidra_index(target, root, timeout_seconds=5) is None
    assert not root.exists() or not list(root.iterdir())


def test_launcher_timeout(tmp_path, target):
    launcher = tmp_path / "slow"
    launcher.write_text("#!/bin/sh\nsleep 10 &\nwait\n")
    launcher.chmod(0o700)
    root = tmp_path / "cache"
    assert ensure_ghidra_index(target, root, ghidra_headless=launcher, timeout_seconds=0.1) is None
    assert not list(root.iterdir())


def test_failed_refresh_preserves_other_files(index_dir, target, monkeypatch):
    note = index_dir / "notes.txt"
    note.write_text("keep")
    (index_dir / "index.json").write_text("{}")

    def export(cmd, timeout):
        _write(Path(cmd[-3]), sha(target))
        return 0

    monkeypatch.setattr(ghidra, "find_analyze_headless", lambda *_: target)
    monkeypatch.setattr(ghidra, "_run_headless", export)
    assert ensure_ghidra_index(target, index_dir.parent) is None
    assert note.read_text() == "keep"


@pytest.mark.parametrize("configured", [True, False])
def test_mcp_tools(tmp_path, target, index_dir, configured):
    assets = tmp_path / "assets"
    assets.mkdir()
    server = RepairTools(tmp_path / "state", target, assets, ghidra_index_dir=index_dir if configured else None)
    rows = _call(server, "list_functions", query="read", vaddr_min="0X100", vaddr_max=None)
    refs = _call(server, "find_xrefs", vaddr="0x302", limit=1)
    view = _call(server, "decompile_function", vaddr=257, max_chars=6)
    if configured:
        assert all(item["available"] for item in (rows, refs, view))
        assert rows["functions"][0]["entry"] == 256
        assert len(refs["xrefs"]) == 1 and refs["truncated"]
        assert view["code"] == CODE[:6] and view["truncated"]
    else:
        assert rows == refs == view == dict(available=False, reason="ghidra_index_not_configured")
    _call(server, "list_functions", limit=0, error="Out of range")
    _call(server, "find_xrefs", vaddr=True, error="Invalid vaddr")
    _call(server, "decompile_function", vaddr=0, max_chars=65537, error="Out of range")


@pytest.mark.parametrize("mode", ["disabled", "unavailable", "loaded"])
def test_phase1_mcp_stdio(tmp_path, target, baseline_case, index_dir, mode, monkeypatch):
    ensure = Mock(return_value=index_dir if mode == "loaded" else None)
    monkeypatch.setattr(pipeline, "ensure_ghidra_index", ensure)
    assets = tmp_path / "assets"
    assets.mkdir()
    cfg = pipeline.CliAgentConfig(ghidra_cache_dir=None if mode == "disabled" else index_dir.parent,
                                  ghidra_headless=tmp_path / "launcher", ghidra_timeout_seconds=43)
    phase0 = SimpleNamespace(target_binary=target, webroot_dir=assets)

    def runner(cmd, prompt, env, timeout, cwd):
        server = json.loads((cwd / "mcp_config.json").read_text())["mcpServers"]["iotpatch"]
        args = server["args"]
        assert ("--ghidra-index-dir" in args) == (mode == "loaded")
        request = dict(jsonrpc="2.0", id=1, method="tools/call",
                       params=dict(name="decompile_function", arguments=dict(vaddr=256)))
        proc = subprocess.run([server["command"], *args], text=True, input=json.dumps(request)+"\n",
                              cwd=cwd, env={**env, **server["env"]}, capture_output=True, check=True, timeout=15)
        result = json.loads(proc.stdout)["result"]["structuredContent"]
        assert result["available"] == (mode == "loaded")
        return subprocess.CompletedProcess(cmd, 0, "{}", "")

    pipeline.run_phase1_repair_round(baseline_case, phase0, tmp_path / "round", cfg,
                                     cli_runner=runner, round_index=1)
    if mode == "disabled":
        ensure.assert_not_called()
    else:
        ensure.assert_called_once_with(target, index_dir.parent, architecture=baseline_case.firmae_config.arch,
                                       ghidra_headless=cfg.ghidra_headless, timeout_seconds=43)


def test_export_script_structure_and_packaging():
    root = Path(__file__).resolve().parents[1]
    script = root / "repair_tool/firmware/ghidra_scripts/ExportIotPatchIndex.java"
    files = collect_files(root)
    assert script in files and root / "skills/iot-patch-repair/SKILL.md" in files
    text = script.read_text(encoding="utf-8")
    assert "public class ExportIotPatchIndex extends GhidraScript" in text
    assert all(name.startswith(("ghidra.", "java.")) for name in re.findall(r"^import (.*);", text, re.M))
    assert all(token in text for token in (
        "ghidra-index-v1", "index.json", "decompiled", "getScriptArgs()", "System.nanoTime()",
        "isExternal()", "isThunk()", "getNumAddresses() < 16", "FUNCTION_TIMEOUT = 15",
        "getReferencesTo(", "MAX_REFS = 128", "512", "decompileFunction(", "getDefinedData(",
    ))
    assert re.search(r"finally\s*\{\s*decompiler\.dispose\(\)", text)
    assert not re.search(r"\b(?:CVE-\d{4}-\d+|(?:DIR|DCS|DAP)-?\d+[a-z]*|GO-?RT(?:-AC\d+)?|D-?Link|purenetworks)\b",
                         text, re.I)
