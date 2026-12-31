"""Exercise the repair server over stdio and summarize small, known experiment sets."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import subprocess
from functools import partial
from io import BytesIO
from pathlib import Path

import pytest

from repair_tool.firmware import iotpatch_mcp
from repair_tool.firmware.iotpatch_mcp import RepairTools, serve
from repair_tool.firmware.managed_primitives import MANAGED_PRIMITIVE_IDS
from repair_tool.firmware.rq_metrics import (
    aggregate_rq_metrics, load_dataset_manifest, render_rq_markdown,
)
from repair_tool.firmware.v3_verifier import CLOSED_FAIL_TAGS
from test_pr4_endpoint_coverage import A, B, BASE, call_elf

TOOLS = {
    "inspect_elf_overview", "list_call_sites", "search_strings", "disassemble_window",
    "read_memory", "inspect_webroot", "emit_reference_primitive", "compile_and_implant",
    "apply_custom_elf_patch", "submit_candidate",
    "list_functions", "find_xrefs", "decompile_function",
}


def _server(root, architecture="arm32le", *, sectionless=False, image=None):
    target = root / "target"
    if image is None:
        image = call_elf(architecture)
    if sectionless:
        image[32:36] = bytes(4)  # e_shoff
        image[48:52] = bytes(4)  # e_shnum and e_shstrndx
    target.write_bytes(image)
    assets = root / "assets"
    assets.mkdir()
    return RepairTools(root / "state", target, assets)


@pytest.fixture
def server(tmp_path):
    """Provide a fresh ARM target, asset tree and candidate store."""
    return _server(tmp_path)


def _exchange(server, requests, *, framed=False):
    incoming = BytesIO()
    for request in requests:
        data = json.dumps({"jsonrpc": "2.0", **request}, ensure_ascii=False).encode()
        if framed:
            incoming.write(f"Content-Length: {len(data)}\r\n\r\n".encode() + data)
        else:
            incoming.write(data + b"\n")
    incoming.seek(0)
    outgoing = BytesIO()
    serve(server, incoming, outgoing)
    outgoing.seek(0)
    replies = []
    for request in requests:
        if "id" not in request:
            continue
        if framed:
            header = re.fullmatch(rb"Content-Length: (\d+)\r\n", outgoing.readline())
            assert header and outgoing.readline() == b"\r\n"
            data = outgoing.read(int(header[1]))
            assert len(data) == int(header[1])
        else:
            data = outgoing.readline()
            assert data.endswith(b"\n")
        reply = json.loads(data)
        assert reply["jsonrpc"] == "2.0" and reply["id"] == request["id"]
        replies.append(reply)
    assert not outgoing.read()
    return replies


def _call(server, name, *, error=None, **arguments):
    request = dict(id=1, method="tools/call", params=dict(name=name, arguments=arguments))
    reply, = _exchange(server, [request])
    result = reply["result"]
    content, = result["content"]
    assert content["type"] == "text"
    if error is not None:
        assert result["isError"] is True
        assert error in content["text"]
        return
    assert result["isError"] is False, content
    assert json.loads(content["text"]) == result["structuredContent"]
    return result["structuredContent"]


@pytest.mark.parametrize("framed", [False, True], ids=["ndjson", "content-length"])
def test_stdio_handshake_and_tools(server, framed):
    """Mirror framing and request IDs, including a notification between requests."""
    init, ping, listed, overview, unknown = _exchange(server, [
        dict(id="启动", method="initialize", params={"protocolVersion": "2025-03-26"}),
        dict(method="notifications/initialized"),
        dict(id=0, method="ping"),
        dict(id=1, method="tools/list"),
        dict(id=2, method="tools/call", params={"name": "inspect_elf_overview"}),
        dict(id=3, method="unknown"),
    ], framed=framed)
    assert init["result"]["protocolVersion"] == "2025-03-26"
    assert init["result"]["capabilities"] == {"tools": {}}
    assert ping["result"] == {}
    listed_tools = listed["result"]["tools"]
    assert len(listed_tools) == len(TOOLS) and {tool["name"] for tool in listed_tools} == TOOLS
    assert all(tool["inputSchema"]["additionalProperties"] is False for tool in listed_tools)
    metadata = overview["result"]["structuredContent"]
    assert metadata["architecture"] == "arm32le" and metadata["endianness"] == "little"
    assert metadata["executable_segments"][0]["vaddr"] == BASE
    assert metadata["sha256"] == hashlib.sha256(server.target.read_bytes()).hexdigest()
    assert unknown["error"]["code"] == -32601


def test_elf_queries(server):
    """Read registered sites and case-insensitive loaded strings from the fixture."""
    sites = _call(server, "list_call_sites", callee_filter=["strcpy"])["sites"]
    assert [site["vaddr"] for site in sites] == [A, B]
    assert _call(server, "list_call_sites", vaddr_min=B, vaddr_max=B)["sites"] == sites[1:]
    assert _call(server, "list_call_sites", callee_filter=["absent"])["sites"] == []
    matches = _call(server, "search_strings", query="STRCPY")["matches"]
    assert matches == [dict(vaddr=BASE + 0x1a1, vaddr_hex=hex(BASE + 0x1a1), text="strcpy")]
    _call(server, "disassemble_window", start_vaddr=A, byte_length=4097, error="Out of range")
    _call(server, "disassemble_window", start_vaddr=BASE + 0x300, error="file-backed")


def test_call_range_hex_and_nullable_bounds(server):
    listed, = _exchange(server, [dict(id=1, method="tools/list")])
    tool = next(t for t in listed["result"]["tools"] if t["name"] == "list_call_sites")
    for key in ("vaddr_min", "vaddr_max"):
        options = tool["inputSchema"]["properties"][key]["anyOf"]
        assert {opt["type"] for opt in options} == {"integer", "string", "null"}
    for low, high, expected in [(hex(A), hex(A), [A]), (B, hex(B), [B]),
                                (hex(B).upper(), None, [B]), (None, hex(A), [A]),
                                ("0x0", "0x0", [])]:
        rows = _call(server, "list_call_sites", vaddr_min=low, vaddr_max=high)["sites"]
        assert [row["vaddr"] for row in rows] == expected
    _call(server, "list_call_sites", vaddr_min=hex(B), vaddr_max=A, error="Invalid address range")
    for invalid in ("409800", "0x100000000", "0x", True, -1):
        _call(server, "list_call_sites", vaddr_max=invalid, error="Invalid vaddr_max")


def _annotation(sequence, redirect=A):
    return f"  ; <call: strcpy, site={A:#x}, redirect={redirect:#x}, seq={sequence}>"


def test_disassembly_default_window(tmp_path, monkeypatch):
    """Use a segment large enough to distinguish the default from a clipped read."""
    image = call_elf()
    # Extend the fixture's ELF32 PT_LOAD p_filesz and p_memsz to cover the file.
    struct.pack_into("<II", image, 52 + 16, len(image), len(image))
    server = _server(tmp_path, image=image)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    listed, = _exchange(server, [dict(id=1, method="tools/list")])
    tool = next(t for t in listed["result"]["tools"] if t["name"] == "disassemble_window")
    assert "Default 1024 bytes, max 4096 bytes." in tool["description"]
    assert _call(server, "disassemble_window", start_vaddr=BASE)["byte_length"] == 1024
    assert _call(server, "disassemble_window", start_vaddr=B)["byte_length"] == len(image) - (B - BASE)


def test_section_disassembly_precedes_raw(server, monkeypatch):
    """Prefer the original ELF, exhausting section readers before trying raw input."""
    calls = []
    monkeypatch.setattr(shutil, "which", lambda name: name)

    def run(argv, **kwargs):
        calls.append(argv[0])
        assert argv[1] == "-d" and Path(argv[-1]) == server.target
        assert f"--start-address={A}" in argv and f"--stop-address={A+4}" in argv
        output = b"" if len(calls) == 1 else f"{A:x}: bl target\n{A+4:x}: outside".encode()
        return subprocess.CompletedProcess(argv, 0, stdout=output)

    monkeypatch.setattr(subprocess, "run", run)
    result = _call(server, "disassemble_window", start_vaddr=hex(A), byte_length=4)
    assert calls == ["llvm-objdump-18", "llvm-objdump"]
    assert result["tool"] == "llvm-objdump"
    assert result["disassembly"] == f"{A:x}: bl target" + _annotation("direct_bl")


@pytest.mark.parametrize(("arch", "triple", "machine", "endian"), [
    ("mips32be", "mips-linux-gnu", "mips", "-EB"),
    ("mips32le", "mipsel-linux-gnu", "mips", "-EL"),
    ("arm32le", "arm-linux-gnueabi", "arm", "-EL"),
])
@pytest.mark.parametrize("tool", ["llvm-objdump-18", "llvm-objdump", "objdump"])
def test_sectionless_raw_window(tmp_path, monkeypatch, arch, triple, machine, endian, tool):
    """Use only the requested bytes, matching the backend and both address bounds."""
    server = _server(tmp_path, arch, sectionless=True)
    with server.backend.analyze_elf(server.target) as view:
        assert view.elf.header["e_shnum"] == 0
    monkeypatch.setattr(shutil, "which", lambda name: tool if name == tool else None)
    calls = []
    raw_paths = []

    def run(argv, **kwargs):
        calls.append(argv[1])
        assert argv[0] == tool
        if tool.startswith("llvm"):
            assert f"--triple={triple}" in argv
        else:
            assert argv[argv.index("-m") + 1] == machine
            assert {"-EB", "-EL"}.intersection(argv) == {endian}
        if argv[1] == "-d":
            assert Path(argv[-1]) == server.target
            return subprocess.CompletedProcess(argv, 0, stdout=b"file format elf32\n")
        assert argv[1:4] == ["-D", "-b", "binary"] and f"--adjust-vma={A}" in argv
        raw = Path(argv[-1])
        raw_paths.append(raw)
        assert raw.read_bytes() == server.target.read_bytes()[A-BASE:A-BASE+8]
        output = f"{A-4:x}: before\n {A:x}: first\n{A+4:x}: second\n{A+8:x}: after"
        return subprocess.CompletedProcess(argv, 0, stdout=output.encode())

    monkeypatch.setattr(subprocess, "run", run)
    result = _call(server, "disassemble_window", start_vaddr=A, byte_length=8)
    assert calls == ["-d", "-D"]
    # Removing ARM's symbol table leaves no resolved calls. MIPS retains its GOT.
    suffix = "" if arch == "arm32le" else _annotation("canonical_16_byte")
    assert result == dict(start_vaddr=A, byte_length=8, tool=tool,
                          disassembly=f" {A:x}: first{suffix}\n{A+4:x}: second")
    assert not raw_paths[0].parent.exists()


def test_raw_reader_retry(tmp_path, monkeypatch):
    """Try GNU objdump when LLVM cannot read the raw binary format."""
    server = _server(tmp_path, "mips32le")
    available = ("llvm-objdump", "objdump")
    monkeypatch.setattr(shutil, "which", lambda name: name if name in available else None)
    attempts = []

    def run(argv, **kwargs):
        tool, mode = argv[:2]
        attempts.append((tool, mode))
        if mode == "-d":
            return subprocess.CompletedProcess(argv, 0, stdout=f"{A-4:x}: outside".encode())
        if tool == "llvm-objdump":
            return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"unknown argument '-b'")
        return subprocess.CompletedProcess(argv, 0, stdout=f"{A:x}: decoded".encode())

    monkeypatch.setattr(subprocess, "run", run)
    result = _call(server, "disassemble_window", start_vaddr=A, byte_length=4)
    assert attempts == [(tool, mode) for mode in ("-d", "-D") for tool in available]
    assert result["tool"] == "objdump"
    assert result["disassembly"] == f"{A:x}: decoded" + _annotation("canonical_16_byte")


@pytest.mark.parametrize(("arch", "word", "sequence"), [
    ("mips32be", "8f998018", "canonical_16_byte"),
    ("mips32le", "8f998018", "canonical_16_byte"),
    ("arm32le", "eb00001e", "direct_bl"),
])
def test_disassembly_hex_last_resort(tmp_path, monkeypatch, arch, word, sequence):
    """Ignore unsuccessful output and preserve target byte order on raw timeout."""
    server = _server(tmp_path, arch)
    monkeypatch.setattr(shutil, "which", lambda name: name if name == "objdump" else None)
    calls = []

    def run(argv, **kwargs):
        calls.append(argv[1])
        if argv[1] == "-D":
            raise subprocess.TimeoutExpired(argv, 5)
        return subprocess.CompletedProcess(argv, 1, stdout=f"{A:x}: ignored".encode())

    monkeypatch.setattr(subprocess, "run", run)
    result = _call(server, "disassemble_window", start_vaddr=A, byte_length=8)
    assert calls == ["-d", "-D"] and result["tool"] == "hex"
    assert result["disassembly"] == f"{A:#010x}: {word}{_annotation(sequence)}\n{A+4:#010x}: 00000000"


@pytest.mark.parametrize("arch", ["mips32be", "mips32le"])
def test_split_call_annotations_include_redirect_only_window(tmp_path, monkeypatch, arch):
    image = call_elf(arch)
    # Argument setup in place of the nop makes the backend redirect the jalr.
    order = ">" if arch == "mips32be" else "<"
    struct.pack_into(order + "I", image, A - BASE + 4, 0x24840001)
    server = _server(tmp_path, image=image)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    suffix = _annotation("split_t9_jalr", A + 8)
    lines = _call(server, "disassemble_window", start_vaddr=A, byte_length=12)["disassembly"].splitlines()
    assert lines == [f"{A:#010x}: 8f998018{suffix}", f"{A+4:#010x}: 24840001",
                     f"{A+8:#010x}: 0320f809{suffix}"]
    for index in range(3):
        window = _call(server, "disassemble_window", start_vaddr=A + index * 4, byte_length=4)
        assert window["disassembly"] == lines[index]


def test_disassembly_skips_nonredirectable_calls(tmp_path, monkeypatch):
    image = call_elf("mips32le")
    # Keep the resolved load and split call, but use an unsupported delay slot.
    struct.pack_into("<3I", image, A - BASE + 4, 0x24840001, 0x0320f809, 0x03e00008)
    server = _server(tmp_path, image=image)
    with server.backend.analyze_elf(server.target) as view:
        site = view.indirect_calls("strcpy")[0]
        assert site["vaddr"] == A and not site["redirectable"]
    monkeypatch.setattr(shutil, "which", lambda name: None)
    text = _call(server, "disassemble_window", start_vaddr=A, byte_length=B-A)["disassembly"]
    assert "<call:" not in text


def test_webroot_boundaries(server):
    """Reject traversal and symlinks even when a link points inside the asset tree."""
    asset = server.web / "index.html"
    asset.write_text("Example page", encoding="utf-8")
    (server.web / "alias").symlink_to(asset)
    (server.web / "outside").symlink_to(server.target)
    assert _call(server, "inspect_webroot", action="list") == {"files": ["index.html"]}
    assert _call(server, "inspect_webroot", action="read", path=asset.name, max_bytes=7) == {
        "content": "Example", "truncated": True}
    assert _call(server, "inspect_webroot", action="search", query="PAGE") == {
        "matches": [{"path": asset.name, "snippet": "Example page"}]}
    for path, message in [("../target", "escapes"), ("alias", "Symlink"), ("outside", "escapes")]:
        _call(server, "inspect_webroot", action="read", path=path, error=message)


def test_references_and_unconfigured_smoke(server):
    """Expose optional source examples and hide sandbox_smoke_test when unconfigured."""
    ids = _call(server, "emit_reference_primitive", primitive_id="list", params={})
    assert "bof_strcpy_guard" in ids["primitive_ids"]
    item = _call(server, "emit_reference_primitive", primitive_id="bof_strcpy_guard",
                 params={"n_obj": 64})
    assert item["mode"] == "wrapper" and "repair_entry" in item["source"]
    assert item["params"]["n_obj"] == 64
    assert "sandbox_smoke_test" not in server.active_tools()
    assert server.sandbox_smoke_test("cand-001", [{"method": "GET", "path": "/"}]) == {
        "available": False, "reason": "smoke_runner_not_configured"}
    with_smoke = RepairTools(server.state, server.target, server.web, smoke_config={"enabled": True})
    assert "sandbox_smoke_test" in with_smoke.active_tools()


def test_reference_schemas_round_trip_and_errors(server):
    tool = "emit_reference_primitive"
    catalog = _call(server, tool, primitive_id="list", params={})
    assert catalog["primitive_ids"] == sorted(MANAGED_PRIMITIVE_IDS)
    schemas = catalog["schemas"]
    assert set(schemas) == MANAGED_PRIMITIVE_IDS
    for name in ("bof_strcpy_guard", "bof_bounded_copy_leaf"):
        assert schemas[name]["required"] == {"n_obj": "integer"}
        assert schemas[name]["optional"] == {"dst_arg": "integer", "src_arg": "integer"}
        _call(server, tool, primitive_id=name, params={"size": 64},
              error=f"missing or unknown buffer parameter. Expected keys for {name} "
                    "(required: n_obj, optional: dst_arg, src_arg)")
    assert schemas["bof_sprintf_str_guard"]["required"]["fixed_literal_bytes"] == "integer"
    assert schemas["bof_sscanf_delim_guard"]["optional"]["skip_to_eq"] == "boolean"
    assert schemas["ci_tier1_allowlist"]["required"] == {"prefix": "string", "grammar": "string"}
    assert schemas["ci_tier2_posix_quote"]["required"]["buffer_capacity_bytes"] == "integer"
    for name, schema in schemas.items():
        item = _call(server, tool, primitive_id=name, params=schema["example"])
        assert item["primitive_id"] == name
        assert schema["required"].keys() <= item["params"].keys()
        assert item["params"].keys() <= schema["required"].keys() | schema["optional"].keys()
    _call(server, tool, primitive_id="bof_strcpy_guard", params={"n_obj": 0},
          error="n_obj must be an integer in 1..65536. Expected keys")
    _call(server, tool, primitive_id="absent", params={}, error="unknown managed primitive")


def test_mcp_trace_is_compact_and_omits_caller_data(server):
    secret = "private-value"
    _call(server, "search_strings", query=secret)
    _call(server, "compile_and_implant", edits=[dict(site=A, mode="bad", source=secret + "x" * 32000)],
          error="Invalid mode")
    _call(server, "list_call_sites", vaddr_min=B, vaddr_max=A, error="Invalid address range")
    with pytest.raises(ValueError, match="Unknown tool"):
        server.call(secret, {secret: secret})
    trace = (server.state / "mcp_trace.jsonl").read_text(encoding="utf-8")
    assert secret not in trace and len(trace) < 1024
    rows = [json.loads(line) for line in trace.splitlines()]
    assert [(row["tool"], row["ok"]) for row in rows] == [
        ("search_strings", True), ("compile_and_implant", False),
        ("list_call_sites", False), ("unknown", False)]
    assert rows[1]["args"] == ["edits"]
    assert all(row["ts"] > 0 and row["elapsed_ms"] >= 0 for row in rows)


def test_mcp_trace_refuses_symlink_without_masking_results(server):
    (server.state / "mcp_trace.jsonl").symlink_to(server.target)
    assert _call(server, "inspect_elf_overview")["sha256"] == server.digest
    _call(server, "list_call_sites", limit=0, error="Out of range")
    assert hashlib.sha256(server.target.read_bytes()).hexdigest() == server.digest


@pytest.fixture
def build_server(server, monkeypatch):
    """Use real ARM clang when available, otherwise inject just the compiled body."""
    if not shutil.which("clang") or "arm " not in subprocess.run(
            ["clang", "-print-targets"], capture_output=True, text=True).stdout:
        build = partial(iotpatch_mcp.build_candidate, code_hex_by_site={A: "0000a0e31eff2fe1"})
        monkeypatch.setattr(iotpatch_mcp, "build_candidate", build)
    return server


@pytest.mark.parametrize(("source", "violation"), [
    ("int repair_entry(int d) { if (0) { int strncpy(int); return strncpy(d); } return d; }", "strncpy"),
    ("int repair_entry(int ret, int cap) { return ret >= cap ? cap - 1 : ret; }", "clamp"),
])
def test_semantic_warnings_allow_submission(build_server, source, violation):
    """Check both the diagnosis and the persisted submission gate."""
    result = _call(build_server, "compile_and_implant", edits=[dict(site=A, mode="leaf", source=source)])
    assert result["check3_passed"] and not result["check3_violations"]
    assert any(violation in message for message in result["safety_warnings"])
    saved = build_server.state / "candidates" / result["candidate_id"] / "check3.json"
    assert json.loads(saved.read_text())["safety_warnings"] == result["warnings"]
    assert _call(build_server, "submit_candidate", candidate_id=result["candidate_id"],
                 summary="Reviewed edit")["submitted"]


def test_clean_build_and_submission(build_server):
    """Bind a successful submission to the verified binary and exact site set."""
    server = build_server
    source = """int repair_entry(char *dst, const char *src) {
        if (!dst || !src) return 1;
        for (unsigned i = 0; i < 64; ++i) if (!src[i]) return 0;
        return 1;
    }"""
    edit = dict(site=hex(A), mode="wrapper", source=source)
    result = _call(server, "compile_and_implant", edits=[edit])
    assert result["built_ok"] and result["check3_passed"], result
    assert not result["check3_violations"] and result["implanted_sites"] == [A]
    candidate = result["candidate_id"]
    submit = dict(candidate_id=candidate, summary="Check for termination before copying")
    _call(server, "submit_candidate", covered_sites=[B], error="Unexpected field", **submit)
    patch = server.state / "candidates" / candidate / "patch_record.json"
    original = patch.read_bytes()
    forged = json.loads(original)
    forged["edits"][0]["site"] = B
    patch.write_text(json.dumps(forged))
    _call(server, "submit_candidate", error="disagrees with Check 3", **submit)
    patch.write_bytes(original)
    accepted = _call(server, "submit_candidate", **submit)
    assert accepted == dict(submitted=True, candidate_id=candidate,
                            candidate_sha256=result["candidate_sha256"])
    record = json.loads((server.state / "submission.json").read_text())
    assert record["covered_sites"] == [A] and record["summary"] == submit["summary"]
    path = Path(record["candidate_path"])
    assert hashlib.sha256(path.read_bytes()).hexdigest() == result["candidate_sha256"]
    path.write_bytes(b"changed")
    _call(server, "submit_candidate", error="identity changed", **submit)


def test_skill_is_case_independent():
    """Apply the architecture guard's identity pattern to the shipped repair skill."""
    root = Path(__file__).resolve().parents[1] / "skills"
    skill = root / "iot-patch-repair" / "SKILL.md"
    assert skill.is_file()
    text = skill.read_text(encoding="utf-8")
    assert all(name in text for name in TOOLS)
    forbidden = re.compile(
        r"\b(?:CVE-\d{4}-\d+|(?:DIR|DCS|DAP)-?\d+[a-z]*|GO-?RT(?:-AC\d+)?|D-?Link|purenetworks)\b",
        re.IGNORECASE)
    for path in root.rglob("*.md"):
        assert not forbidden.search(path.read_text(encoding="utf-8")), path


def test_load_dataset_manifest(tmp_path):
    """Preserve ordering and extra metadata, including non-ASCII identifiers."""
    path = tmp_path / "manifest.json"
    rows = [{"case_id": "示例", "architecture": "arm32le"}, {"case_id": "second"}]
    path.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
    assert load_dataset_manifest(path) == rows


@pytest.mark.parametrize("invalid", [None, {}, [], ["case"], [{}], [{"case_id": "ok"}, {"case_id": 1}]])
def test_invalid_manifest(tmp_path, invalid):
    """Reject invalid containers and invalid rows anywhere in the list."""
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(invalid), encoding="utf-8")
    with pytest.raises(ValueError):
        load_dataset_manifest(path)


def test_rq1_grouping_tags_and_measurements():
    """Use every run in the denominator and only measured values in the statistics."""
    rows = [
        dict(verdict="PASS", vuln_class="copy", architecture="arm32le",
             fail_tag="FAIL_INFRA", rounds_used=1, duration_seconds=0),
        dict(verdict="FAIL", vuln_class="copy", architecture="mips32be",
             fail_tag="FAIL_SAFETY", rounds_used=2, duration_seconds=1.5),
        dict(verdict="FAIL", vuln_class="format", architecture="mips32be",
             fail_tag="FAIL_SAFETY", rounds_used=9, duration_seconds=4.5),
        dict(verdict="FAIL", vuln_class="format", architecture="mips32be",
             fail_tag="FAIL_COVERAGE", rounds_used=None, duration_seconds=14),
        dict(verdict="PASS", vuln_class="format", architecture="arm32le",
             rounds_used=True, duration_seconds="unmeasured"),
    ]
    rq1 = aggregate_rq_metrics(rows)["rq1"]
    assert (rq1["total"], rq1["passed"], rq1["failed"], rq1["pass_rate"]) == (5, 2, 3, 0.4)
    assert list(rq1["fail_tag_histogram"]) == sorted(CLOSED_FAIL_TAGS)
    assert rq1["fail_tag_histogram"] == {
        **dict.fromkeys(CLOSED_FAIL_TAGS, 0), "FAIL_SAFETY": 2, "FAIL_COVERAGE": 1}
    assert rq1["by_vuln_class"] == {
        "copy": dict(total=2, passed=1, failed=1, pass_rate=0.5),
        "format": dict(total=3, passed=1, failed=2, pass_rate=1/3)}
    assert rq1["by_architecture"] == {
        "arm32le": dict(total=2, passed=2, failed=0, pass_rate=1.0),
        "mips32be": dict(total=3, passed=0, failed=3, pass_rate=0.0)}
    assert (rq1["mean_rounds"], rq1["median_rounds"]) == (4, 2)
    assert (rq1["mean_duration_seconds"], rq1["median_duration_seconds"]) == (5, 3)


def test_rq2_paired_outcomes():
    """Count all four combinations and coverage failures in either multi outcome."""
    pairs = [
        dict(case_id="a", multi_verdict="PASS", single_verdict="PASS"),
        dict(case_id="b", multi_verdict="PASS", single_verdict="FAIL", single_fail_tag="FAIL_COVERAGE"),
        dict(case_id="c", multi_verdict="FAIL", single_verdict="PASS"),
        dict(case_id="d", multi_verdict="FAIL", single_verdict="FAIL", single_fail_tag="FAIL_COVERAGE"),
        dict(case_id="e", multi_verdict="PASS", single_verdict="FAIL", single_fail_tag="FAIL_SAFETY"),
    ]
    assert aggregate_rq_metrics([], paired_rq2=pairs)["rq2"] == dict(
        total_pairs=5, multi_pass=3, single_pass=2, both_pass=1,
        multi_only_pass=2, single_only_pass=1, single_fail_coverage_count=2)


def test_rq3_false_accept_and_reject_rates():
    """Distinguish false accepts from false rejects with unequal group sizes."""
    trials = [
        dict(expected_pass=False, observed_verdict="PASS", defect_kind="clamp"),
        dict(expected_pass=False, observed_verdict="FAIL", defect_kind="clamp",
             observed_fail_tag="FAIL_LOCAL_EQUIV"),
        dict(expected_pass=False, observed_verdict="FAIL", defect_kind="padding"),
        dict(expected_pass=True, observed_verdict="PASS", defect_kind="control"),
        dict(expected_pass=True, observed_verdict="FAIL", defect_kind="control"),
        dict(expected_pass=True, observed_verdict="FAIL"),
        dict(expected_pass=True, observed_verdict="PASS", defect_kind="control"),
    ]
    rq3 = aggregate_rq_metrics([], controlled_rq3=trials)["rq3"]
    assert (rq3["total"], rq3["tp"], rq3["tn"], rq3["fp"], rq3["fn"]) == (7, 2, 2, 1, 2)
    assert rq3["false_accept_rate"] == pytest.approx(1/3)
    assert rq3["false_reject_rate"] == 0.5
    assert rq3["by_defect"]["clamp"] == dict(
        total=2, tp=0, tn=1, fp=1, fn=0, false_accept_rate=0.5, false_reject_rate=0.0)
    assert rq3["by_defect"]["control"] == dict(
        total=3, tp=2, tn=0, fp=0, fn=1, false_accept_rate=0.0, false_reject_rate=1/3)
    assert rq3["by_defect"]["unknown"]["fn"] == 1


def test_empty_metrics_and_invalid_trials():
    """Avoid undefined rates and prevent malformed trials from skewing the counts."""
    summary = aggregate_rq_metrics([])
    assert summary["rq1"]["pass_rate"] == 0.0
    assert not any(summary["rq1"]["fail_tag_histogram"].values())
    assert summary["rq1"]["mean_rounds"] is None
    assert summary["rq1"]["median_duration_seconds"] is None
    assert not any(summary["rq2"].values())
    assert summary["rq3"]["false_accept_rate"] == summary["rq3"]["false_reject_rate"] == 0.0
    assert "| Rounds | — | — |" in render_rq_markdown(summary)
    with pytest.raises(ValueError, match="expected_pass"):
        aggregate_rq_metrics([], controlled_rq3=[dict(expected_pass="false", observed_verdict="FAIL")])
    with pytest.raises(ValueError, match="observed_verdict"):
        aggregate_rq_metrics([], controlled_rq3=[dict(expected_pass=False, observed_verdict="ERROR")])


def test_rq_markdown_tables():
    """Render rates, failure counts and escaped group names within GFM tables."""
    summary = aggregate_rq_metrics(
        [dict(verdict="FAIL", fail_tag="FAIL_COVERAGE", architecture="arm32le",
              vuln_class="copy|format\ncase")],
        paired_rq2=[dict(case_id="a", multi_verdict="PASS", single_verdict="FAIL",
                         single_fail_tag="FAIL_COVERAGE")],
        controlled_rq3=[dict(expected_pass=False, observed_verdict="PASS", defect_kind="clamp")])
    report = render_rq_markdown(summary)
    assert re.findall(r"^## (RQ\d)", report, re.MULTILINE) == ["RQ1", "RQ2", "RQ3"]
    assert r"| Vulnerability class | copy\|format case | 1 | 0 | 1 | 0.00% |" in report
    assert "| Architecture | arm32le | 1 | 0 | 1 | 0.00% |" in report
    assert "| FAIL_COVERAGE | 1 |" in report
    assert "| 1 | 1 | 0 | 0 | 1 | 0 | 1 |" in report
    assert "| clamp | 1 | 0 | 0 | 1 | 0 | 100.00% | 0.00% |" in report
    for table in report.strip().split("\n\n"):
        if table.startswith("|"):
            header, divider, *rows = table.splitlines()
            assert re.fullmatch(r"\|(?: --- \|)+", divider)
            assert all(len(re.findall(r"(?<!\\)\|", row)) == divider.count("|") for row in [header, *rows])


@pytest.mark.parametrize("tag", ["FAIL_INFRA", "FAIL_EVIDENCE"])
@pytest.mark.parametrize("expected", [False, True])
def test_inconclusive_is_never_a_kill(tag, expected):
    trial = dict(expected_pass=expected, observed_verdict="FAIL", observed_fail_tag=tag)
    result = aggregate_rq_metrics([], controlled_rq3=[trial])["rq3"]
    assert result["inconclusive_count"] == 1
    assert result["mutation_score"] == 0.0
    for metrics in (result, result["by_defect"]["unknown"]):
        assert all(metrics[key] == 0 for key in ("tn", "tp", "fp", "fn"))


def test_source_guard_stays_blocking(build_server):
    result = _call(build_server, "compile_and_implant", edits=[
        dict(site=A, mode="leaf", source="#include <stdio.h>\nint repair_entry(void){return 0;}")])
    assert not result["built_ok"] and not result["check3_passed"]
    assert "freestanding" in result["diagnostics"]
    _call(build_server, "submit_candidate", candidate_id=result["candidate_id"],
          summary="Rejected edit", error="Fix Check 3")
