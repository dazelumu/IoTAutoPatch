"""Real-binary WSL integration tests: radare2 decompiler, angr+Z3, ESIL KLAUS fuzz, and zero-quota HTTP agent E2E."""
from __future__ import annotations

import http.server
import json
from pathlib import Path
import shutil
import subprocess
import threading
from typing import Any

import pytest

from repair_tool.firmware.binary_decompiler import (
    decompile_function_elf,
    extract_cfg_and_esil,
    r2_available,
)
from repair_tool.firmware.klaus_fuzz import extract_binary_patch_awrp, run_klaus_guided_fuzz
from repair_tool.firmware.symbolic_diff import verify_patch_symbolic_diff
from repair_tool.model import ModelClient


def _clang_mips_or_arm_compile(src: str, out_path: Path, *, target: str = "x86_64-linux-gnu") -> Path:
    clang = shutil.which("clang")
    if not clang:
        pytest.skip("clang not available")
    c_path = out_path.with_suffix(".c")
    c_path.write_text(src, encoding="utf-8")
    cmd = [clang, f"--target={target}", "-O0", "-fno-stack-protector", "-no-pie", str(c_path), "-o", str(out_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        pytest.skip(f"clang compile unavailable for {target}: {proc.stderr[:200]}")
    return out_path


@pytest.mark.integration
def test_real_r2_decompilation_cfg_and_esil(tmp_path: Path) -> None:
    if not r2_available():
        pytest.skip("radare2 not available")
    src = """
#include <stdio.h>
#include <string.h>
int handler_multi_sprintf(const char *u, int mode) {
    char b1[32], b2[64];
    if (mode == 1) {
        sprintf(b1, "p=%s", u);
        return (int)strlen(b1);
    }
    sprintf(b2, "k=%s", u);
    return (int)strlen(b2);
}
int main(void) { return handler_multi_sprintf("hi", 1); }
"""
    elf_path = _clang_mips_or_arm_compile(src, tmp_path / "target_elf")
    # Resolve symbol address via nm/readelf.
    nm_out = subprocess.run(["nm", str(elf_path)], capture_output=True, text=True, check=True).stdout
    addr = None
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == "handler_multi_sprintf":
            addr = int(parts[0], 16)
            break
    assert addr is not None
    dec = decompile_function_elf(elf_path, addr)
    assert dec["engine"] in {"angr-decompiler", "radare2-pdc"}
    try:
        import angr as _angr  # noqa: F401
        assert dec["engine"] == "angr-decompiler"
    except ImportError:
        pass
    assert "handler_multi_sprintf" in dec["pseudo_c"] or "sprintf" in dec["pseudo_c"] or "if" in dec["pseudo_c"]
    cfg = extract_cfg_and_esil(elf_path, addr)
    assert cfg["engine"] == "radare2-agfj"
    assert len(cfg["blocks"]) >= 2 and cfg["branch_count"] >= 1


@pytest.mark.integration
def test_real_angr_z3_binary_symbolic_verification_and_binary_awrp(tmp_path: Path) -> None:
    pytest.importorskip("z3")
    angr = pytest.importorskip("angr")
    assert angr is not None

    good_src = """
int repair_entry(unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3) {
    const char *s = (const char *)a1;
    unsigned int n = 0;
    if (!s) return 1;
    while (n < 24) { if (s[n] == 0) return 0; n++; }
    return 1;
}
int main(void) { return 0; }
"""
    bad_src = """
int repair_entry(unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3) {
    const char *s = (const char *)a1;
    unsigned int n = 0;
    if (!s) return 1;
    while (n < 40) { if (s[n] == 0) return 0; n++; }
    return 1;
}
int main(void) { return 0; }
"""
    good_elf = _clang_mips_or_arm_compile(good_src, tmp_path / "good_patch")
    bad_elf = _clang_mips_or_arm_compile(bad_src, tmp_path / "bad_patch")

    def _sym_addr(elf: Path, name: str) -> int:
        out = subprocess.run(["nm", str(elf)], capture_output=True, text=True, check=True).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[2] == name:
                return int(parts[0], 16)
        raise AssertionError(f"Symbol {name} missing in {elf}")

    bad_entry = _sym_addr(bad_elf, "repair_entry")
    good_entry = _sym_addr(good_elf, "repair_entry")

    bad_res = verify_patch_symbolic_diff(
        edits=[{"site": 0x401100, "primitive": {"kind": "bounds_guard", "arg_index": 1, "max_len": 40}}],
        site_contracts={0x401100: {"destination_capacity": 32, "format_prefix_bytes": 4}},
        attribution={"cwe_id": "CWE-787"},
        candidate_elf=bad_elf,
        patch_record={"implants": [{"site": 0x401100, "vaddr": bad_entry, "repair_entry_vaddr": bad_entry}]},
    )
    assert bad_res["engine"] == "angr+z3"
    assert bad_res["passed"] is False and bad_res["verdict"] == "SAT"
    assert any(t["angr_ran"] and t["vuln_witness"] for t in bad_res["binary_traces"])

    good_res = verify_patch_symbolic_diff(
        edits=[{"site": 0x401100, "primitive": {"kind": "bounds_guard", "arg_index": 1, "max_len": 24}}],
        site_contracts={0x401100: {"destination_capacity": 32, "format_prefix_bytes": 4}},
        attribution={"cwe_id": "CWE-787"},
        candidate_elf=good_elf,
        patch_record={"implants": [{"site": 0x401100, "vaddr": good_entry, "repair_entry_vaddr": good_entry}]},
    )
    assert good_res["engine"] == "angr+z3"
    assert good_res["passed"] is True and good_res["verdict"] == "UNSAT"

    if r2_available():
        awrp = extract_binary_patch_awrp(
            baseline_elf=bad_elf,
            candidate_elf=good_elf,
            patch_record={"implants": [{"site": 0x401100, "vaddr": good_entry}]},
        )
        assert awrp["binary_diff_available"] is True
        assert awrp["altered_written_regs"] or awrp["compiled_immediates"]

    fuzz = run_klaus_guided_fuzz(
        plan={"protocol": "http-ascii-get-head-port80", "outcome": "fatal_exit", "requests": [{"method": "GET", "path": "/x?a=" + "A" * 60}]},
        awrp={"branch_thresholds": [24, 28, 32], "predicate_tokens": []},
        max_requests=12,
        custom_executor=lambda c: {"fatal_exit": len(c["payload"]) > 40, "status_code": 200, "response": "ok"},
    )
    assert fuzz["passed"] is False and fuzz["novel_feedback_expansions"] >= 1


@pytest.mark.integration
def test_zero_quota_local_openai_server_multiturn_ask_chat(tmp_path: Path) -> None:
    received_lengths: list[int] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            received_lengths.append(len(body.get("messages", [])))
            turn = len(received_lengths)
            reply = {
                "thought": f"turn {turn} reasoning",
                "tool": "commit_final_verification" if turn >= 2 else "get_fault_context",
                "args": {},
            }
            resp = {
                "id": f"local-{turn}",
                "model": "local-zero-quota-sim",
                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": json.dumps(reply)}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
            }
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        cfg = {
            "project": {"path": None},
            "poc": {"path": None},
            "firmware": {"mode": True},
            "model": {
                "provider": "openai_compatible",
                "base_url": f"http://127.0.0.1:{port}/v1",
                "name": "local-zero-quota-sim",
                "api_key": "local-test-key",
                "api_key_env": "REPAIR_API_KEY",
                "request_timeout_seconds": 10,
                "max_output_tokens": 1024,
                "retries": 0,
                "stream": False,
                "total_timeout_seconds": 30,
                "reasoning_effort": None,
            },
        }
        client = ModelClient(cfg, tmp_path)
        msgs = [{"role": "user", "content": "start"}]
        r1 = client.ask_chat("turn-1", msgs, tmp_path / "t1")
        assert r1["tool"] == "get_fault_context"
        msgs.append({"role": "assistant", "content": json.dumps(r1)})
        msgs.append({"role": "user", "content": json.dumps({"ok": True})})
        r2 = client.ask_chat("turn-2", msgs, tmp_path / "t2")
        assert r2["tool"] == "commit_final_verification"
        assert received_lengths == [2, 4]  # system+user, then system+user+assistant+user
        assert (tmp_path / "model-calls.json").is_file()
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.integration
def test_real_angr_replacement_and_non_spatial_custom_c_proofs(tmp_path: Path) -> None:
    pytest.importorskip("z3")
    pytest.importorskip("angr")

    def _sym_addr(elf: Path, name: str) -> int:
        out = subprocess.run(["nm", str(elf)], capture_output=True, text=True, check=True).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[2] == name:
                return int(parts[0], 16)
        raise AssertionError(f"Symbol {name} missing in {elf}")

    # 1. bounded_copy returns 1 to skip original sink -> MUST pass UNSAT (no false benign rejection).
    bcopy_good = """
int repair_entry(unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3) {
    char *dst = (char *)a0;
    const char *src = (const char *)a1;
    unsigned int n = 0;
    if (!dst || !src) return 1;
    while (n + 1 < 16 && src[n]) { dst[n] = src[n]; n++; }
    dst[n] = 0;
    return 1;
}
int main(void) { return 0; }
"""
    bcopy_oob = """
int repair_entry(unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3) {
    char *dst = (char *)a0;
    const char *src = (const char *)a1;
    unsigned int n = 0;
    if (!dst || !src) return 1;
    while (n <= 16 && src[n]) { dst[n] = src[n]; n++; }
    dst[n] = 0;
    return 1;
}
int main(void) { return 0; }
"""
    bc_good_elf = _clang_mips_or_arm_compile(bcopy_good, tmp_path / "bcopy_good")
    bc_oob_elf = _clang_mips_or_arm_compile(bcopy_oob, tmp_path / "bcopy_oob")
    bc_good_entry = _sym_addr(bc_good_elf, "repair_entry")
    bc_oob_entry = _sym_addr(bc_oob_elf, "repair_entry")

    res_good = verify_patch_symbolic_diff(
        edits=[{"site": 0x401100, "primitive": {"kind": "bounded_copy", "arg_index": 1, "max_len": 16}}],
        site_contracts={0x401100: {"destination_capacity": 16}},
        attribution={"cwe_id": "CWE-787"},
        candidate_elf=bc_good_elf,
        patch_record={"implants": [{"site": 0x401100, "vaddr": bc_good_entry, "repair_entry_vaddr": bc_good_entry}]},
    )
    assert res_good["engine"] == "angr+z3"
    assert res_good["passed"] is True and res_good["verdict"] == "UNSAT"

    res_oob = verify_patch_symbolic_diff(
        edits=[{"site": 0x401100, "primitive": {"kind": "bounded_copy", "arg_index": 1, "max_len": 16}}],
        site_contracts={0x401100: {"destination_capacity": 16}},
        attribution={"cwe_id": "CWE-787"},
        candidate_elf=bc_oob_elf,
        patch_record={"implants": [{"site": 0x401100, "vaddr": bc_oob_entry, "repair_entry_vaddr": bc_oob_entry}]},
    )
    assert res_oob["passed"] is False and res_oob["verdict"] == "SAT"
    assert any(
        t.get("vuln_witness", {}).get("reason") == "binary_angr_replacement_oob_write"
        for t in res_oob["binary_traces"]
        if isinstance(t.get("vuln_witness"), dict)
    )

    # 2. Custom freestanding C range-based CWE-78 guard (no literal ';' in C source!) passes angr+z3 UNSAT.
    cwe78_good = """
int repair_entry(unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3) {
    const unsigned char *s = (const unsigned char *)a1;
    unsigned int i = 0;
    if (!s) return 1;
    while (i < 32 && s[i]) {
        unsigned char c = s[i];
        if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x7a))) return 1;
        i++;
    }
    return 0;
}
int main(void) { return 0; }
"""
    cwe78_bad = """
int repair_entry(unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3) {
    const unsigned char *s = (const unsigned char *)a1;
    unsigned int i = 0;
    if (!s) return 1;
    while (i < 32 && s[i]) {
        if (s[i] == 0x3b) return 1;
        i++;
    }
    return 0;
}
int main(void) { return 0; }
"""
    g78_elf = _clang_mips_or_arm_compile(cwe78_good, tmp_path / "cwe78_good")
    b78_elf = _clang_mips_or_arm_compile(cwe78_bad, tmp_path / "cwe78_bad")
    g78_entry = _sym_addr(g78_elf, "repair_entry")
    b78_entry = _sym_addr(b78_elf, "repair_entry")

    res_g78 = verify_patch_symbolic_diff(
        edits=[{"site": 0x401100, "source": cwe78_good}],
        site_contracts={0x401100: {"tainted_arg_indices": [1]}},
        attribution={"cwe_id": "CWE-78"},
        candidate_elf=g78_elf,
        patch_record={"implants": [{"site": 0x401100, "vaddr": g78_entry, "repair_entry_vaddr": g78_entry}]},
    )
    assert res_g78["passed"] is True and res_g78["verdict"] == "UNSAT"

    res_b78 = verify_patch_symbolic_diff(
        edits=[{"site": 0x401100, "source": cwe78_bad}],
        site_contracts={0x401100: {"tainted_arg_indices": [1]}},
        attribution={"cwe_id": "CWE-78"},
        candidate_elf=b78_elf,
        patch_record={"implants": [{"site": 0x401100, "vaddr": b78_entry, "repair_entry_vaddr": b78_entry}]},
    )
    assert res_b78["passed"] is False and res_b78["verdict"] == "SAT"
    assert any(
        isinstance(t.get("vuln_witness"), dict)
        and t["vuln_witness"].get("reason") == "binary_angr_allows_hazard_token"
        for t in res_b78["binary_traces"]
    )


@pytest.mark.integration
def test_streaming_sse_tool_calls_assembly_and_retry(tmp_path: Path) -> None:
    attempts = {"count": 0}

    class _StreamHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            attempts["count"] += 1
            if attempts["count"] == 1:
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                err = b'{"error":{"code":"503","message":"overloaded"}}'
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return
            chunks = [
                {"model": "sim", "choices": [{"index": 0, "delta": {"role": "assistant", "tool_calls": [{"index": 0, "id": "call_a", "type": "function", "function": {"name": "get_fault_", "arguments": ""}}]}}]},
                {"model": "sim", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"name": "context", "arguments": "{}"}}]}}]},
                {"model": "sim", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 1, "id": "call_b", "type": "function", "function": {"name": "consult_managed_rules", "arguments": '{"cwe_id":'}}]}}]},
                {"model": "sim", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 1, "function": {"arguments": '"CWE-787"}'}}]}, "finish_reason": "tool_calls"}]},
            ]
            body = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
            raw = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StreamHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        cfg = {
            "project": {"path": None},
            "poc": {"path": None},
            "firmware": {"mode": True},
            "model": {
                "provider": "openai_compatible",
                "base_url": f"http://127.0.0.1:{port}/v1",
                "name": "sim",
                "api_key": "local-key",
                "api_key_env": "REPAIR_API_KEY",
                "request_timeout_seconds": 10,
                "max_output_tokens": 512,
                "retries": 1,
                "stream": True,
                "total_timeout_seconds": 30,
                "reasoning_effort": None,
            },
        }
        client = ModelClient(cfg, tmp_path)
        reply = client.ask_chat("stream-test", [{"role": "user", "content": "hi"}], tmp_path / "st")
        assert attempts["count"] == 2
        assert len(reply["tool_calls"]) == 2
        assert reply["tool_calls"][0]["function"]["name"] == "get_fault_context"
        assert json.loads(reply["tool_calls"][1]["function"]["arguments"]) == {"cwe_id": "CWE-787"}
    finally:
        server.shutdown()
        server.server_close()


def test_interposition_diff_uses_redirect_vaddr_and_klaus_uses_post_call_vaddr(monkeypatch, tmp_path: Path):
    from repair_tool.firmware import klaus_fuzz, symbolic_diff

    base_elf = tmp_path / "base.elf"
    cand_elf = tmp_path / "cand.elf"
    base_elf.write_bytes(b"base")
    cand_elf.write_bytes(b"cand")

    # Simulate MIPS32 split_t9_jalr: word at site (0x19b4) unchanged, word at redirect_vaddr (0x19bc) modified.
    def _fake_read(path: Path, vaddr: int) -> bytes | None:
        if vaddr == 0x19B4:
            return b"\xf0\x80\x99\x8f"
        if vaddr == 0x19BC:
            return b"\x09\xf8\x20\x03" if path == base_elf else b"\x0c\x00\x0e\x00"
        return None

    monkeypatch.setattr(symbolic_diff, "_read_elf_word_at_vaddr", _fake_read)
    rows, ce = symbolic_diff._verify_binary_interposition_diff(
        base_elf,
        cand_elf,
        {0x19B4: {"site": 0x19B4, "vaddr": 0x3B60, "redirect_vaddr": 0x19BC}},
    )
    assert not ce
    assert rows == [{
        "site": 0x19B4,
        "redirect_vaddr": 0x19BC,
        "baseline_hex": "09f82003",
        "candidate_hex": "0c000e00",
        "interposed": True,
    }]

    seen_addrs: list[tuple[Path, int]] = []

    def _fake_esil(elf_path: Path | None, address: int, *, num_instructions: int = 24, timeout: float = 15.0):
        del num_instructions, timeout
        assert elf_path is not None
        seen_addrs.append((elf_path, address))
        if elf_path == base_elf:
            return [{"offset": address, "opcode": "lw r2, [r0]", "effects": {"read_regs": ["r0"], "written_regs": ["r2"], "immediates": [64], "mem_read": True, "mem_write": False}}]
        return [{"offset": address, "opcode": "mov r0, 0", "effects": {"read_regs": [], "written_regs": ["r0"], "immediates": [], "mem_read": False, "mem_write": False}}]

    monkeypatch.setattr(klaus_fuzz, "extract_instruction_window_esil", _fake_esil)
    awrp = klaus_fuzz.extract_binary_patch_awrp(
        baseline_elf=base_elf,
        candidate_elf=cand_elf,
        patch_record={"implants": [{"site": 0x19B4, "vaddr": 0x3B60, "post_call_vaddr": 0x19C4}]},
    )
    assert (base_elf, 0x19C4) in seen_addrs
    assert awrp["baseline_compared"] is True and awrp["awrp_pairs"]
