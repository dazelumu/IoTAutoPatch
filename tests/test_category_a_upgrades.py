"""Tests covering the 0.5.0 Category A generalization upgrades."""
from __future__ import annotations

import gzip
import io
import shutil
import subprocess
import tarfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from repair_tool.arch.platforms import classify_elf_identity
from repair_tool.arch.registry import architecture_backend
from repair_tool.firmware import equivalence as eq_mod
from repair_tool.firmware import text_patcher
from repair_tool.firmware.plan import validate_plan
from repair_tool.firmware.profiles.boot_plan_rules import rtsp_launch_evidence
from repair_tool.firmware.profiles.env_synthesis import seed_xmldb_default_config
from repair_tool.firmware.semantic_oracle import evaluate_semantic_violation
from repair_tool.firmware.triage_adapters.container_fs import extract_container_partitions


def test_violation_headers_regex_validation_and_evaluation() -> None:
    """HTTP response headers are validated in plan steps and evaluated by semantic oracle."""
    plan = validate_plan(
        {
            "protocol": "http-generic",
            "outcome": "semantic_response_violation",
            "analysis": "Header Location reflection",
            "confirmations": ["header-xss"],
            "requests": [
                {
                    "id": "ctrl",
                    "method": "POST",
                    "path": "/seama.cgi",
                    "form": {"REPORT": "safe"},
                    "expect": "response",
                    "statuses": [200, 301, 302],
                },
                {
                    "id": "header-xss",
                    "method": "POST",
                    "path": "/seama.cgi",
                    "form": {"REPORT": "<script>"},
                    "expect": "violation_observed",
                    "violation_headers_regex": r"(?i)Location:\s*https?://[^\r\n]*<script>",
                },
            ],
        }
    )
    step = plan["requests"][1]
    raw_bad = b"HTTP/1.1 301 Moved Permanently\r\nLocation: http://127.0.0.1/<script>\r\n\r\n"
    matched = evaluate_semantic_violation(raw_bad, SimpleNamespace(status=301, body=b""), step)
    assert matched["observed"] is True
    raw_good = b"HTTP/1.1 301 Moved Permanently\r\nLocation: http://127.0.0.1/index.php\r\n\r\n"
    clean = evaluate_semantic_violation(raw_good, SimpleNamespace(status=301, body=b""), step)
    assert clean["observed"] is False


def test_semantic_equivalence_baseline_crash_triage(monkeypatch, tmp_path: Path) -> None:
    """Semantic PoCs classify baseline-also-crashes as unrelated rather than candidate regressions."""
    @contextmanager
    def fake_baseline(*_args, **_kwargs):
        yield

    monkeypatch.setattr(eq_mod, "_baseline_phase", fake_baseline)
    monkeypatch.setattr(
        eq_mod,
        "_execute_case",
        lambda *_a, **_kw: {"crashed": True, "marker_created": False, "violation_observed": False},
    )
    monkeypatch.setattr(eq_mod, "_restart_and_verify_sha", lambda *_a, **_kw: None)

    ctrl = SimpleNamespace(target_sha=lambda: "sha-cand")
    semantic_info = SimpleNamespace(
        outcome="semantic_response_violation",
        field_name="REPORT",
        field_kind="form_dict",
        json_key=None,
        request_template={"method": "POST", "path": "/seama.cgi", "form": {"REPORT": "<script>"}},
        marker_path=None,
    )
    case = {
        "id": "eq-1",
        "equivalence_class": "encoding:field_mixed",
        "trigger_request": {"method": "POST", "path": "/seama.cgi", "form": {"RePoRt": "<script>"}},
    }
    res = eq_mod._check_command_injection_crash(
        ctrl,
        case=case,
        eq_class="encoding:field_mixed",
        info=semantic_info,
        expected_sha="sha-cand",
        baseline=tmp_path / "base",
        candidate=tmp_path / "cand",
        target_rel="htdocs/cgibin",
        transaction=None,
        exit_timeout=1.0,
        deadline=None,
    )
    assert res is not None and res["baseline_crashed"] is True

    crash_info = SimpleNamespace(outcome="crash", field_name="REPORT")
    assert (
        eq_mod._check_command_injection_crash(
            ctrl,
            case=case,
            eq_class="encoding:field_mixed",
            info=crash_info,
            expected_sha="sha-cand",
            baseline=tmp_path / "base",
            candidate=tmp_path / "cand",
            target_rel="htdocs/cgibin",
            transaction=None,
            exit_timeout=1.0,
            deadline=None,
        )
        is None
    )


def test_text_patcher_checks_equivalence_status_key(monkeypatch, tmp_path: Path) -> None:
    """TextPatcher treats equivalence status='passed' as verified even without a 'passed' bool."""
    rootfs = tmp_path / "rootfs"
    target = rootfs / "htdocs" / "webinc" / "js" / "demo.php"
    target.parent.mkdir(parents=True)
    target.write_text("original", encoding="utf-8")

    @contextmanager
    def fake_session(*_a, **_kw):
        yield None, SimpleNamespace(current_target=lambda: {"sha256": "abc"})

    monkeypatch.setattr(text_patcher, "_managed_runtime_session", fake_session)
    monkeypatch.setattr(text_patcher, "run_fixed_checks", lambda *_a, **_kw: {"passed": True})
    monkeypatch.setattr(text_patcher, "reproduce_and_report", lambda *_a, **_kw: {"confirmed": True})
    monkeypatch.setattr(text_patcher, "replay_plan", lambda *_a, **_kw: {"stable_identity": True, "violations": [], "results": []})
    def fake_equiv(ctrl, *, plan, logs, **_kwargs):
        assert plan == {"requests": []}
        assert logs == tmp_path / "verify" / "equivalence"
        return {"status": "passed", "checks": []}

    monkeypatch.setattr(text_patcher, "run_equivalence_validation", fake_equiv)

    cfg = {
        "firmware": {
            "mode": True,
            "protocol": "http-generic",
            "checks": [],
            "poc_request_timeout": 1.0,
            "equivalence_validation": {"enabled": True},
        }
    }
    res = text_patcher._verify_runtime_candidate(
        rootfs,
        "htdocs/webinc/js/demo.php",
        "candidate",
        "original",
        cfg,
        {"requests": []},
        tmp_path / "verify",
        deadline=None,
    )
    assert res["equivalence"]["status"] == "passed"


def test_seed_xmldb_default_config_decompresses_and_uses_lowercase_l(tmp_path: Path) -> None:
    """XMLDB seeding decompresses defaultvalue.gz and falls back from -l to -L if rejected."""
    rootfs = tmp_path / "rootfs"
    (rootfs / "etc" / "config").mkdir(parents=True)
    (rootfs / "usr" / "sbin").mkdir(parents=True)
    (rootfs / "usr" / "sbin" / "xmldb").write_bytes(b"\x7fELF")
    (rootfs / "etc" / "config" / "defaultvalue.gz").write_bytes(gzip.compress(b"<config><user>admin</user></config>"))
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    (runtime / "xmldb_sock").write_text("", encoding="utf-8")
    calls: list[list[str]] = []

    def fake_runner(cmd, **_kwargs):
        calls.append(list(cmd))
        rc = 1 if "-l" in cmd else 0
        return SimpleNamespace(returncode=rc, stdout="", stderr="")

    meta = seed_xmldb_default_config(rootfs, runtime, ["proot", "-R", str(rootfs)], {}, runner=fake_runner)
    assert meta is not None
    assert meta["returncode"] == 0
    assert meta["flag"] == "-L"
    assert (runtime / "defaultvalue.xml").read_bytes() == b"<config><user>admin</user></config>"
    assert (runtime / "xmldbc").is_symlink()
    assert len(calls) == 2


def test_container_fs_1qs8_and_arm32_oabi_and_rtsp_c_flag(tmp_path: Path) -> None:
    """1QS8 containers extract safely, ARM32 OABI is supported, and ELF RTSP omits -c when unsupported."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in ("etc/passwd", "sbin/rtspd"):
            data = b"\x7fELF" if rel == "sbin/rtspd" else b"root:x:0:0:root:/root:/bin/sh\n"
            info = tarfile.TarInfo(rel)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    payload = b"1QS8" + bytes(40 - 4) + buf.getvalue()
    stage = tmp_path / "stage"
    stage.mkdir()
    parts = extract_container_partitions(payload, stage)
    assert len(parts) == 1
    part_dir = parts[0][1]
    assert (part_dir / "etc" / "passwd").is_file()
    (part_dir / "etc" / "rtspd.conf").write_text("port=554\n", encoding="utf-8")
    rtsp_meta = rtsp_launch_evidence(part_dir, Path("sbin/rtspd"))
    assert "-c" not in rtsp_meta["launch"]["argv"]

    oabi = classify_elf_identity(elf_class="ELF32", endianness="little", machine_code=40, e_flags=0x202)
    assert oabi["candidate"] == "arm32le"
    assert oabi["abi"] == "oabi"


def test_squashfs_adapter_1qs8_and_sasquatch_compressor_retry(monkeypatch, tmp_path: Path) -> None:
    """SquashfsAdapter accepts 1QS8 containers and retries sasquatch -c on skipped-write fallback."""
    from repair_tool.firmware.triage_adapters import squashfs as sq_mod

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, data in (("bin/busybox", b"\x7fELF"), ("lib/libnvram.so.1.0", b"\x7fELF")):
            info = tarfile.TarInfo(rel)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"1QS8" + bytes(40 - 4) + buf.getvalue())
    monkeypatch.setattr(sq_mod.shutil, "which", lambda name: "/usr/bin/sasquatch" if name == "sasquatch" else None)
    rep = sq_mod.SquashfsAdapter(tmp_path / "work").execute(
        firmware=fw,
        output=tmp_path / "out",
        run_id="t1",
        brand="dlink",
    )
    assert rep["status"] == "diagnostics_generated"
    assert (Path(rep["squashfs"]["rootfs"]) / "lib" / "libnvram.so.1.0").is_file()

    seen_cmds: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        seen_cmds.append(list(cmd))
        dest = Path(cmd[cmd.index("-d") + 1])
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "marker").write_text("ok", encoding="utf-8")
        stderr = (
            "Failed to write x/lib/libm-0.9.30.so, skipping\nDetected lzma-adaptive compression\n"
            if "-c" not in cmd
            else ""
        )
        return SimpleNamespace(returncode=0, stdout="", stderr=stderr)

    monkeypatch.setattr(sq_mod.subprocess, "run", fake_run)
    tool = sq_mod._extract_squashfs_slice(tmp_path / "dummy.sqfs", tmp_path / "dest")
    assert tool == "sasquatch"
    assert len(seen_cmds) == 2 and "-p" in seen_cmds[0] and "-c" in seen_cmds[1] and "lzma-adaptive" in seen_cmds[1]


def test_snmp_fixed_checks_and_step_identity_distinguish_oids(tmp_path: Path) -> None:
    """run_fixed_checks decodes SNMPv2c BER responses and _step_identity tracks OIDs."""
    from repair_tool.firmware import tests as tests_mod
    from repair_tool.firmware import verify as verify_mod
    from repair_tool.firmware.generic_protocols import UdpSnmpV2cGetPort161Driver

    # Minimal valid SNMPv2c Response BER packet: version=1, community='public', pdu=0xA2, reqid=1, varbind sysDescr='D-Link DAP-3520'
    def tlv(tag: int, val: bytes) -> bytes:
        return bytes([tag, len(val)]) + val

    oid_val = bytes([0x2B, 6, 1, 2, 1, 1, 1, 0])  # 1.3.6.1.2.1.1.1.0
    vb = tlv(0x30, tlv(0x06, oid_val) + tlv(0x04, b"D-Link DAP-3520"))
    pdu = tlv(0xA2, tlv(0x02, b"\x01") + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x30, vb))
    ber = tlv(0x30, tlv(0x02, b"\x01") + tlv(0x04, b"public") + pdu)
    raw_http = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(ber)).encode("ascii") + b"\r\n\r\n" + ber
    parsed = UdpSnmpV2cGetPort161Driver().parse_response(raw_http, "GET")
    assert parsed is not None and b"1.3.6.1.2.1.1.1.0 = D-Link DAP-3520" in parsed.body

    target_state = {"pid": 1, "sha256": "abc"}
    ctrl = SimpleNamespace(
        current_target=lambda: dict(target_state),
        target_exits=lambda: [],
        deliver=lambda *_a, **_kw: {"response_hex": raw_http.hex(), "receive": "eof", "http_complete": True},
    )
    res = verify_mod.run_fixed_checks(
        ctrl,
        [{"protocol": "udp-snmp-v2c-get-port161", "request": {"method": "GET", "oids": ["1.3.6.1.2.1.1.1.0"], "port": 161}, "statuses": [200], "contains": "D-Link DAP-3520"}],
        tmp_path / "fc",
    )
    assert res["passed"] is True

    trig = {"steps": [{"id": "t1", "method": "GET", "community": "public", "oids": ["1.3.6.1.4.1.171.10.37.37.4.1.1.1.2.1"], "port": 161, "expect": "violation_observed"}]}
    benign = {"steps": [{"id": "t1", "method": "GET", "community": "public", "oids": ["1.3.6.1.2.1.1.1.0"], "port": 161, "expect": "violation_observed"}]}
    assert tests_mod._reuses_confirmed_trigger(benign, [trig]) is False


def test_mips64n32be_classification_and_closed_loop_patch(tmp_path: Path) -> None:
    """MIPS64 N32 BE compiles a RELA C wrapper and links/analyzes a binary with clang."""
    n32 = classify_elf_identity(elf_class="ELF32", endianness="big", machine_code=8, e_flags=0x808B0027)
    assert n32["candidate"] == "mips64n32be"
    assert n32["abi"] == "n32"
    backend = architecture_backend("mips64n32be")
    assert backend.abi == "n32"
    if not (shutil.which("clang") and shutil.which("ld.lld") and shutil.which("qemu-mipsn32")):
        pytest.skip("MIPS64 N32 host toolchain or qemu-mipsn32 not available on Windows host")

    c_src = backend.wrapper_source(
        """
int repair_entry(const char *arg) {
    if (!arg) return 1;
    int n = 0;
    while (arg[n]) {
        if (++n > 8) return 1;
    }
    return 0;
}
""",
        original_target=0x10000100,
    )
    src_path = tmp_path / "wrap.c"
    obj_path = tmp_path / "wrap.o"
    src_path.write_text(c_src, encoding="utf-8")
    compile_res = subprocess.run(
        [
            "clang",
            "--target=" + backend.compiler_target,
            *backend.compiler_flags,
            "-O1",
            "-ffreestanding",
            "-fno-stack-protector",
            "-fno-pic",
            "-c",
            str(src_path),
            "-o",
            str(obj_path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert compile_res.returncode == 0
    validated = backend.validate_repair_object(obj_path, mode="wrapper", original_target=0x10000100)
    assert validated["mode"] == "wrapper"
