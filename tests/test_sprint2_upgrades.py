"""Unit tests for Sprint 2 generic verification, boot-plan, and CGI upgrades."""
from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

from repair_tool.firmware import reproduce, tests
from repair_tool.firmware.http_multi_step import retryable_transport_failure
from repair_tool.firmware.profiles.boot_plan_extensions import (
    filter_writable_target_read_only_paths,
    lighttpd_extra_runtime_dirs,
    lighttpd_static_readiness_path,
    stage_init_mnt_copy,
)
from repair_tool.firmware.profiles.dlink.go_rt_ac750_1_01b03.device_supervisor import (
    GoRtAc750Supervisor,
    response_from_cgi,
    web_cgi_environment,
)
from repair_tool.firmware.profiles.registry import resolve_profile
from repair_tool.firmware.protocol import (
    HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
    HTTP_ASCII_GET_HEAD_PORT80,
    HTTP_ASCII_HNAP_SOAPACTION_PORT80,
)
from repair_tool.firmware.semantic_oracle import SEMANTIC_RESPONSE_VIOLATION


class _FakeRetryControl:
    """Minimal session stub alternating incomplete EOF once then passing."""

    def __init__(self, target_sha: str = "a" * 64) -> None:
        self.sha = target_sha
        self.restarts = 0
        self.deliveries = 0
        self.exits: list[dict] = []
        self.session = None

    def current_target(self) -> dict:
        return {"pid": 100 + self.restarts, "sha256": self.sha}

    def target_sha(self) -> str:
        return self.sha

    def target_exits(self) -> list[dict]:
        return list(self.exits)

    def restart(self, transaction: str | None = None) -> None:
        self.restarts += 1

    def deliver(self, request: dict, **kwargs) -> dict:
        self.deliveries += 1
        return {"receive": "eof", "response_hex": "", "http_complete": False}


def test_retryable_transport_failure_predicate() -> None:
    assert retryable_transport_failure({
        "passed": False,
        "stable_identity": True,
        "results": [{"id": "s1", "status": "failed", "reason": "incomplete_response", "exits": []}],
    }) is True
    assert retryable_transport_failure({
        "passed": False,
        "stable_identity": True,
        "results": [{"id": "s1", "status": "failed", "reason": "http_status_mismatch", "exits": []}],
    }) is False
    assert retryable_transport_failure({
        "passed": False,
        "stable_identity": True,
        "results": [{"id": "s1", "status": "failed", "reason": "incomplete_response", "exits": [{"pid": 1}]}],
    }) is False


def test_reproduce_semantic_retries_once_on_transient_eof(tmp_path: Path, monkeypatch) -> None:
    ctrl = _FakeRetryControl()
    calls = 0

    def fake_exec(control, requests, *, protocol, phase, marker=None, exit_timeout=10.0, deadline=None):
        nonlocal calls
        calls += 1
        if calls == 1:
            return {
                "passed": False,
                "stable_identity": True,
                "target_start": {"pid": 100, "sha256": ctrl.sha},
                "target_end": {"pid": 100, "sha256": ctrl.sha},
                "results": [{
                    "id": "trig", "expect": "violation_observed",
                    "status": "failed", "reason": "incomplete_response", "exits": [],
                }],
            }
        return {
            "passed": True,
            "stable_identity": True,
            "target_start": {"pid": 101, "sha256": ctrl.sha},
            "target_end": {"pid": 101, "sha256": ctrl.sha},
            "results": [{
                "id": "trig", "expect": "violation_observed",
                "status": "ok", "violation_observed": True, "exits": [],
            }],
        }

    monkeypatch.setattr(reproduce, "execute_steps", fake_exec)
    plan = {
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        "outcome": SEMANTIC_RESPONSE_VIOLATION,
        "confirmations": ["trig"],
        "requests": [{"id": "trig", "expect": "violation_observed", "method": "GET", "path": "/"}],
    }
    report = reproduce._execute_semantic_plan(
        ctrl, plan, stage_dir=tmp_path, exit_timeout=5.0, transaction="tx-1", deadline=None,
    )
    assert calls == 2
    assert ctrl.restarts == 1
    assert report["confirmed"] is True
    assert report["transport_retry"] == {"attempted": True, "first_attempt_failed": True}


def test_run_tests_retries_once_on_transient_eof_and_not_status_mismatch(
        tmp_path: Path, monkeypatch) -> None:
    ctrl = _FakeRetryControl()
    monkeypatch.setattr(tests, "_probe_alive", lambda *args, **kwargs: True)
    seen = 0

    def fake_exec_steps(control, steps, *, protocol, phase, marker=None,
                        final_statuses=None, exit_timeout=10.0, deadline=None):
        nonlocal seen
        seen += 1
        if seen == 1:
            return {
                "passed": False,
                "stable_identity": True,
                "results": [{
                    "id": "s1", "status": "failed", "reason": "incomplete_response",
                    "http_status": None, "statuses": [200], "exits": [], "delivery": {"receive": "eof"},
                }],
            }
        if seen == 2:
            return {
                "passed": True,
                "stable_identity": True,
                "results": [{
                    "id": "s1", "status": "ok", "reason": None,
                    "http_status": 200, "statuses": [200], "exits": [], "delivery": {"receive": "eof"},
                }],
            }
        return {
            "passed": False,
            "stable_identity": True,
            "results": [{
                "id": "s2", "status": "failed", "reason": "http_status_mismatch",
                "http_status": 403, "statuses": [200], "exits": [], "delivery": {"receive": "eof"},
            }],
        }

    import repair_tool.firmware.http_multi_step as hms
    monkeypatch.setattr(hms, "execute_steps", fake_exec_steps)

    test_list = [
        {"id": "t1", "kind": "regression", "expect": "pass",
         "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
         "steps": [{"id": "s1", "method": "GET", "path": "/"}],
         "response": {"statuses": [200], "contains": ""}},
        {"id": "t2", "kind": "regression", "expect": "pass",
         "protocol": HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
         "steps": [{"id": "s2", "method": "GET", "path": "/bad"}],
         "response": {"statuses": [200], "contains": ""}},
    ]
    out = tests.run_tests(ctrl, test_list, tmp_path / "logs", phase="candidate", baseline_sha=ctrl.sha)
    assert seen == 3
    assert ctrl.restarts == 1
    assert out[0]["passed"] is True
    assert out[0]["transport_retry_attempted"] is True
    assert out[1]["passed"] is False
    assert out[1]["reason"] == "http_status_mismatch"


def test_lighttpd_static_readiness_and_writable_ro_filter(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "www" / "css").mkdir(parents=True)
    (rootfs / "www" / "index.asp").write_text("<html>", encoding="ascii")
    (rootfs / "www" / "chklst.txt").write_text("ok", encoding="ascii")
    (rootfs / "www" / "css_router.css").write_text("body{}", encoding="ascii")
    conf = (
        'var.server_root = "/www"\n'
        'server.document-root = server_root\n'
        'cgi.assign = ( ".asp" => "/www/cgi/ssi", ".txt" => "/www/cgi/ssi" )\n'
        'graph_auth.session_dir = "/tmp/graph"\n'
    )
    assert lighttpd_static_readiness_path(rootfs, conf) == "/css_router.css"
    assert lighttpd_extra_runtime_dirs(conf) == ["/tmp/graph"]
    assert filter_writable_target_read_only_paths(
        ["/etc_ro/web", "/www", "/var/www"], "www/cgi/ssi", "sbin/lighttpd",
    ) == ["/etc_ro/web", "/var/www"]


def test_stage_init_mnt_copy(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "etc" / "rc.d").mkdir(parents=True)
    (rootfs / "etc" / "rc.d" / "rcS").write_text("#!/bin/sh\ncp -a /mnt/* /etc\n", encoding="ascii")
    (rootfs / "etc" / "keep.txt").write_text("existing", encoding="ascii")
    (rootfs / "mnt").mkdir()
    (rootfs / "mnt" / "user.db").write_text("db-data", encoding="ascii")
    (rootfs / "mnt" / "keep.txt").write_text("overwrite-attempt", encoding="ascii")
    assert stage_init_mnt_copy(rootfs) is True
    assert (rootfs / "etc" / "user.db").read_text(encoding="ascii") == "db-data"
    assert (rootfs / "etc" / "keep.txt").read_text(encoding="ascii") == "existing"


def test_gort_profile_multi_cgi_and_framing(tmp_path: Path) -> None:
    profile = resolve_profile("dlink/go-rt-ac750-reva-1.01b03")
    supported = profile.supported_protocols()
    assert HTTP_ASCII_HNAP_SOAPACTION_PORT80 in supported
    assert HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80 in supported
    assert HTTP_ASCII_GET_HEAD_PORT80 in supported

    framed_redirect = response_from_cgi(
        b"Location: https://example/index.php\n\nMoved"
    )
    assert framed_redirect.startswith(b"HTTP/1.1 302 Found\r\n")
    assert b"Content-Length: 5\r\n" in framed_redirect

    sup = object.__new__(GoRtAc750Supervisor)
    sup.root = tmp_path / "rootfs"
    (sup.root / "htdocs" / "web").mkdir(parents=True)
    cgibin = sup.root / "htdocs" / "cgibin"
    cgibin.write_bytes(b"\x7fELF")
    os.symlink("/htdocs/cgibin", sup.root / "htdocs" / "web" / "seama.cgi")
    assert sup.resolve_web_cgi_script("/seama.cgi?x=1") == "/htdocs/web/seama.cgi"
    assert sup.resolve_web_cgi_script("/../etc/passwd.cgi") is None
    env = web_cgi_environment("POST", "/seama.cgi", content_type="application/x-www-form-urlencoded", content_length=12)
    assert env["SCRIPT_FILENAME"] == "/htdocs/web/seama.cgi"
    assert env["REQUEST_METHOD"] == "POST"


def test_site_hex_accepts_8_byte_direct_jal_and_rejects_short() -> None:
    from repair_tool.firmware.propose import _site_hex

    assert _site_hex("0c10181c24840944") is True
    assert _site_hex("0c10181c2484094") is False
    assert _site_hex("0c10181c") is True
    assert _site_hex("0c1018") is False


def test_rgdb_xmldb_prestart_and_upnp_block_and_udp_driver(tmp_path: Path) -> None:
    from repair_tool.firmware.plan import validate_plan
    from repair_tool.firmware.profiles.boot_plan_extensions import (
        rgdb_mathopd_cgi_map,
        rgdb_mathopd_launch_evidence,
    )
    from repair_tool.firmware.protocol import UDP_ASCII_SSDP_MSEARCH_PORT1900, protocol_driver

    rootfs = tmp_path / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "usr" / "sbin").mkdir(parents=True)
    (rootfs / "etc" / "config").mkdir(parents=True)
    (rootfs / "etc" / "templates" / "httpd").mkdir(parents=True)
    (rootfs / "htdocs" / "upnp").mkdir(parents=True)
    (rootfs / "www").mkdir(parents=True)
    (rootfs / "www" / "index.html").write_text("ok", encoding="ascii")
    (rootfs / "sbin" / "httpd").write_bytes(b"\x7fELF" + b"\x00" * 16)
    (rootfs / "usr" / "sbin" / "xmldb").write_bytes(b"\x7fELF" + b"\x00" * 16)
    (rootfs / "usr" / "sbin" / "upnpkits").write_bytes(b"\x7fELF" + b"\x00" * 16)
    os.symlink("./upnpkits", rootfs / "usr" / "sbin" / "upnpdev")
    (rootfs / "etc" / "config" / "image_sign").write_text("dir600b_v2\n", encoding="ascii")
    (rootfs / "etc" / "templates" / "httpd" / "httpd.php").write_text("Control {}\n", encoding="ascii")
    (rootfs / "etc" / "templates" / "httpd" / "httpd_upnp.php").write_text(
        "Server { Port 1900 Address 239.255.255.250 UDPServer On External { /usr/sbin/upnpdev { * } } }\n",
        encoding="ascii",
    )

    cgi_map = rgdb_mathopd_cgi_map(rootfs)
    assert cgi_map.get("usr/sbin/upnpkits") == "sbin/httpd"

    ev = rgdb_mathopd_launch_evidence(rootfs, Path("sbin/httpd"))
    assert ev is not None
    launch = ev["launch"]
    assert launch["prestart"] == ["/usr/sbin/xmldb"]
    assert launch["prestart_args"] == {
        "/usr/sbin/xmldb": ["-n", "dir600b_v2", "-t", "-s", "/tmp/xmldb_sock", "-p", "/tmp/xmldb.pid"],
    }
    cfg = launch["runtime_state"][0]["content"]
    assert "Port 1900" in cfg and "UDPServer On" in cfg

    drv = protocol_driver(UDP_ASCII_SSDP_MSEARCH_PORT1900)
    pkt = drv.encode_request({"method": "M-SEARCH", "path": "*", "port": 1900, "st": "uuid:1"})
    assert pkt.startswith(b"M-SEARCH * HTTP/1.1\r\n") and b"ST: uuid:1\r\n" in pkt
    clean_plan = validate_plan({
        "analysis": "SSDP ST command injection",
        "protocol": UDP_ASCII_SSDP_MSEARCH_PORT1900,
        "outcome": "command_injection_marker",
        "marker": "/tmp/mrk",
        "requests": [
            {"id": "ctrl", "method": "M-SEARCH", "path": "*", "port": 1900, "st": "ssdp:all", "expect": "marker_absent"},
            {"id": "trig", "method": "M-SEARCH", "path": "*", "port": 1900, "st": "uuid:1;>/tmp/mrk", "expect": "marker_created"},
        ],
        "confirmations": ["trig"],
    })
    assert clean_plan["confirmations"] == ["trig"]


def test_unaligned_ascii_data_references_and_rodata_containing_function(tmp_path: Path) -> None:
    from repair_tool.arch.mips32 import ElfAnalysis
    from repair_tool.firmware.evidence import EvidenceLedger
    from repair_tool.firmware.query import EvidenceSession

    # Minimal MIPS32 little-endian ELF with .text (SHF_EXECINSTR) and .rodata in one PF_R|PF_X LOAD segment.
    shstr = b"\x00.text\x00.rodata\x00.shstrtab\x00"
    rodata = b"\x00/etc/templates/M-SEARCH.sh\x00"
    # .text at 0x400100: lui $a0, 0x0040; addiu $a0, $a0, 0x0201; jr $ra; nop
    # String starts at 0x400201 (after 1-byte NUL padding); "M-SEARCH" substring at 0x40020f.
    text = bytes.fromhex("4000043c" "01028424" "0800e003" "00000000")
    img = bytearray(0x400)
    img[0:52] = (
        b"\x7fELF\x01\x01\x01" + b"\x00" * 9
        + (2).to_bytes(2, "little")      # ET_EXEC
        + (8).to_bytes(2, "little")      # EM_MIPS
        + (1).to_bytes(4, "little")      # e_version
        + (0x400100).to_bytes(4, "little")
        + (52).to_bytes(4, "little")     # e_phoff
        + (0x280).to_bytes(4, "little")  # e_shoff
        + (0x50001000).to_bytes(4, "little")
        + (52).to_bytes(2, "little") + (32).to_bytes(2, "little") + (1).to_bytes(2, "little")
        + (40).to_bytes(2, "little") + (4).to_bytes(2, "little") + (3).to_bytes(2, "little")
    )
    img[52:84] = (
        (1).to_bytes(4, "little") + (0).to_bytes(4, "little")
        + (0x400000).to_bytes(4, "little") * 2
        + (0x240).to_bytes(4, "little") * 2
        + (5).to_bytes(4, "little") + (0x1000).to_bytes(4, "little")
    )
    img[0x100:0x100 + len(text)] = text
    img[0x200:0x200 + len(rodata)] = rodata
    img[0x240:0x240 + len(shstr)] = shstr
    shoff = 0x280
    # Null, .text, .rodata, .shstrtab section headers (40 bytes each)
    def shdr(name_off: int, stype: int, flags: int, addr: int, off: int, size: int) -> bytes:
        return (
            name_off.to_bytes(4, "little") + stype.to_bytes(4, "little")
            + flags.to_bytes(4, "little") + addr.to_bytes(4, "little")
            + off.to_bytes(4, "little") + size.to_bytes(4, "little")
            + (0).to_bytes(16, "little")
        )
    img[shoff:shoff + 160] = (
        shdr(0, 0, 0, 0, 0, 0)
        + shdr(1, 1, 6, 0x400100, 0x100, len(text))
        + shdr(7, 1, 2, 0x400200, 0x200, len(rodata))
        + shdr(15, 3, 0, 0, 0x240, len(shstr))
    )
    elf_path = tmp_path / "mini_mips.elf"
    elf_path.write_bytes(bytes(img))
    elf = ElfAnalysis(elf_path, byte_order="<")
    sess = EvidenceSession(EvidenceLedger(tmp_path / "ledger", elf_path), elf)

    ascii_ans = sess.handle({"op": "ascii_search", "text": "SEARCH", "limit": 10})
    m = ascii_ans["matches"][0]
    assert m["address"] == 0x400212 and m["address"] % 4 != 0
    assert m["string_start"] == 0x400201
    assert "/etc/templates/M-SEARCH.sh" in m["preview"]

    ref_ans = sess.handle({"op": "data_references", "address": m["address"], "limit": 10})
    assert ref_ans["total"] == 1
    assert ref_ans["resolved_string_start"] == 0x400201
    assert ref_ans["references"][0]["vaddr"] == 0x400100

    ro_fn = sess.handle({"op": "containing_function", "address": 0x400204})
    assert ro_fn["found"] is False and ro_fn["function"] is None
    tx_fn = sess.handle({"op": "containing_function", "address": 0x400104})
    assert tx_fn["found"] is True and tx_fn["function"]["start"] == 0x400100


def test_marker_nomination_and_deferred_recovery_gate() -> None:
    from repair_tool.firmware.loop import FirmwareWorkflow

    _Harness = FirmwareWorkflow

    sig = _Harness._marker_request_signature({
        "method": "M-SEARCH", "path": "*", "st": "uuid:1;>/tmp/mrk",
    })
    assert sig is not None and "http_st" in sig

    fault = {
        "outcome": "command_injection_marker",
        "marker": {"created": True},
        "request": {"method": "GET", "path": "/chkisg.htm?Sip=1"},
    }
    plan = {"requests": [{"id": "trig", "method": "GET", "path": "/chkisg.htm?Sip=1;>/tmp/m", "expect": "marker_created"}]}

    class _Sess:
        answers = [{
            "query": {"op": "call_arguments", "site": 0x42207C},
            "answer": {"site": 0x42207C, "arguments": [{"register": 4, "kind": "register_offset", "base_register": 29}]},
        }]

    elig = _Harness._marker_site_evidence_eligibility(
        {"site": 0x42207C, "callee": "popen"}, fault, _Sess(), None, plan,
    )
    assert elig["decision"] == "accepted" and elig["semantic_class"] == "marker_argument_flow"

    class _GpSess:
        answers = [
            {"query": {"op": "ascii_search", "text": "HTTP_ST"}, "answer": {"matches": [{"address": 0x417F14, "string_start": 0x417F14}]}},
            {"query": {"op": "data_references", "address": 0x417F14}, "answer": {"address": 0x417F14, "references": [{"kind": "gp_base_addend", "offset_vaddr": 0x405B84, "vaddr": 0x405B84}]}},
            {"query": {"op": "containing_function", "address": 0x405B84}, "answer": {"function": {"start": 0x405B00, "end": 0x405E20}}},
            {"query": {"op": "function_calls", "address": 0x405B00}, "answer": {"calls": [{"vaddr": 0x405DFC}]}},
            {"query": {"op": "disassemble", "address": 0x405DFC}, "answer": {"window": {"start": 0x405DEC, "end": 0x405E10, "instructions": [{"vaddr": 0x405DFC}]}}},
        ]

    gp_elig = _Harness._marker_site_evidence_eligibility(
        {"site": 0x405DFC, "callee": "lxmldbc_system"},
        {"outcome": "command_injection_marker", "marker": {"created": True}, "request": {"method": "M-SEARCH", "path": "*", "st": "x"}},
        _GpSess(),
        None,
        {"requests": [{"id": "trig", "method": "M-SEARCH", "path": "*", "st": "uuid:1;>/tmp/m", "expect": "marker_created"}]},
    )
    assert gp_elig["decision"] == "accepted" and gp_elig["semantic_class"] == "marker_request_chain"

    deferred = {0x406330: {"missing": ["confirmed_request_string"], "entry": {"site": 0x406330}}}
    assert _Harness._registration_recovery_gate({"op": "ascii_search", "text": "HTTP_ST"}, deferred, []) is None
    assert _Harness._registration_recovery_gate({"op": "call_arguments", "site": 0x406330}, deferred, []) is None
    assert _Harness._registration_recovery_gate({"op": "containing_function", "address": 0x405B84}, deferred, []) is None


def test_mips_o32_stack_argument_recovery_and_forwarding(tmp_path: Path) -> None:
    import struct
    from repair_tool.arch.mips32 import ElfAnalysis
    from repair_tool.firmware.implant import _wrapper_source

    # Little-endian MIPS32 function at 0x400100:
    #   addiu $sp, $sp, -40           (0x27bdffd8)
    #   sw    $gp, 16($sp)            (0xafbc0010) -- PIC .cprestore, NOT 5th arg!
    #   addiu $t0, $zero, 111         (0x2408006f)
    #   sw    $t0, 16($sp)            (0xafa80010) -- 5th stack arg for first call
    #   jal   0x400140                (0x0c100050)
    #   nop                           (0x00000000)
    #   move  $s0, $a1                (0x00a08021) -- preserved caller arg $a1 in $s0
    #   addiu $t1, $zero, 222         (0x240900de)
    #   sw    $s0, 16($sp)            (0xafb00010) -- 5th stack arg for second call (site 0x40012c)
    #   sw    $t1, 20($sp)            (0xafa90014) -- 6th stack arg for second call
    #   jal   0x400140                (0x0c100050) -- target site at 0x400128
    #   nop                           (0x00000000)
    #   addiu $sp, $sp, 40            (0x27bd0028)
    #   jr    $ra                     (0x03e00008)
    #   nop                           (0x00000000)
    words = [
        0x27BDFFD8, 0xAFBC0010, 0x2408006F, 0xAFA80010,
        0x0C100050, 0x00000000, 0x00A08021, 0x240900DE,
        0xAFB00010, 0xAFA90014, 0x0C100050, 0x00000000,
        0x27BD0028, 0x03E00008, 0x00000000, 0x00000000,
        0x03E00008, 0x00000000,
    ]
    text = b"".join(struct.pack("<I", w) for w in words)
    shstr = b"\x00.text\x00.shstrtab\x00"
    img = bytearray(0x400)
    img[0:52] = (
        b"\x7fELF\x01\x01\x01" + b"\x00" * 9
        + (2).to_bytes(2, "little") + (8).to_bytes(2, "little")
        + (1).to_bytes(4, "little") + (0x400100).to_bytes(4, "little")
        + (52).to_bytes(4, "little") + (0x280).to_bytes(4, "little")
        + (0x50001000).to_bytes(4, "little")
        + (52).to_bytes(2, "little") + (32).to_bytes(2, "little") + (1).to_bytes(2, "little")
        + (40).to_bytes(2, "little") + (3).to_bytes(2, "little") + (2).to_bytes(2, "little")
    )
    img[52:84] = (
        (1).to_bytes(4, "little") + (0).to_bytes(4, "little")
        + (0x400000).to_bytes(4, "little") * 2
        + (0x240).to_bytes(4, "little") * 2
        + (5).to_bytes(4, "little") + (0x1000).to_bytes(4, "little")
    )
    img[0x100:0x100 + len(text)] = text
    img[0x240:0x240 + len(shstr)] = shstr

    def shdr(name_off: int, stype: int, flags: int, addr: int, off: int, size: int) -> bytes:
        return (
            name_off.to_bytes(4, "little") + stype.to_bytes(4, "little")
            + flags.to_bytes(4, "little") + addr.to_bytes(4, "little")
            + off.to_bytes(4, "little") + size.to_bytes(4, "little")
            + (0).to_bytes(16, "little")
        )

    img[0x280:0x280 + 120] = (
        shdr(0, 0, 0, 0, 0, 0)
        + shdr(1, 1, 6, 0x400100, 0x100, 0x40)
        + shdr(7, 3, 0, 0, 0x240, len(shstr))
    )
    elf_path = tmp_path / "stack_args.elf"
    elf_path.write_bytes(bytes(img))
    elf = ElfAnalysis(elf_path, byte_order="<")

    args = elf.call_arguments(0x400128)["arguments"]
    assert len(args) == 6
    assert args[4]["stack_offset"] == 16 and args[4]["name"] == "$a4_stack_16"
    assert args[4]["kind"] == "caller_argument" and args[4]["argument"] == "$a1"
    assert args[5]["stack_offset"] == 20 and args[5]["kind"] == "immediate" and args[5]["value"] == 222

    # Ensure uninitialized/cprestore sw $gp, 16($sp) alone is not mistaken for a 5th stack arg
    direct_src = _wrapper_source(
        "int repair_entry(int a0, int a1, int a2, int a3, int a4, int a5) { return a4 == 0; }",
        original_target=0x400140,
        byte_order="<",
    )
    indirect_src = _wrapper_source(
        "int repair_entry(int a0, int a1, int a2, int a3, int a4, int a5) { return a5 == 0; }",
        byte_order=">",
    )
    for src in (direct_src, indirect_src):
        assert '"addiu $sp, $sp, -56\\n\\t"' in src
        assert '"lw $t0, 72($sp)\\n\\t"' in src and '"sw $t0, 16($sp)\\n\\t"' in src
        assert '"lw $t0, 76($sp)\\n\\t"' in src and '"sw $t0, 20($sp)\\n\\t"' in src


def test_ssdp_st_equivalence_generation_encodes_all_cases() -> None:
    from repair_tool.firmware.equivalence_cases import generate_equivalence_cases
    from repair_tool.firmware.udp_protocol import UDP_ASCII_SSDP_MSEARCH_PORT1900, UDP_ASCII_SSDP_MSEARCH_PORT1900_DRIVER

    plan = {
        "protocol": UDP_ASCII_SSDP_MSEARCH_PORT1900,
        "outcome": "command_injection_marker",
        "marker": "/tmp/mrk_ssdp",
        "requests": [
            {"id": "ctrl_benign", "method": "M-SEARCH", "path": "*", "port": 1900, "st": "ssdp:all", "expect": "marker_absent"},
            {"id": "trig_cmd", "method": "M-SEARCH", "path": "*", "port": 1900, "st": "uuid:1;>/tmp/mrk_ssdp", "expect": "marker_created"},
        ],
        "confirmations": ["trig_cmd"],
    }
    bundle = generate_equivalence_cases(plan, sibling_fields=["MX"])
    assert "content:utf8_multi" in bundle["inapplicable_classes"]
    assert "content:nul_byte" in bundle["inapplicable_classes"]
    assert "cmd_injection:cmd_newline" in bundle["inapplicable_classes"]
    assert "sibling_migration" in bundle["inapplicable_classes"]
    for case in bundle["attack"] + bundle["normal"]:
        ssdp_req = {k: v for k, v in case["trigger_request"].items() if k not in {"id", "expect"}}
        datagram = UDP_ASCII_SSDP_MSEARCH_PORT1900_DRIVER.encode_request(ssdp_req)
        assert datagram.startswith(b"M-SEARCH * HTTP/1.1\r\n")
        assert case["trigger_request"]["st"] != ""
