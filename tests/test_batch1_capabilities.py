"""Batch 1 capability unit tests: resident retargeting, /tmp binding, HNAP session, format strings, and template seeds."""
from __future__ import annotations

import json
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from repair_tool.firmware.equivalence_cases import generate_equivalence_cases
from repair_tool.firmware.format_string import (
    format_string_repair_guidance,
    is_format_string_payload,
    plan_has_format_string_trigger,
)
from repair_tool.firmware.http_multi_step import observe_marker
from repair_tool.firmware.plan import validate_plan
from repair_tool.firmware.profiles import generic_daemon as gd_module
from repair_tool.firmware.profiles.auto_profile import (
    build_auto_profile,
    mark_boot_trial,
    save_auto_profile,
)
from repair_tool.firmware.profiles.boot_plan import infer_boot_plan
from repair_tool.firmware.profiles.generic_daemon import GenericDaemonSupervisor
from repair_tool.firmware.profiles.registry import DeviceProfile
from repair_tool.firmware.reproduce import _marker_request_view
from repair_tool.firmware.template_seed import seed_rootfs_template_context
from repair_tool.firmware.tests import required_trigger_scenarios
from repair_tool.firmware.tests import tests_prompt as build_tests_prompt
from repair_tool.firmware.tests import validate_tests


def _elf32(*, big_endian: bool = True) -> bytes:
    endian = ">" if big_endian else "<"
    ident = b"\x7fELF" + bytes((1, 2 if big_endian else 1, 1)) + b"\0" * 9
    header = struct.pack(
        endian + "HHIIIIIHHHHHH",
        2, 8, 1, 0x400000, 52, 0, 0x1000,
        52, 32, 0, 0, 0, 0,
    )
    return ident + header + b"\0" * 12


def test_retarget_auto_profile_allows_resident_daemon(tmp_path: Path) -> None:
    from repair_tool.firmware.intake import _retarget_auto_profile

    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin/alphapd").write_bytes(_elf32(big_endian=False))
    (rootfs / "etc/init.d").mkdir(parents=True)
    (rootfs / "etc/init.d/rcS").write_text("/bin/alphapd &\n", encoding="utf-8")
    (rootfs / "www").mkdir(parents=True)
    (rootfs / "www/index.html").write_text("<html/>", encoding="utf-8")
    plan = infer_boot_plan(rootfs)
    profile = build_auto_profile(
        rootfs, plan, firmware_sha256="b" * 64,
        rehost_run_id="triage-resident", brand="dlink",
    )
    profile = mark_boot_trial(profile, {
        "schema": "boot-trial-v1", "status": "booted",
    })
    artifact = tmp_path / "auto-profile.json"
    save_auto_profile(profile, artifact)

    result = _retarget_auto_profile(rootfs, artifact, {
        "firmware": {
            "target": "bin/alphapd",
            "protocol": "http-ascii-hnap-session-port80",
            "runtime_state": [{"path": "var/run/alphapd.pid", "content": "123\n"}],
        },
    })
    assert result["target"] == "bin/alphapd"
    assert result["process_target"] == "bin/alphapd"
    assert "http-ascii-hnap-session-port80" in result["protocols"]


def test_generic_daemon_records_tmp_binding_and_observe_marker_resolves(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin/httpd").write_bytes(_elf32(big_endian=False))
    session = tmp_path / "session"
    session.mkdir(parents=True)
    profile = {
        "schema": "auto-device-profile-v1",
        "profile_name": "auto-test",
        "brand": "dlink",
        "runtime": "native-proot-mips32le",
        "architecture": "mips32le",
        "protocol": "http-ascii-get-head-port80",
        "target": "bin/httpd",
        "process_target": "bin/httpd",
        "supervisor_template": "generic-resident-http-daemon",
        "supervisor_config": {
            "argv": ["/bin/httpd"],
            "readiness_path": "/",
            "readiness_statuses": [200],
            "runtime_dirs": ["/var"],
        },
    }
    (session / "auto-profile.json").write_text(
        json.dumps(profile), encoding="utf-8",
    )
    monkeypatch.setattr(gd_module.os, "getpid", lambda: 1)
    monkeypatch.setattr(gd_module, "executable_mappings", lambda _p: ([], {}))
    sup = GenericDaemonSupervisor(rootfs, session)
    assert sup.report["guest_path_bindings"] == {"/tmp": str(session / "runtime")}
    (session / "runtime/Q").write_bytes(b"")
    (session / "report.json").write_text(json.dumps(sup.report), encoding="utf-8")
    observed = observe_marker(session, "/tmp/Q")
    assert observed["exists"] is True
    assert observed["empty"] is True


def test_hnap_session_protocol_wired_in_profile_plan_and_tests() -> None:
    profile = DeviceProfile(
        name="test/hnap", aliases=(), runtime="native-proot-mips32le",
        architecture="mips32le", protocol="http-ascii-hnap-soapaction-port80",
        target="bin/prog.cgi", supervisor_module="m", brand="dlink",
        model="test", firmware_version="1.0",
    )
    assert "http-ascii-hnap-session-port80" in profile.supported_protocols()

    plan = validate_plan({
        "analysis": "HNAP session command injection",
        "protocol": "http-ascii-hnap-session-port80",
        "outcome": "command_injection_marker",
        "marker": "/var/Q",
        "requests": [
            {
                "id": "challenge",
                "method": "POST",
                "path": "/HNAP1/Login",
                "soap_action": "http://purenetworks.com/HNAP1/Login",
                "xml_body": "<Login><Action>request</Action></Login>",
                "capture_xml": ["Challenge", "Cookie", "PublicKey"],
                "expect": "response",
                "statuses": [200],
            },
            {
                "id": "login",
                "method": "POST",
                "path": "/HNAP1/Login",
                "soap_action": "http://purenetworks.com/HNAP1/Login",
                "xml_body": "<Login><Action>login</Action><LoginPassword>{LoginPassword}</LoginPassword></Login>",
                "hmac_md5": {
                    "key": {"capture": "PublicKey"},
                    "text": "{Challenge}",
                    "into": "LoginPassword",
                },
                "expect": "response",
                "statuses": [200],
            },
            {
                "id": "trigger",
                "method": "POST",
                "path": "/HNAP1/",
                "soap_action": "http://purenetworks.com/HNAP1/SetVirtualServerSettings",
                "xml_body": "<SetVirtualServerSettings><LocalIPAddress>1.1.1.1;>/var/Q;#</LocalIPAddress></SetVirtualServerSettings>",
                "expect": "marker_created",
            },
        ],
        "confirmations": ["trigger"],
    })
    assert plan["protocol"] == "http-ascii-hnap-session-port80"

    view = _marker_request_view({
        "request": plan["requests"][1],
        "capture_xml": ["Challenge"],
        "hmac_md5": plan["requests"][1]["hmac_md5"],
    })
    assert view["soap_action"] == "http://purenetworks.com/HNAP1/Login"
    assert view["capture_xml"] == ["Challenge"]

    prompt = build_tests_prompt({"detail": [], "requests": []}, "ok", plan=plan)
    assert "http-ascii-hnap-session-port80" in prompt["instruction"]

    repro = {
        "outcome": "command_injection_marker",
        "marker": "/var/Q",
        "confirmed_ids": ["trigger"],
        "detail": [],
    }
    validated = validate_tests(
        {
            "rationale": "hnap session tests",
            "tests": [
                {
                    "id": "reg-1",
                    "kind": "regression",
                    "expect": "pass",
                    "basis": "normal login request",
                    "protocol": "http-ascii-hnap-session-port80",
                    "steps": [
                        {
                            "id": "control",
                            "method": "POST",
                            "path": "/HNAP1/",
                            "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
                            "xml_body": "<GetDeviceSettings/>",
                            "expect": "response",
                            "statuses": [200],
                        }
                    ],
                    "response": {"statuses": [200], "contains": "GetDeviceSettings"},
                },
                {
                    "id": "vuln-1",
                    "kind": "vulnerability",
                    "expect": "marker",
                    "basis": "trigger injection",
                    "protocol": "http-ascii-hnap-session-port80",
                    "marker": "/var/Q",
                    "steps": plan["requests"],
                },
                {
                    "id": "ind-1",
                    "kind": "independent",
                    "expect": "pass",
                    "basis": "benign control",
                    "protocol": "http-ascii-hnap-session-port80",
                    "steps": [
                        {
                            "id": "control",
                            "method": "POST",
                            "path": "/HNAP1/",
                            "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
                            "xml_body": "<GetDeviceSettings/>",
                            "expect": "response",
                            "statuses": [200],
                        }
                    ],
                    "response": {"statuses": [200]},
                },
            ],
        },
        required_trigger_scenarios=required_trigger_scenarios(repro, plan),
    )
    assert len(validated) == 3


def test_format_string_helpers_and_equivalence_handling() -> None:
    assert is_format_string_payload("/index.htm?a=%20&b=%2F%3A") is False
    assert is_format_string_payload("%s%s%s%n") is True

    plan = {
        "protocol": "http-ascii-auth-form-multi-step-port80",
        "outcome": "fatal_exit",
        "confirmations": ["trig"],
        "requests": [
            {
                "id": "trig",
                "method": "POST",
                "path": "/greece/rhea",
                "form": {"act": "set_sn", "sn": "%s%s%s%s%n%n"},
                "expect": "fatal_exit",
            },
        ],
    }
    assert plan_has_format_string_trigger(plan) is True
    guidance = format_string_repair_guidance(
        [{"site": 0x400f58, "site_hex": "0x00400f58", "callee": "snprintf"}],
        plan,
        None,
    )
    assert guidance is not None
    assert guidance["fault_class"] == "uncontrolled_format_string"

    eq = generate_equivalence_cases(
        {
            "protocol": "http-ascii-auth-form-multi-step-port80",
            "outcome": "fatal_exit",
            "confirmations": ["trig"],
            "requests": [
                {
                    "id": "ctrl",
                    "method": "POST",
                    "path": "/greece/rhea",
                    "form": {"act": "set_sn", "sn": "12345"},
                    "expect": "response",
                    "statuses": [200],
                },
                plan["requests"][0],
            ],
        },
        capacity=None,
    )
    assert "boundary_length" in eq["inapplicable_classes"]
    assert "capacity_not_established" not in eq["missing_reasons"]
    labels = {item["equivalence_class"] for item in eq["attack"]}
    assert "content:format_str_n" in labels
    assert "content:format_str_s" in labels


def test_template_seed_recovers_directive_tokens(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "usr/www").mkdir(parents=True)
    (rootfs / "usr/www/chkisg.htm").write_text(
        '<html><% Uy("chk-gw", "Sip"); %></html>', encoding="utf-8",
    )
    seen_queries: list[dict] = []

    def fake_seed(query: dict) -> dict:
        seen_queries.append(query)
        text = query.get("text")
        if text == "chk-gw":
            return {"matches": [{"address": 0x450000, "text": "chk-gw"}]}
        if query.get("op") == "data_references":
            return {"references": [{"vaddr": 0x410020, "kind": "gp_load"}]}
        if query.get("op") == "containing_function":
            return {"function": {"start": 0x410000, "name": "sub_410000"}}
        return {"matches": []}

    session = SimpleNamespace(controller_seed=fake_seed)
    cfg = {
        "config_path": str(tmp_path / "case.yaml"),
        "firmware": {"rootfs": str(rootfs)},
    }
    fault = {"request": {"method": "GET", "path": "/chkisg.htm?Sip=1;>/tmp/Q;"}}
    res = seed_rootfs_template_context(
        session, cfg=cfg, fault=fault, plan=None, reproduction=None,
    )
    assert res is not None
    assert res["template_files"] == ["usr/www/chkisg.htm"]
    assert "chk-gw" in res["seeded_tokens"]
    assert any(q.get("op") == "containing_function" for q in seen_queries)


def test_template_seed_recovers_binary_uy_template(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "usr/www").mkdir(parents=True)
    (rootfs / "usr/www/chkisg.htm").write_bytes(
        b"Uy\x00\x01Shenv\x00Sip\x00Ssb\x00Sgw\x00\x0e\x54\x00chk-gw \x00<html></html>"
    )
    seen_queries: list[dict] = []

    def fake_seed(query: dict) -> dict:
        seen_queries.append(query)
        text = query.get("text")
        if text == "chk-gw":
            return {"matches": [{"address": 0x428800, "text": "chk-gw"}]}
        if query.get("op") == "data_references":
            return {"references": [{"vaddr": 0x421f6c, "kind": "gp_load"}]}
        if query.get("op") == "containing_function":
            return {"function": {"start": 0x421f00, "name": "sub_421f00"}}
        return {"matches": []}

    session = SimpleNamespace(controller_seed=fake_seed)
    cfg = {
        "config_path": str(tmp_path / "case.yaml"),
        "firmware": {"rootfs": str(rootfs)},
    }
    fault = {"request": {"method": "GET", "path": "/chkisg.htm?Sip=1;>/tmp/Q;"}}
    res = seed_rootfs_template_context(
        session, cfg=cfg, fault=fault, plan=None, reproduction=None,
    )
    assert res is not None
    assert res["template_files"] == ["usr/www/chkisg.htm"]
    assert "Uy" in res["seeded_tokens"]
    assert "chk-gw" in res["seeded_tokens"]
    assert any("binary template" in item for item in res["directives"])
    assert any(q.get("op") == "containing_function" for q in seen_queries)
