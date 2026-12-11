"""SOAP multi-port protocol, UPnP boot inference and CGI lifecycle tests."""
from __future__ import annotations

import copy
import json
import re
import os
import struct
from pathlib import Path

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.http_multi_step import validate_steps
from repair_tool.firmware.plan import validate_plan
from repair_tool.firmware.protocol import (HTTP_ASCII_SOAP_MULTI_PORT,
                                           PROTOCOL_CAPABILITY_SCHEMA,
                                           capability_report,
                                           protocol_driver)
from repair_tool.firmware.profiles.auto_profile import (
    auto_profile_candidates, build_auto_profile, validate_auto_profile)
from repair_tool.firmware.profiles.boot_plan import (
    _vendor_prerequisites, _vendor_runtime_seed, _vendor_service_chain,
    infer_boot_plan)
from repair_tool.firmware.profiles.generic_daemon import (
    GenericDaemonSupervisor, _mathopd_server_blocks)


DRIVER = protocol_driver(HTTP_ASCII_SOAP_MULTI_PORT)
SOAP_ACTION = '"urn:schemas-upnp-org:service:WANIPConnection:1#GetStatusInfo"'
XML_BODY = '<?xml version="1.0"?><a/>'


def request(path: str = "/soap.cgi?service=WANIPConn1", **extra) -> dict:
    return {
        "method": "POST",
        "path": path,
        "host": "192.168.0.1",
        "port": 49152,
        "soap_action": SOAP_ACTION,
        "xml_body": XML_BODY,
        **extra,
    }


def test_soap_multi_port_driver_is_registered_and_closed() -> None:
    report = capability_report(HTTP_ASCII_SOAP_MULTI_PORT)
    assert report["schema"] == PROTOCOL_CAPABILITY_SCHEMA
    assert report["methods"] == ["POST"]
    assert report["ports"] == "1..65535"
    assert report["body"] == "xml"
    assert report["soap_action"] == "bounded-ascii"
    assert report["raw_tcp"] is False


def test_soap_multi_port_request_is_encoded_verbatim() -> None:
    raw = DRIVER.encode_request(request())
    body = XML_BODY.encode("ascii")
    assert raw == (
        b"POST /soap.cgi?service=WANIPConn1 HTTP/1.1\r\n"
        b"Host: 192.168.0.1\r\n"
        b"SOAPAction: " + SOAP_ACTION.encode("ascii") + b"\r\n"
        b"Content-Type: text/xml\r\n"
        b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
        b"Connection: close\r\n\r\n" + body
    )


def test_injection_path_bytes_are_not_reencoded() -> None:
    raw = DRIVER.encode_request(request("/soap.cgi?service=WANIPConn1;>Q;"))
    assert raw.startswith(b"POST /soap.cgi?service=WANIPConn1;>Q; HTTP/1.1\r\n")


@pytest.mark.parametrize("bad", [
    request(port=0), request(port=65536), request(port=True),
    request(method="GET"), request(path="soap.cgi"),
    request(soap_action=""), request(soap_action="a b"),
    request(soap_action='x;y'), request(xml_body="<a>"),
    request(xml_body="<!DOCTYPE a><a/>"), request(extra=1),
])
def test_soap_multi_port_driver_rejects_unapproved_shapes(bad: dict) -> None:
    with pytest.raises(RepairError):
        DRIVER.validate_request(bad)


def test_marker_plan_accepts_soap_multi_port_steps() -> None:
    plan = {
        "analysis": "x",
        "protocol": HTTP_ASCII_SOAP_MULTI_PORT,
        "outcome": "command_injection_marker",
        "marker": "/var/htdocs/upnp/LAN-1/Q",
        "requests": [
            {**request(), "id": "control", "expect": "marker_absent"},
            {**request("/soap.cgi?service=WANIPConn1;>Q;"),
             "id": "trigger", "expect": "marker_created"},
        ],
        "confirmations": ["trigger"],
    }
    clean = validate_plan(plan)
    assert clean["protocol"] == HTTP_ASCII_SOAP_MULTI_PORT
    assert clean["marker"] == "/var/htdocs/upnp/LAN-1/Q"
    assert [step["id"] for step in clean["requests"]] == ["control", "trigger"]
    steps = validate_steps(plan["requests"], protocol=HTTP_ASCII_SOAP_MULTI_PORT)
    assert steps[0]["soap_action"] == SOAP_ACTION
    assert steps[1]["port"] == 49152


def test_soap_step_cannot_carry_a_form_body() -> None:
    with pytest.raises(RepairError):
        validate_steps(
            [{**request(), "id": "s", "form": {"a": "b"}}],
            protocol=HTTP_ASCII_SOAP_MULTI_PORT)


# ---------------------------------------------------------------- boot plan

def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _fake_vendor_rootfs(root: Path) -> None:
    """A minimal D-Link service framework tree with a UPnP CGI."""
    _write(root, "etc/services/svchlper",
           "#!/bin/sh\nxmldbc -P /etc/services/$2.php "
           "-V START=/var/servd/$2_start.sh -V STOP=/var/servd/$2_stop.sh\n")
    _write(root, "etc/init.d/S20init",
           "image_sign=`cat /etc/config/image_sign`\n"
           "xmldb -n $image_sign -t > /dev/console &\n")
    _write(root, "etc/config/image_sign", "sign\n")
    _write(root, "etc/scripts/dbload.sh",
           "xmldbc -L /etc/defnodes/defaultvalue.xml\n")
    _write(root, "etc/defnodes/defaultvalue.xml", """<?xml version="1.0"?>
<root>
  <inet><entry><uid>INET-1</uid><addrtype>ipv4</addrtype>
    <ipv4><static>1</static><ipaddr>192.168.0.1</ipaddr></ipv4></entry></inet>
  <inf><uid>LAN-1</uid><phyinf>ETH-1</phyinf><inet>INET-1</inet><web>80</web>
    <upnp><count>1</count>
      <entry>urn:schemas-upnp-org:device:InternetGatewayDevice:1</entry>
    </upnp></inf>
  <inf><uid>BRIDGE-1</uid><phyinf>ETH-1</phyinf><web>80</web></inf>
</root>
""")
    _write(root, "etc/services/HTTP.php",
           '<? fwrite("a",$START,"xmldbc -P /etc/services/HTTP/httpcfg.php '
           '> /var/run/httpd.conf\\n");'
           'fwrite("a",$START,"httpd -f /var/run/httpd.conf\\n"); ?>')
    _write(root, "etc/services/HTTP/httpcfg.php", "Port 80\n")
    _write(root, "etc/services/UPNP.LAN-1.php",
           '<? include "/etc/services/HTTP/httpsvcs.php"; upnpsetup("LAN-1"); ?>')
    _write(root, "etc/services/HTTP/httpsvcs.php",
           'startcmd("ln -s /htdocs/cgibin /var/htdocs/upnp/LAN-1/soap.cgi");\n'
           'startcmd("service HTTP restart");\n')
    _write(root, "etc/services/LAYOUT.php",
           "startcmd('service HTTP restart');\n")
    for rel in ("usr/sbin/xmldb", "usr/sbin/xmldbc", "sbin/httpd", "htdocs/cgibin"):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_mips32le_elf())
    (root / "htdocs/upnpdevdesc").mkdir(parents=True)
    _write(root, "htdocs/upnpdevdesc/InternetGatewayDevice.xml.php", "<? ?>")


def _mips32le_elf() -> bytes:
    ident = b"\x7fELF" + bytes((1, 1, 1)) + b"\0" * 9
    header = struct.pack("<HHIIIIIHHHHHH", 2, 8, 1, 0x400000, 52, 0,
                         0x50001000, 52, 32, 0, 0, 0, 0)
    return ident + header + b"\0" * 12


def test_runtime_seed_picks_the_upnp_interface_with_a_static_address(tmp_path) -> None:
    _fake_vendor_rootfs(tmp_path)
    seed = _vendor_runtime_seed(tmp_path)["runtime_seed"]
    assert seed["interface"] == "LAN-1"
    assert seed["address"] == "192.168.0.1"
    paths = {node["path"]: node["value"] for node in seed["nodes"]}
    assert paths["/runtime/inf:1/inet/ipv4/ipaddr"] == "192.168.0.1"
    assert paths["/runtime/upnp/dev:1/deviceType"].startswith("urn:")
    assert paths["/runtime/upnp/dev:1/xmldoc:1"] == "InternetGatewayDevice.xml"


def test_prerequisites_keep_only_services_that_link_the_cgi(tmp_path) -> None:
    _fake_vendor_rootfs(tmp_path)
    result = _vendor_prerequisites(
        tmp_path, "HTTP", "LAN-1", [Path("htdocs/cgibin")])
    assert result == {"prerequisites": ["UPNP.LAN-1"]}


def test_boot_plan_attaches_daemon_launch_to_served_cgi(tmp_path) -> None:
    _fake_vendor_rootfs(tmp_path)
    plan = infer_boot_plan(
        str(tmp_path), ["htdocs/cgibin", "sbin/httpd"],
        {"htdocs/cgibin": HTTP_ASCII_SOAP_MULTI_PORT})
    candidates = auto_profile_candidates(plan)
    cgi = next(item for item in candidates if item["path"] == "htdocs/cgibin")
    assert cgi["served_by"] == "sbin/httpd"
    assert cgi["launch"]["argv"][0] == "/sbin/httpd"
    profile = build_auto_profile(
        tmp_path, plan, firmware_sha256="f" * 64, rehost_run_id="r",
        brand="dlink", candidate=cgi)
    validate_auto_profile(profile, require_boot_trial=False)
    config = profile["supervisor_config"]
    assert profile["target_lifecycle"] == "per-request-cgi"
    assert profile["process_target"] == "sbin/httpd"
    assert config["cgi_target"] == "/htdocs/cgibin"
    chain = _vendor_service_chain(tmp_path, "HTTP", [Path("htdocs/cgibin")])
    assert chain["prerequisites"] == ["UPNP.LAN-1"]
    assert chain["runtime_seed"]["interface"] == "LAN-1"


def test_parse_vendor_service_accepts_prerequisites_and_seed() -> None:
    spec = {
        "database": {"program": "/usr/sbin/xmldb", "argv": ["-n", "$s", "-t"],
                     "root_name_file": "/etc/sign"},
        "default_value": "/etc/defnodes/defaultvalue.xml",
        "name": "HTTP",
        "start_script": "/var/servd/HTTP_start.sh",
        "stop_script": "/var/servd/HTTP_stop.sh",
        "console_log": "/var/servd/vendor-console.log",
        "prerequisites": ["UPNP.LAN-1"],
        "runtime_seed": {"interface": "LAN-1", "phyinf": "ETH-1",
                         "address": "192.168.0.1",
                         "nodes": [{"path": "/runtime/inf:1/uid", "value": "LAN-1"}]},
    }
    parsed = GenericDaemonSupervisor._parse_vendor_service(spec)
    assert parsed["prerequisites"] == ["UPNP.LAN-1"]
    assert parsed["runtime_seed"]["nodes"][0]["value"] == "LAN-1"
    bad = copy.deepcopy(spec)
    bad["runtime_seed"]["nodes"][0]["path"] = "runtime/inf:1/uid"
    with pytest.raises(RuntimeError):
        GenericDaemonSupervisor._parse_vendor_service(bad)


def test_xmldb_socket_rewrite_keeps_file_length(tmp_path) -> None:
    """The socket path literal is replaced in place; offsets must not shift."""
    data = b"\0" * 32 + b"/var/run/xmldb_sock\0%s\0" + b"\0" * 8 \
        + b"/var/run/xmldb_sock\0" + b"\0" * 16
    root = tmp_path / "rootfs"
    (root / "htdocs").mkdir(parents=True)
    (root / "htdocs/cgibin").write_bytes(data)
    (root / "sbin").mkdir()
    (root / "sbin/httpd").write_bytes(data)
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.root = root
    supervisor.runtime = tmp_path / "runtime"
    supervisor.target_rel = "htdocs/cgibin"
    supervisor.process_rel = "sbin/httpd"
    supervisor.runtime_adaptations = []
    supervisor.vendor_service = {"name": "HTTP"}
    supervisor._adapt_cgi_xmldb_socket()
    patched = (root / "htdocs/cgibin").read_bytes()
    assert len(patched) == len(data)
    assert patched.count(b"/tmp/xmldb_sock") == 2
    assert patched[32:32 + 19] == b"/tmp/xmldb_sock" + b"\0" * 4
    assert patched[32 + 19:32 + 23] == b"\0%s\0"
    assert patched[:32] == data[:32] and patched[-16:] == data[-16:]
    assert [item["path"] for item in supervisor.runtime_adaptations] == [
        "/htdocs/cgibin", "/sbin/httpd"]

def test_vendor_readiness_path_uses_only_the_readiness_port_server() -> None:
    conf = """Server
{
	Port 1900
	Virtual
	{
		Control
		{
			Alias /
			Location /htdocs/upnp/docs/LAN-1
		}
	}
}

Server
{
	Port 80
	Virtual
	{
		Control
		{
			Alias /
			Location /htdocs/web
			IndexNames { index.php }
		}
		Control
		{
			Alias /goform
			Location /htdocs/mydlink
			External
			{
				/usr/sbin/phpcgi { * }
			}
		}
	}
}
"""
    supervisor = object.__new__(GenericDaemonSupervisor)
    supervisor.port = 80
    supervisor.root = Path(".")  # unused: no candidate directory is resolved
    assert _mathopd_server_blocks(conf) and len(_mathopd_server_blocks(conf)) == 2
    supervisor.root = Path(__file__).resolve().parent.parent / "repair_tool"
    # The 1900 block's location is absent from the tree; only the 80 block
    # is consulted, so the function returns None instead of raising.
    assert supervisor._vendor_readiness_path(conf) is None
    tmp = Path(__file__).resolve().parent / "_readiness_fixture"
    (tmp / "htdocs" / "web").mkdir(parents=True, exist_ok=True)
    (tmp / "htdocs" / "web" / "version.txt").write_text("1.0", encoding="utf-8")
    try:
        supervisor.root = tmp
        assert supervisor._vendor_readiness_path(conf) == "/version.txt"
    finally:
        import shutil
        shutil.rmtree(tmp)


def test_reproduce_dispatches_soap_marker_plan_to_its_own_protocol(monkeypatch) -> None:
    from repair_tool.firmware import reproduce as module
    seen = {}

    class Sentinel(Exception):
        pass

    def fake_steps(control, steps, *, protocol, phase, marker, **_kw):
        seen.update(protocol=protocol, phase=phase, marker=marker)
        raise Sentinel()

    monkeypatch.setattr(module, "execute_steps", fake_steps)
    plan = {
        "protocol": HTTP_ASCII_SOAP_MULTI_PORT, "outcome": "command_injection_marker",
        "marker": "/var/htdocs/upnp/LAN-1/Q", "requests": [], "confirmations": ["trigger"]}
    with pytest.raises(Sentinel):
        module.execute_plan(
            object(), plan, stage_dir=Path("."), exit_timeout=1.0)
    assert seen == {"protocol": HTTP_ASCII_SOAP_MULTI_PORT, "phase": "baseline",
                    "marker": "/var/htdocs/upnp/LAN-1/Q"}


def _soap_pass_control(marker: str | None) -> dict:
    step = {"id": "control", "method": "POST", "path": "/soap.cgi?service=X",
            "port": 49152, "soap_action": '"urn:a#b"', "xml_body": "<a/>",
            "expect": "marker_absent"}
    entry = {"id": "reg-control", "kind": "regression", "expect": "pass",
             "basis": "baseline control returned 500 without the marker",
             "protocol": HTTP_ASCII_SOAP_MULTI_PORT, "steps": [step],
             "response": {"statuses": [500]}}
    if marker:
        entry["marker"] = marker
    return entry


def test_pass_step_control_may_assert_marker_absent() -> None:
    from repair_tool.firmware.tests import validate_tests
    def trio(control: dict) -> dict:
        trigger = {"id": "vuln", "kind": "vulnerability", "expect": "marker",
                   "basis": "confirmed trigger", "marker": "/var/htdocs/upnp/LAN-1/Q",
                   "protocol": HTTP_ASCII_SOAP_MULTI_PORT,
                   "steps": [{**control["steps"][0], "expect": "marker_created"}]}
        return {"tests": [control, trigger,
                          {**_soap_pass_control(None), "id": "ind",
                           "kind": "independent"}]}

    clean = validate_tests(trio(_soap_pass_control("/var/htdocs/upnp/LAN-1/Q")))
    assert clean[0]["marker"] == "/var/htdocs/upnp/LAN-1/Q"
    assert clean[0]["response"]["statuses"] == [500]
    # A mixed scenario (marker_absent prefix + ordinary response) keeps the
    # marker reserved for trigger tests.
    mixed = _soap_pass_control("/var/htdocs/upnp/LAN-1/Q")
    mixed["steps"].append({**_soap_pass_control(None)["steps"][0], "id": "final",
                           "expect": "response", "statuses": [500]})
    with pytest.raises(RepairError):
        validate_tests(trio(mixed))
    with pytest.raises(RepairError):
        validate_tests(trio(_soap_pass_control("relative/Q")))


def test_pass_control_marker_reaches_the_step_runner(monkeypatch) -> None:
    from repair_tool.firmware import tests as module
    seen = {}

    class Sentinel(Exception):
        pass

    def fake_steps(control, steps, *, protocol, phase, marker,
                   final_statuses, **_kw):
        seen.update(marker=marker, final_statuses=final_statuses)
        raise Sentinel()

    monkeypatch.setattr("repair_tool.firmware.http_multi_step.execute_steps",
                        fake_steps)
    with pytest.raises(Sentinel):
        module.run_one_test(object(), _soap_pass_control("/var/htdocs/upnp/LAN-1/Q"))
    assert seen == {"marker": "/var/htdocs/upnp/LAN-1/Q",
                    "final_statuses": [500]}


def test_pass_step_control_allows_response_login_before_marker_absent() -> None:
    from repair_tool.firmware.tests import validate_tests

    def step(sid, expect, path="/formLogin.htm"):
        s = {"id": sid, "method": "GET", "path": path, "expect": expect}
        if expect == "response":
            s["statuses"] = [200]
        return s

    auth_control = {
        "id": "reg-auth-pin",
        "kind": "regression",
        "expect": "pass",
        "basis": "baseline login + short valid pin leaves /Q absent",
        "protocol": HTTP_ASCII_AUTH_FORM_MULTI_PORT80
        if "HTTP_ASCII_AUTH_FORM_MULTI_PORT80" in globals()
        else "http-ascii-auth-form-multi-step-port80",
        "marker": "/Q",
        "steps": [step("home", "response", "/"), step("login", "response"), step("ctrl", "marker_absent", "/pin.cgi")],
        "response": {"statuses": [200]},
    }
    trigger = {
        "id": "vuln-pin",
        "kind": "vulnerability",
        "expect": "marker",
        "basis": "confirmed trigger creates /Q",
        "protocol": auth_control["protocol"],
        "marker": "/Q",
        "steps": [step("home", "response", "/"), step("login", "response"), step("trig", "marker_created", "/pin.cgi")],
    }
    ind = {
        **auth_control,
        "id": "ind-home",
        "kind": "independent",
        "marker": None,
        "steps": [step("home", "response", "/")],
    }
    ind.pop("marker", None)
    clean = validate_tests({"tests": [auth_control, trigger, ind]})
    assert clean[0]["marker"] == "/Q"


def test_tests_prompt_carries_baseline_http_status() -> None:
    from repair_tool.firmware.tests import tests_prompt
    plan = {"protocol": HTTP_ASCII_SOAP_MULTI_PORT}
    prompt = tests_prompt(
        {"outcome": "command_injection_marker",
         "marker": "/var/htdocs/upnp/LAN-1/Q", "requests": [],
         "detail": [{"id": "control", "expect": "marker_absent", "status": "ok",
                     "http_status": 500,
                     "request": request()}]},
        "Operator fixed checks: 1 configured", plan)
    assert prompt["reproduction"][0]["http_status"] == 500
    assert "http_status observed" in prompt["instruction"]
    assert '"port": 49152' in prompt["instruction"]


def test_rootfs_tmp_symlink_is_materialized_for_runtime_binding(tmp_path) -> None:
    """``tmp -> var/tmp`` must not redirect the session's /tmp binding."""
    if os.name == "nt":
        pytest.skip("creating symlinks needs privilege on Windows")
    root = tmp_path / "rootfs"
    (root / "var" / "tmp").mkdir(parents=True)
    (root / "tmp").symlink_to("var/tmp", target_is_directory=True)
    GenericDaemonSupervisor._materialize_tmp_directory(root)
    assert not (root / "tmp").is_symlink()
    assert (root / "tmp").is_dir()
    assert (root / "var" / "tmp").is_dir()

def test_registration_gate_seeds_call_arguments_for_command_sink() -> None:
    """The controller fetches call_arguments itself for a command sink."""
    from repair_tool.firmware.loop import FirmwareWorkflow
    entry = {"site": 0x416208, "callee": "system"}
    fault = {"outcome": "command_injection_marker",
             "marker": {"created": True, "empty": True},
             "request": {"method": "POST", "path": "/soap.cgi?service=X;>Q;"}}
    reproduction = {"confirmed_ids": ["trigger"], "detail": [
        {"id": "trigger", "request": fault["request"]}]}
    session = type("S", (), {})()
    session.answers = []
    seeded = []
    def seed(query):
        seeded.append(query)
        session.answers.append({"query": query, "answer": {"arguments": [
            {"register": 7, "kind": "memory_load", "offset": -120}]}})
    session.controller_seed = seed
    FirmwareWorkflow._seed_command_sink_arguments(entry, fault, session)
    assert seeded == [{"op": "call_arguments", "address": 0x416208}]
    decision = FirmwareWorkflow._marker_site_evidence_eligibility(
        entry, fault, session, reproduction, None)
    assert decision["decision"] == "accepted"
    # Not re-fetched once present.
    FirmwareWorkflow._seed_command_sink_arguments(entry, fault, session)
    assert len(seeded) == 1

def test_registration_gate_accepts_stale_and_output_buffer_arguments() -> None:
    """sprintf(buf, fmt, service); system(buf): $a3 is stale, $a0 is the
    producer's output.  Both shapes still prove a request-owned fragment."""
    from repair_tool.firmware.loop import FirmwareWorkflow
    entry = {"site": 0x416208, "callee": "system"}
    fault = {"outcome": "command_injection_marker",
             "marker": {"created": True, "empty": True},
             "request": {"method": "POST", "path": "/soap.cgi?service=X;>Q;"}}
    reproduction = {"confirmed_ids": ["trigger"], "detail": [
        {"id": "trigger", "request": fault["request"]}]}
    session = type("S", (), {})()
    session.answers = [{"query": {"op": "call_arguments", "address": 0x416208},
                        "answer": {"arguments": [
                            {"register": 4, "kind": "call_output_buffer",
                             "produced_by": {"callee": "sprintf", "arguments": [
                                 {"register": 7, "kind": "memory_load"}]}},
                            {"register": 7, "kind": "clobbered_by_call",
                             "previous": {"kind": "memory_load"}}]}}]
    decision = FirmwareWorkflow._marker_site_evidence_eligibility(
        entry, fault, session, reproduction, None)
    assert decision["decision"] == "accepted"
    assert decision["chain"]["argument_shapes"] == [
        "call_output_buffer", "clobbered_by_call"]

def test_registration_gate_accepts_stack_output_buffer_with_caller_argument() -> None:
    """sprintf($sp+N, fmt, ..., caller_arg); popen($sp+N): the handler was
    invoked with the parsed request field, so the formatted sink is
    request-owned.  Mirrors a CGI entry that passes form fields as arguments."""
    from repair_tool.firmware.loop import FirmwareWorkflow
    entry = {"site": 0x400f10, "callee": "popen"}
    fault = {"outcome": "command_injection_marker",
             "marker": {"created": True, "empty": True},
             "request": {"method": "POST", "path": "/localrecording/setconf.cgi"}}
    reproduction = {"confirmed_ids": ["trigger"], "detail": [
        {"id": "trigger", "request": fault["request"]}]}
    session = type("S", (), {})()
    a0 = {"register": 4, "kind": "call_output_buffer",
           "base_register": 29, "offset": 288,
           "produced_by": {"callee": "sprintf", "arguments": [
               {"register": 4, "kind": "register_offset"},
               {"register": 5, "kind": "address", "ascii": "tool -v %s"},
               {"register": 6, "kind": "caller_argument", "argument": "$a1"},
           ]}}
    session.answers = [{"query": {"op": "call_arguments", "address": 0x400f10},
                        "answer": {"arguments": [a0], "callee": "popen"}}]
    decision = FirmwareWorkflow._marker_site_evidence_eligibility(
        entry, fault, session, reproduction, None)
    assert decision["decision"] == "accepted"
    assert decision["semantic_class"] == "marker_argument_flow"
