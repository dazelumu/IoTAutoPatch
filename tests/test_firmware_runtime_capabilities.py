"""Runtime capability registry contracts (W5)."""
from __future__ import annotations

import pytest

from repair_tool.config import RepairError
from repair_tool.arch.names import architecture_names
from repair_tool.arch.registry import ARM32LE_BACKEND, MIPS32BE_BACKEND, MIPS32LE_BACKEND
from repair_tool.firmware.protocol import (HTTP_ASCII_GET_HEAD_PORT80,
                                           HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                                           HTTP_ASCII_HNAP_SESSION_PORT80,
                                           HTTP_ASCII_HNAP_SOAPACTION_PORT80,
                                           capability_report as protocol_capability,
                                           HTTP_ASCII_SOAP_MULTI_PORT,
                                           UDP_ASCII_SSDP_MSEARCH_PORT1900,
                                           protocol_names)
from repair_tool.firmware.runtime import (RUNTIME_CAPABILITY_SCHEMA,
                                          RUNTIME_CAPABILITIES,
                                          RUNTIME_ARCHITECTURE_BINDINGS,
                                          RUNTIME_PROTOCOL_BINDINGS,
                                          NATIVE_PROOT_MIPS32BE as NATIVE_RUNTIME_DEFINITION,
                                          NATIVE_PROOT_MIPS32LE as NATIVE_LE_RUNTIME_DEFINITION,
                                          capability_report, is_authoritative,
                                          runtime_names, supports,
                                          supports_architecture,
                                          supports_protocol,
                                          validate_capability_report)


def test_registered_runtime_names() -> None:
    assert runtime_names() == ("native-proot-mips32be", "native-proot-mips32le",
                               "native-proot-arm32le",
                               "firmae", "firmae-authoritative", "firmae-live",
                               "greenhouse", "firmwell")
    assert architecture_names() == (MIPS32BE_BACKEND.name,
                                    MIPS32LE_BACKEND.name,
                                    ARM32LE_BACKEND.name)


def test_native_dir825_runtime_is_the_current_authority() -> None:
    report = capability_report("native-proot-mips32be")
    assert report["schema"] == RUNTIME_CAPABILITY_SCHEMA
    assert report["capabilities"]["authoritative_verification"] is True
    assert report["capabilities"]["transactional_mutation"] is True
    assert report["capabilities"]["rollback"] is True
    assert report["supported_architectures"] == ["mips32be"]
    assert report["supported_protocols"] == [
        "http-ascii-get-head-port80",
        "http-ascii-auth-form-multi-step-port80",
        "http-ascii-hnap-soapaction-port80",
        "http-ascii-hnap-session-port80",
        "http-ascii-soap-multi-port",
        "udp-ascii-ssdp-msearch-port1900"]
    assert report["limits"] == {
        "http_port": 80, "http_ports_vendor_declared": True,
        "request_ascii_only": True,
        "request_body": "form-urlencoded", "request_body_xml": True,
        "max_form_fields": 32,
        "max_form_body_bytes": 16384, "max_soap_action_bytes": 4096,
        "max_xml_body_bytes": 16384,
        "marker_kinds": ["empty_file"],
    }
    assert is_authoritative("native-proot-mips32be")


def test_native_mips32le_runtime_is_authoritative() -> None:
    report = capability_report("native-proot-mips32le")
    assert report == {**NATIVE_RUNTIME_DEFINITION,
                      "runtime": "native-proot-mips32le",
                      "supported_architectures": ["mips32le"]}
    assert NATIVE_LE_RUNTIME_DEFINITION is not NATIVE_RUNTIME_DEFINITION
    assert is_authoritative("native-proot-mips32le")


@pytest.mark.parametrize("runtime", ["firmae", "firmae-authoritative", "greenhouse", "firmwell"])
def test_external_runtimes_are_diagnostic_only(runtime: str) -> None:
    report = capability_report(runtime)
    assert report["capabilities"]["diagnostics"] is True
    assert report["capabilities"]["authoritative_verification"] is False
    assert report["limits"]["diagnostic_only"] is True
    assert not is_authoritative(runtime)
    assert not supports(runtime, "replace_target")


def test_native_runtime_supports_both_registered_http_protocols() -> None:
    runtime = "native-proot-mips32be"
    assert supports(runtime, "deliver_http_get_head")
    assert supports(runtime, "deliver_http_body")
    assert supports(runtime, "deliver_http_form_post")
    assert supports(runtime, "deliver_http_hnap_soapaction")
    assert supports(runtime, "deliver_http_hnap_session")
    assert supports(runtime, "deliver_http_soap_multi_port")
    assert supports(runtime, "multi_step_http")
    assert supports(runtime, "cookie_session")
    assert supports(runtime, "side_effect_marker")
    assert not supports(runtime, "deliver_raw_tcp")
    assert supports_architecture(runtime, "mips32be")
    assert not supports_architecture(runtime, "arm32")
    assert supports_protocol(runtime, "http-ascii-get-head-port80")
    assert supports_protocol(
        runtime, HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80)
    assert supports_protocol(
        runtime, HTTP_ASCII_HNAP_SOAPACTION_PORT80)
    assert supports_protocol(runtime, HTTP_ASCII_HNAP_SESSION_PORT80)
    assert supports_protocol(runtime, HTTP_ASCII_SOAP_MULTI_PORT)
    assert supports_protocol(runtime, UDP_ASCII_SSDP_MSEARCH_PORT1900)
    assert not supports_protocol(runtime, "http-with-body")


def test_runtime_protocol_declarations_are_bound_to_registered_drivers() -> None:
    registered = protocol_names()
    for runtime in runtime_names():
        protocols = capability_report(runtime)["supported_protocols"]
        assert RUNTIME_PROTOCOL_BINDINGS[runtime] == tuple(protocols)
        assert all(protocol in registered for protocol in protocols)


def test_runtime_architecture_declarations_are_bound_to_registered_backends() -> None:
    registered = architecture_names()
    for runtime in runtime_names():
        architectures = capability_report(runtime)["supported_architectures"]
        assert RUNTIME_ARCHITECTURE_BINDINGS[runtime] == tuple(architectures)
        assert all(architecture in registered for architecture in architectures)


def test_native_runtime_limits_match_protocol_driver_capability() -> None:
    report = capability_report("native-proot-mips32be")

    assert report["supported_protocols"] == [
        HTTP_ASCII_GET_HEAD_PORT80, HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        HTTP_ASCII_HNAP_SOAPACTION_PORT80, HTTP_ASCII_HNAP_SESSION_PORT80,
        HTTP_ASCII_SOAP_MULTI_PORT, UDP_ASCII_SSDP_MSEARCH_PORT1900]
    for protocol_name in report["supported_protocols"]:
        protocol = protocol_capability(protocol_name)
        ports = protocol["ports"]
        assert report["limits"]["http_port"] == (80 if isinstance(ports, str) else ports[0])
        assert report["limits"]["request_ascii_only"] is protocol["ascii_path_only"]
    form = protocol_capability(HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80)
    assert report["limits"]["request_body"] == form["body"]
    assert report["limits"]["max_form_fields"] == form["max_form_fields"]
    assert report["limits"]["max_form_body_bytes"] == form["max_body_bytes"]
    hnap = protocol_capability(HTTP_ASCII_HNAP_SOAPACTION_PORT80)
    assert report["limits"]["max_soap_action_bytes"] == hnap["max_soap_action_bytes"]
    assert report["limits"]["http_ports_vendor_declared"] is True
    assert report["limits"]["request_body_xml"] is True


def test_runtime_registries_are_closed_and_reports_detached() -> None:
    with pytest.raises(TypeError):
        RUNTIME_CAPABILITIES["custom-runtime"] = {}
    with pytest.raises(TypeError):
        RUNTIME_PROTOCOL_BINDINGS["custom-runtime"] = ()
    with pytest.raises(TypeError):
        RUNTIME_ARCHITECTURE_BINDINGS["custom-runtime"] = ()

    NATIVE_RUNTIME_DEFINITION["supported_protocols"].append("udp")
    NATIVE_RUNTIME_DEFINITION["supported_architectures"].append("arm32")
    try:
        assert capability_report("native-proot-mips32be")["supported_protocols"] == [
            HTTP_ASCII_GET_HEAD_PORT80, HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
            HTTP_ASCII_HNAP_SOAPACTION_PORT80, HTTP_ASCII_HNAP_SESSION_PORT80,
            HTTP_ASCII_SOAP_MULTI_PORT, UDP_ASCII_SSDP_MSEARCH_PORT1900
        ]
        assert capability_report("native-proot-mips32be")["supported_architectures"] == [
            "mips32be"
        ]
    finally:
        NATIVE_RUNTIME_DEFINITION["supported_protocols"].pop()
        NATIVE_RUNTIME_DEFINITION["supported_architectures"].pop()

    report = capability_report("native-proot-mips32be")
    report["supported_protocols"].append("udp")
    report["limits"]["http_port"] = 8080
    assert capability_report("native-proot-mips32be")["supported_protocols"] == [
        HTTP_ASCII_GET_HEAD_PORT80, HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        HTTP_ASCII_HNAP_SOAPACTION_PORT80, HTTP_ASCII_HNAP_SESSION_PORT80,
        HTTP_ASCII_SOAP_MULTI_PORT, UDP_ASCII_SSDP_MSEARCH_PORT1900]
    assert capability_report("native-proot-mips32be")["limits"]["http_port"] == 80


def test_unknown_runtime_and_capability_are_rejected() -> None:
    with pytest.raises(RepairError, match="Unsupported firmware runtime"):
        capability_report("qemu-generic")
    with pytest.raises(RepairError, match="Unknown runtime capability"):
        supports("firmae", "authoritative_runtime")
    with pytest.raises(RepairError, match="Unsupported firmware runtime"):
        capability_report(["native-proot-mips32be"])
    with pytest.raises(RepairError, match="Unknown runtime capability"):
        supports("firmae", ["replace_target"])


def test_validate_rejects_changed_capability_report() -> None:
    report = capability_report("greenhouse")
    changed = {**report, "runtime": "greenhouse-copy"}
    with pytest.raises(RepairError, match="Unsupported firmware runtime"):
        validate_capability_report(changed)


def test_capability_validation_preserves_domains_and_json_types() -> None:
    from repair_tool.arch import registry
    from repair_tool.firmware import protocol, runtime

    domains = (
        (registry, registry.capability_report("mips32le")),
        (protocol, protocol.capability_report(HTTP_ASCII_GET_HEAD_PORT80)),
        (runtime, runtime.capability_report("firmae")),
    )
    for domain, report in domains:
        assert domain.validate_capability_report(report) is report
        for other, _ in domains:
            if other is not domain:
                with pytest.raises(RepairError, match="Expected"):
                    other.validate_capability_report(report)
    domains[0][1]["repair"]["redirect_encoder"] = 1
    domains[1][1]["body"] = 0
    domains[2][1]["capabilities"]["authoritative_verification"] = 0
    for domain, report in domains:
        with pytest.raises(RepairError, match="capability mismatch"):
            domain.validate_capability_report(report)
