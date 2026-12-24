"""Firmware runtime capability registry.

Authority depends on evidence of live target identity and verified rollback.
Offline disk transactions alone provide no live verification evidence.
"""
from __future__ import annotations

from copy import deepcopy
from types import MappingProxyType

from ..arch.names import (ARCHITECTURE_CAPABILITY_SCHEMA, ARM32LE,
                          MIPS32BE, MIPS32LE, architecture_names)
from ..errors import RepairError
from .capabilities import (
    matches_declaration,
    validate_any_capability_declaration,
    validate_capability_declaration,
)
from .protocol import (PROTOCOL_CAPABILITY_SCHEMA, PROTOCOL_DRIVERS, HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                       HTTP_ASCII_GET_HEAD_PORT80,
                       HTTP_ASCII_HNAP_SESSION_PORT80,
                       HTTP_ASCII_HNAP_SOAPACTION_PORT80,
                       HTTP_ASCII_SOAP_MULTI_PORT,
                       UDP_ASCII_SSDP_MSEARCH_PORT1900,
                       protocol_names)


RUNTIME_CAPABILITY_SCHEMA = "runtime-capability-v1"


NATIVE_PROOT_MIPS32BE = {
    "schema": RUNTIME_CAPABILITY_SCHEMA,
    "runtime": "native-proot-mips32be",
    "capabilities": {
        "boot": True,
        "deliver_http_get_head": True,
        "deliver_http_body": True,
        "deliver_http_form_post": True,
        "deliver_http_hnap_soapaction": True,
        "deliver_http_hnap_session": True,
        "deliver_http_soap_multi_port": True,
        "multi_step_http": True,
        "cookie_session": True,
        "side_effect_marker": True,
        "deliver_raw_tcp": False,
        "replay": True,
        "replace_target": True,
        "rollback": True,
        "target_identity": True,
        "fault_context": True,
        "transactional_mutation": True,
        "authoritative_verification": True,
    },
    "supported_architectures": [MIPS32BE],
    "supported_protocols": [HTTP_ASCII_GET_HEAD_PORT80,
                            HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                            HTTP_ASCII_HNAP_SOAPACTION_PORT80,
                            HTTP_ASCII_HNAP_SESSION_PORT80,
                            HTTP_ASCII_SOAP_MULTI_PORT,
                            UDP_ASCII_SSDP_MSEARCH_PORT1900],
    "limits": {
        "http_port": 80,
        "http_ports_vendor_declared": True,
        "request_ascii_only": True,
        "request_body": "form-urlencoded",
        "request_body_xml": True,
        "max_form_fields": 32,
        "max_form_body_bytes": 16384,
        "max_soap_action_bytes": 4096,
        "max_xml_body_bytes": 16384,
        "marker_kinds": ["empty_file"],
    },
}

NATIVE_PROOT_MIPS32LE = {
    **NATIVE_PROOT_MIPS32BE,
    "runtime": "native-proot-mips32le",
    "supported_architectures": [MIPS32LE],
}

NATIVE_PROOT_ARM32LE = {
    **NATIVE_PROOT_MIPS32BE,
    "runtime": "native-proot-arm32le",
    "supported_architectures": [ARM32LE],
}

FIRMAE = {
    "schema": RUNTIME_CAPABILITY_SCHEMA,
    "runtime": "firmae",
    "capabilities": {
        "boot": True,
        "triage": True,
        "diagnostics": True,
        "service_discovery": True,
        "deliver_http_get_head": False,
        "deliver_http_body": False,
        "deliver_raw_tcp": False,
        "replay": False,
        "replace_target": False,
        "rollback": False,
        "target_identity": False,
        "fault_context": False,
        "transactional_mutation": False,
        "authoritative_verification": False,
    },
    "supported_architectures": [],
    "supported_protocols": [],
    "limits": {
        "diagnostic_only": True,
        "authoritative_verification": False,
    },
}

FIRMAE_AUTHORITATIVE = {
    "schema": RUNTIME_CAPABILITY_SCHEMA,
    "runtime": "firmae-authoritative",
    "capabilities": {
        "boot": True,
        "diagnostics": True,
        "offline_image_transaction": True,
        "deliver_http_get_head": False,
        "deliver_http_body": False,
        "deliver_http_form_post": False,
        "deliver_raw_tcp": False,
        "side_effect_marker": False,
        "replay": False,
        "replace_target": False,
        "rollback": False,
        "target_identity": False,
        "fault_context": False,
        "transactional_mutation": False,
        "authoritative_verification": False,
    },
    "supported_architectures": [MIPS32BE, MIPS32LE, ARM32LE],
    "supported_protocols": [],
    "limits": {
        "diagnostic_only": True,
        "network_disabled": True,
        "authoritative_verification": False,
    },
}

FIRMAE_LIVE = {
    "schema": RUNTIME_CAPABILITY_SCHEMA,
    "runtime": "firmae-live",
    "capabilities": {
        "boot": True,
        "diagnostics": True,
        "offline_image_transaction": True,
        "deliver_http_get_head": True,
        "deliver_http_body": True,
        "deliver_http_form_post": True,
        "deliver_http_hnap_soapaction": True,
        "deliver_http_hnap_session": True,
        "deliver_http_soap_multi_port": True,
        "multi_step_http": True,
        "cookie_session": True,
        "side_effect_marker": True,
        "deliver_raw_tcp": False,
        "replay": True,
        "replace_target": True,
        "rollback": True,
        "target_identity": True,
        "fault_context": False,
        "transactional_mutation": True,
        "authoritative_verification": True,
    },
    "supported_architectures": [MIPS32BE, MIPS32LE, ARM32LE],
    "supported_protocols": [HTTP_ASCII_GET_HEAD_PORT80,
                            HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                            HTTP_ASCII_HNAP_SOAPACTION_PORT80,
                            HTTP_ASCII_HNAP_SESSION_PORT80,
                            HTTP_ASCII_SOAP_MULTI_PORT,
                            UDP_ASCII_SSDP_MSEARCH_PORT1900],
    "limits": {"private_netns": True, "read_only_telemetry": True,
               "target_identity": "live_file_digest"},
}

GREENHOUSE = {
    "schema": RUNTIME_CAPABILITY_SCHEMA,
    "runtime": "greenhouse",
    "capabilities": {
        "boot": False,
        "triage": True,
        "diagnostics": True,
        "single_service_rehost": True,
        "replay": True,
        "fuzz": True,
        "deliver_http_get_head": False,
        "deliver_http_body": False,
        "deliver_raw_tcp": False,
        "replace_target": False,
        "rollback": False,
        "target_identity": False,
        "fault_context": True,
        "transactional_mutation": False,
        "authoritative_verification": False,
    },
    "supported_architectures": [],
    "supported_protocols": [],
    "limits": {
        "diagnostic_only": True,
        "authoritative_verification": False,
    },
}

FIRMWELL = {
    "schema": RUNTIME_CAPABILITY_SCHEMA,
    "runtime": "firmwell",
    "capabilities": {
        "boot": True,
        "triage": True,
        "diagnostics": True,
        "service_discovery": True,
        "export_rehost": True,
        "deliver_http_get_head": False,
        "deliver_http_body": False,
        "deliver_raw_tcp": False,
        "replay": False,
        "replace_target": False,
        "rollback": False,
        "target_identity": False,
        "fault_context": False,
        "transactional_mutation": False,
        "authoritative_verification": False,
    },
    "supported_architectures": [],
    "supported_protocols": [],
    "limits": {
        "diagnostic_only": True,
        "privileged_container_required": True,
        "authoritative_verification": False,
    },
}



_RUNTIME_DEFINITIONS = {
    NATIVE_PROOT_MIPS32BE["runtime"]: NATIVE_PROOT_MIPS32BE,
    NATIVE_PROOT_MIPS32LE["runtime"]: NATIVE_PROOT_MIPS32LE,
    NATIVE_PROOT_ARM32LE["runtime"]: NATIVE_PROOT_ARM32LE,
    FIRMAE["runtime"]: FIRMAE,
    FIRMAE_AUTHORITATIVE["runtime"]: FIRMAE_AUTHORITATIVE,
    FIRMAE_LIVE["runtime"]: FIRMAE_LIVE,
    GREENHOUSE["runtime"]: GREENHOUSE,
    FIRMWELL["runtime"]: FIRMWELL,
}


def _protocol_bindings() -> dict[str, tuple[str, ...]]:
    """Bind every runtime protocol declaration to a registered driver."""
    registered = protocol_names()
    bindings: dict[str, tuple[str, ...]] = {}
    for runtime, report in _RUNTIME_DEFINITIONS.items():
        protocols = report.get("supported_protocols")
        if not isinstance(protocols, list) or not all(
                isinstance(protocol, str) for protocol in protocols):
            raise RepairError(
                "preparation_failed",
                f"Runtime {runtime!r} has malformed supported_protocols")
        missing = tuple(protocol for protocol in protocols
                        if protocol not in registered)
        if missing:
            raise RepairError(
                "protocol_unsupported",
                f"Runtime {runtime!r} declares unregistered protocols: "
                f"{list(missing)}; registered protocols: {list(registered)}")
        bindings[runtime] = tuple(protocols)
    return bindings


def _architecture_bindings() -> dict[str, tuple[str, ...]]:
    """Bind runtime architecture declarations to the closed W6 registry."""
    registered = architecture_names()
    bindings: dict[str, tuple[str, ...]] = {}
    for runtime, report in _RUNTIME_DEFINITIONS.items():
        architectures = report.get("supported_architectures")
        if not isinstance(architectures, list) or not all(
                isinstance(architecture, str) for architecture in architectures):
            raise RepairError(
                "unsupported_architecture",
                f"Runtime {runtime!r} has malformed supported_architectures")
        missing = tuple(architecture for architecture in architectures
                        if architecture not in registered)
        if missing:
            raise RepairError(
                "unsupported_architecture",
                f"Runtime {runtime!r} declares unregistered architectures: "
                f"{list(missing)}; registered architectures: {list(registered)}")
        bindings[runtime] = tuple(architectures)
    return bindings


RUNTIME_ARCHITECTURE_BINDINGS: MappingProxyType[str, tuple[str, ...]] = MappingProxyType(
    _architecture_bindings()
)


RUNTIME_PROTOCOL_BINDINGS: MappingProxyType[str, tuple[str, ...]] = MappingProxyType(
    _protocol_bindings()
)


RUNTIME_CAPABILITIES: MappingProxyType[str, dict] = MappingProxyType({
    runtime: deepcopy(report)
    for runtime, report in _RUNTIME_DEFINITIONS.items()
})


def runtime_names() -> tuple[str, ...]:
    """Return the runtime identifiers registered in declaration order."""
    return tuple(RUNTIME_CAPABILITIES)


def capability_report(runtime: str) -> dict:
    """Return an independent copy of a runtime declaration.

    Raises:
        RepairError: The runtime identifier is unknown."""
    try:
        return deepcopy(RUNTIME_CAPABILITIES[runtime])
    except (KeyError, TypeError) as exc:
        raise RepairError("unsupported_runtime",
                          f"Unsupported firmware runtime: {runtime}") from exc


def is_authoritative(runtime: str) -> bool:
    """Return whether this runtime can provide authoritative verification."""
    return bool(capability_report(runtime)["capabilities"]["authoritative_verification"])


def supports(runtime: str, capability: str) -> bool:
    """Read a named capability or raise RepairError for an unknown capability."""
    report = capability_report(runtime)
    capabilities = report["capabilities"]
    if not isinstance(capabilities, dict):
        raise RepairError("unsupported_runtime", "Malformed runtime capabilities")
    try:
        known = capability in capabilities
    except TypeError as exc:
        raise RepairError("unsupported_runtime",
                          f"Unknown runtime capability: {capability}") from exc
    if not known:
        raise RepairError("unsupported_runtime",
                          f"Unknown runtime capability: {capability}")
    return bool(capabilities[capability])


def supports_architecture(runtime: str, architecture: str) -> bool:
    """Check whether the runtime declares the supplied architecture."""
    return architecture in capability_report(runtime)["supported_architectures"]


def supports_protocol(runtime: str, protocol: str) -> bool:
    """Check whether the runtime declares the supplied protocol."""
    return protocol in capability_report(runtime)["supported_protocols"]


_matches_declaration = matches_declaration


def validate_registered_report(report: dict, schema: str) -> dict:
    """Validate a capability report against declarations of the requested kind.

    Protocol drivers can share a protocol label, so the entire declaration
    identifies a match. Architecture and runtime identifiers select a single
    declaration and retain their specific lookup errors.

    Returns:
        The original report on an exact match.

    Raises:
        RepairError: The schema, identifier or declared capability is invalid.
    """
    if not isinstance(report, dict) or report.get("schema") != schema:
        raise RepairError("preparation_failed", f"Expected {schema}")
    if schema == PROTOCOL_CAPABILITY_SCHEMA:
        return validate_any_capability_declaration(
            report,
            (driver.capability_report() for driver in PROTOCOL_DRIVERS.values()),
            schema=PROTOCOL_CAPABILITY_SCHEMA,
            kind="Protocol",
            name=report.get("protocol"),
        )
    if schema == ARCHITECTURE_CAPABILITY_SCHEMA:
        from ..arch.registry import capability_report as architecture_report

        name = report.get("architecture")
        expected = architecture_report(name)
        kind = "Architecture"
    elif schema == RUNTIME_CAPABILITY_SCHEMA:
        name = report.get("runtime")
        expected = capability_report(name)
        kind = "Runtime"
    else:
        raise RepairError("preparation_failed", f"Unknown capability schema: {schema}")
    return validate_capability_declaration(
        report, expected, schema=schema, kind=kind, name=name)


def validate_capability_report(report: dict) -> dict:
    """Return the original report after verifying its runtime declaration."""
    return validate_registered_report(report, RUNTIME_CAPABILITY_SCHEMA)
