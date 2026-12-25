"""Protocol driver capability and DIR-825 HTTP compatibility tests (W7)."""
from __future__ import annotations

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.protocol import (HTTP_ASCII_GET_HEAD_PORT80,
                                           HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
                                           HTTP_ASCII_HNAP_SESSION_PORT80,
                                           HTTP_ASCII_HNAP_SOAPACTION_PORT80,
                                           HTTP_ASCII_SOAP_MULTI_PORT,
                                           HTTP_GENERIC,
                                           PROTOCOL_CAPABILITY_SCHEMA,
                                           RTSP_ASCII_PORT554,
                                           UDP_ASCII_SSDP_MSEARCH_PORT1900,
                                           UDP_DHCP_PORT67,
                                           UDP_L2TP_PORT1701,
                                           UDP_NETBIOS_PORT137,
                                           UDP_SNMP_V2C_GET_PORT161,
                                           capability_report,
                                           protocol_driver, protocol_names,
                                           supports_protocol,
                                           validate_capability_report)


DRIVER = protocol_driver(HTTP_ASCII_GET_HEAD_PORT80)
FORM_DRIVER = protocol_driver(HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80)
HNAP_DRIVER = protocol_driver(HTTP_ASCII_HNAP_SOAPACTION_PORT80)


def test_registry_contains_the_registered_http_drivers() -> None:
    assert protocol_names() == (
        HTTP_ASCII_GET_HEAD_PORT80, HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        HTTP_ASCII_HNAP_SOAPACTION_PORT80, HTTP_ASCII_HNAP_SESSION_PORT80,
        HTTP_ASCII_SOAP_MULTI_PORT, UDP_ASCII_SSDP_MSEARCH_PORT1900,
        HTTP_GENERIC, RTSP_ASCII_PORT554, UDP_SNMP_V2C_GET_PORT161,
        UDP_DHCP_PORT67, UDP_L2TP_PORT1701, UDP_NETBIOS_PORT137)
    assert supports_protocol(HTTP_ASCII_GET_HEAD_PORT80)
    assert not supports_protocol(None)
    assert not supports_protocol("http-with-body")
    assert not supports_protocol("raw-tcp")
    assert not supports_protocol("udp")


def test_registry_is_closed_for_mutation() -> None:
    from repair_tool.firmware.protocol import PROTOCOL_DRIVERS

    with pytest.raises(TypeError):
        PROTOCOL_DRIVERS["udp"] = object()
    assert protocol_names() == (
        HTTP_ASCII_GET_HEAD_PORT80, HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
        HTTP_ASCII_HNAP_SOAPACTION_PORT80, HTTP_ASCII_HNAP_SESSION_PORT80,
        HTTP_ASCII_SOAP_MULTI_PORT, UDP_ASCII_SSDP_MSEARCH_PORT1900,
        HTTP_GENERIC, RTSP_ASCII_PORT554, UDP_SNMP_V2C_GET_PORT161,
        UDP_DHCP_PORT67, UDP_L2TP_PORT1701, UDP_NETBIOS_PORT137)


def test_capability_report_declares_exact_phase_one_boundaries() -> None:
    report = capability_report(HTTP_ASCII_GET_HEAD_PORT80)

    assert report == {
        "schema": PROTOCOL_CAPABILITY_SCHEMA,
        "protocol": "http",
        "methods": ["GET", "HEAD"],
        "ascii_path_only": True,
        "body": False,
        "ports": [80],
        "multi_step": False,
    }
    assert "multipart" not in report
    assert "raw_tcp" not in report
    assert "udp" not in report


def test_get_request_bytes_are_exact() -> None:
    assert DRIVER.encode_request({}) == (
        b"GET / HTTP/1.1\r\n"
        b"Host: router\r\n"
        b"Connection: close\r\n\r\n"
    )


def test_head_host_and_explicit_port_are_encoded_without_changes() -> None:
    request = {"method": "HEAD", "path": "/index.htm", "host": "router.local",
               "port": 80}
    assert DRIVER.encode_request(request) == (
        b"HEAD /index.htm HTTP/1.1\r\n"
        b"Host: router.local\r\n"
        b"Connection: close\r\n\r\n"
    )
    assert DRIVER.encode_request(request) == DRIVER.encode_request(
        {key: value for key, value in request.items() if key != "port"})


@pytest.mark.parametrize("invalid_request,message", [
    ({"method": "POST", "path": "/"}, "Requests require GET/HEAD"),
    ({"path": "no-slash"}, "Requests require GET/HEAD"),
    ({"path": "/", "port": 8080},
     "The current firmware HTTP transport supports port 80 only"),
    ({"path": "/x\r\nX: injected"}, "Path must be ASCII"),
    ({"path": "/", "host": "router\r\nX: injected"}, "Host must be ASCII"),
    ({"path": "/路由"}, "Path must be ASCII"),
    ({"path": "/", "extra": "forbidden"}, "Invalid request fields"),
])
def test_request_boundaries_reject_ambiguities(invalid_request: dict,
                                               message: str) -> None:
    with pytest.raises(RepairError) as caught:
        DRIVER.validate_request(invalid_request)

    assert caught.value.status == "preparation_failed"
    assert message in str(caught.value)


def test_form_driver_encodes_bounded_basic_auth() -> None:
    request = {
        "method": "POST",
        "path": "/setform/setSystemWireless",
        "basic_auth": {"username": "admin", "password": "admin"},
        "form": {"ConfigSystemWireless": "1", "WEPEncryption": "A"},
    }
    encoded = FORM_DRIVER.encode_request(request)

    assert b"Authorization: Basic YWRtaW46YWRtaW4=\r\n" in encoded
    assert FORM_DRIVER.validate_request(
        {"method": "GET", "path": "/", "basic_auth": {"username": "a",
                                                      "password": "b"}}) is None
    encoded = FORM_DRIVER.encode_request(
        {"method": "GET", "path": "/", "user_agent": "Mozilla/5.0"})
    assert b"User-Agent: Mozilla/5.0\r\n" in encoded
    encoded = FORM_DRIVER.encode_request(
        {"method": "GET", "path": "/",
         "basic_auth": {"username": "admin", "password": ""}})
    assert b"Authorization: Basic YWRtaW46\r\n" in encoded
    with pytest.raises(RepairError, match="basic_auth username"):
        FORM_DRIVER.validate_request(
            {"method": "GET", "path": "/", "basic_auth": {"username": "a b",
                                                          "password": "b"}})
    with pytest.raises(RepairError, match="basic_auth requires exactly"):
        FORM_DRIVER.validate_request(
            {"method": "GET", "path": "/", "basic_auth": {"username": "a"}})


def test_port_errors_keep_their_existing_semantics() -> None:
    with pytest.raises(RepairError, match="port must be an integer"):
        DRIVER.validate_request({"path": "/", "port": True})
    with pytest.raises(RepairError, match="port must be in 1..65535"):
        DRIVER.validate_request({"path": "/", "port": 0})


def test_unknown_protocol_fails_explicitly() -> None:
    with pytest.raises(RepairError) as caught:
        protocol_driver("udp")

    assert caught.value.status == "protocol_unsupported"


def test_capability_report_is_detached_and_validated() -> None:
    report = capability_report(HTTP_ASCII_GET_HEAD_PORT80)
    report["body"] = True

    with pytest.raises(RepairError, match="Protocol capability mismatch"):
        validate_capability_report(report)
    assert capability_report(HTTP_ASCII_GET_HEAD_PORT80)["body"] is False


def test_non_object_capability_report_fails_cleanly() -> None:
    with pytest.raises(RepairError, match="protocol-capability-v1"):
        validate_capability_report(None)


def test_parse_response_reuses_existing_http_parser() -> None:
    parsed = DRIVER.parse_response(
        b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nhome")
    assert parsed is not None
    assert parsed.status == 200
    assert parsed.body == b"home"


def test_form_driver_capability_is_explicit_and_bounded() -> None:
    report = capability_report(HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80)

    assert report == {
        "schema": PROTOCOL_CAPABILITY_SCHEMA,
        "protocol": "http",
        "methods": ["GET", "HEAD", "POST"],
        "ascii_path_only": True,
        "body": "form-urlencoded",
        "content_types": ["application/x-www-form-urlencoded"],
        "ports": [80],
        "multi_step": True,
        "cookie_capture_replay": True,
        "basic_auth": True,
        "max_form_fields": 32,
        "max_form_value_bytes": 4096,
        "max_body_bytes": 16384,
        "marker_kinds": ["empty_file"],
        "raw_tcp": False,
    }


def test_form_post_cookies_and_referer_are_deterministically_encoded() -> None:
    request = {
        "method": "POST",
        "path": "/apc_client_pin.cgi",
        "referer": "http://router/do_wps.asp",
        "cookies": {"uid": "0123"},
        "form": {"wps_pin": "';>/Q ;#", "empty": ""},
    }
    expected = (
        b"POST /apc_client_pin.cgi HTTP/1.1\r\n"
        b"Host: router\r\n"
        b"Referer: http://router/do_wps.asp\r\n"
        b"Cookie: uid=0123\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: 37\r\n"
        b"Connection: close\r\n\r\n"
        b"wps_pin=%27%3B%3E%2FQ%20%3B%23&empty="
    )
    assert FORM_DRIVER.encode_request(request) == expected


@pytest.mark.parametrize("invalid_request,message", [
    ({"method": "POST", "path": "/", "form": {}, "content_type": "text/plain"},
     "POST content type must be application/x-www-form-urlencoded"),
    ({"method": "POST", "path": "/"}, "POST requires a form object"),
    ({"method": "GET", "path": "/", "form": {"x": "y"}},
     "Only POST requests may carry a form body"),
    ({"method": "POST", "path": "/", "form": {"x": "y"}, "extra": 1},
     "Invalid request fields"),
    ({"method": "POST", "path": "/", "form": {"x": "y"},
      "cookies": {"bad name": "v"}}, "Cookie name must be ASCII"),
    ({"method": "POST", "path": "/", "form": {"x": "y"},
      "referer": "http://router/\r\nX: y"}, "Referer must be bounded ASCII"),
])
def test_form_driver_rejects_unapproved_shapes(invalid_request: dict,
                                                message: str) -> None:
    with pytest.raises(RepairError) as caught:
        FORM_DRIVER.validate_request(invalid_request)

    assert caught.value.status == "preparation_failed"
    assert message in str(caught.value)


def test_hnap_driver_capability_is_closed_to_soapaction() -> None:
    report = capability_report(HTTP_ASCII_HNAP_SOAPACTION_PORT80)

    assert report == {
        "schema": PROTOCOL_CAPABILITY_SCHEMA,
        "protocol": "http",
        "methods": ["POST"],
        "paths": ["/HNAP1", "/HNAP1/"],
        "ascii_path_only": True,
        "body": "xml",
        "xml_body_optional": True,
        "max_xml_body_bytes": 131072,
        "content_types": ["text/xml"],
        "ports": [80],
        "multi_step": False,
        "soap_action": "bounded-ascii",
        "soap_action_compact_repeat": True,
        "soap_action_quoted": "optional",
        "max_soap_action_bytes": 4096,
        "raw_tcp": False,
    }


def test_hnap_soapaction_is_deterministically_encoded() -> None:
    request = {
        "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
        "xml_body": "<GetDeviceSettings/>",
    }
    body = b"<GetDeviceSettings/>"

    assert HNAP_DRIVER.encode_request(request) == (
        b"POST /HNAP1 HTTP/1.1\r\n"
        b"Host: router\r\n"
        b"SOAPAction: http://purenetworks.com/HNAP1/GetDeviceSettings\r\n"
        b"Content-Type: text/xml\r\n"
        b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n" +
        b"Connection: close\r\n\r\n"
        + body
    )


def test_hnap_soapaction_quoted_form_is_opt_in() -> None:
    """Some HNAP CGI binaries only dispatch a quoted SOAPAction; the
    default keeps the archived unquoted bytes."""
    request = {
        "soap_action": "http://purenetworks.com/HNAP1/SetWanSettings",
        "soap_action_quoted": True,
        "xml_body": "<SetWanSettings/>",
    }

    encoded = HNAP_DRIVER.encode_request(request)

    assert b'SOAPAction: "http://purenetworks.com/HNAP1/SetWanSettings"\r\n' in encoded
    request.pop("soap_action_quoted")
    assert b'SOAPAction: http://purenetworks.com/HNAP1/SetWanSettings\r\n' \
        in HNAP_DRIVER.encode_request(request)
    with pytest.raises(RepairError, match="soap_action_quoted must be a boolean"):
        HNAP_DRIVER.encode_request({**request, "soap_action_quoted": "yes"})


def test_hnap_trailing_slash_path_is_encoded_verbatim() -> None:
    """lighttpd's fastcgi.server routes on ``/HNAP1/`` and answers 301 to
    the bare form, so the declared path must reach the wire unchanged."""
    request = {
        "path": "/HNAP1/",
        "soap_action": "http://purenetworks.com/HNAP1/SetWanSettings",
        "xml_body": "<SetWanSettings/>",
    }
    encoded = HNAP_DRIVER.encode_request(request)
    assert encoded.startswith(b"POST /HNAP1/ HTTP/1.1\r\n")


def test_hnap_rejects_other_paths() -> None:
    for path in ("/HNAP2", "/HNAP1/../x", "/hnap1"):
        with pytest.raises(RepairError):
            HNAP_DRIVER.validate_request({"path": path, "soap_action": "a"})

def test_hnap_compact_repeat_expands_to_a_bounded_action() -> None:
    request = {"soap_action": {
        "prefix": "http://purenetworks.com/HNAP1/GetDeviceSettings/",
        "text": "A", "count": 4000,
    }}

    raw = HNAP_DRIVER.encode_request(request)
    action = (b"http://purenetworks.com/HNAP1/GetDeviceSettings/"
              + b"A" * 4000)
    header = b"SOAPAction: " + action + b"\r\n"

    assert header in raw
    assert len(action) <= 4096


@pytest.mark.parametrize("invalid_request,message", [
    ({"method": "GET", "soap_action": "A"}, "HNAP requests require POST"),
    ({"path": "/", "soap_action": "A"}, "HNAP requests require path /HNAP1"),
    ({"soap_action": "A", "port": 8080},
     "The current firmware HTTP transport supports port 80 only"),
    ({"soap_action": "A B"}, "soap_action must be ASCII"),
    ({"soap_action": "A\r\nX: y"}, "soap_action must be ASCII"),
    ({"soap_action": "A" * 4097},
     "soap_action must be 1..4096 ASCII bytes"),
    ({"soap_action": {"text": "A", "count": 4097}},
     "soap_action repeat text/count is invalid"),
    ({"soap_action": {"prefix": "x/", "text": "A", "count": 4096}},
     "soap_action must be 1..4096 ASCII bytes"),
    ({"soap_action": "A", "xml_body": "<not-xml>"},
     "xml_body must be well-formed XML"),
    ({"soap_action": "A", "xml_body": "<!DOCTYPE x [<!ENTITY a " +
     "'b'>]><x/>"}, "xml_body cannot contain DTD or entities"),
    ({"soap_action": "A", "extra": True}, "Invalid request fields"),
])
def test_hnap_driver_rejects_arbitrary_http_surface(invalid_request: dict,
                                                    message: str) -> None:
    with pytest.raises(RepairError) as caught:
        HNAP_DRIVER.validate_request(invalid_request)

    assert caught.value.status == "preparation_failed"
    assert message in str(caught.value)
