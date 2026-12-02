"""HNAP session (challenge/response login) protocol contract."""
from __future__ import annotations

import hmac as _hmac
import hashlib

import pytest

from repair_tool.config import RepairError
from repair_tool.firmware.http_multi_step import (
    _capture_xml_values, _hmac_md5_hex, validate_steps)
from repair_tool.firmware.plan import validate_plan
from repair_tool.firmware.protocol import (
    HTTP_ASCII_HNAP_SESSION_PORT80, capability_report, protocol_driver)
from repair_tool.firmware.protocol import HTTP_ASCII_HNAP_SOAPACTION_PORT80
from repair_tool.firmware.verify import run_fixed_checks


def test_capability_declares_multi_step_and_login_path():
    report = capability_report(HTTP_ASCII_HNAP_SESSION_PORT80)

    assert report["multi_step"] is True
    assert report["paths"] == ["/HNAP1/", "/HNAP1/Login"]
    assert report["ports"] == [80]
    assert report["capture_xml"] == "optional"
    assert report["hmac_md5"] == "optional"


def test_encode_carries_cookie_and_hnap_auth():
    driver = protocol_driver(HTTP_ASCII_HNAP_SESSION_PORT80)
    encoded = driver.encode_request({
        "path": "/HNAP1/",
        "soap_action": "http://purenetworks.com/HNAP1/SetWanSettings",
        "soap_action_quoted": True,
        "cookies": {"uid": "abc123"},
        "hnap_auth": "DEADBEEF 123",
        "xml_body": "<SetWanSettings/>",
    })

    assert encoded.startswith(b"POST /HNAP1/ HTTP/1.1\r\n")
    assert b'SOAPAction: "http://purenetworks.com/HNAP1/SetWanSettings"\r\n' in encoded
    assert b"HNAP_AUTH: DEADBEEF 123\r\n" in encoded
    assert b"Cookie: uid=abc123\r\n" in encoded


def test_login_path_is_reachable_for_session_driver():
    driver = protocol_driver(HTTP_ASCII_HNAP_SESSION_PORT80)
    driver.validate_request({
        "path": "/HNAP1/Login",
        "soap_action": "http://purenetworks.com/HNAP1/Login",
        "xml_body": "<Login/>",
    })
    with pytest.raises(RepairError, match="HNAP session requests require"):
        driver.validate_request({
            "path": "/HNAP1/Other",
            "soap_action": "http://purenetworks.com/HNAP1/Login",
            "xml_body": "<Login/>",
        })


def test_cookie_and_auth_values_reject_header_injection():
    driver = protocol_driver(HTTP_ASCII_HNAP_SESSION_PORT80)
    base = {
        "path": "/HNAP1/",
        "soap_action": "http://purenetworks.com/HNAP1/Login",
        "xml_body": "<Login/>",
    }
    with pytest.raises(RepairError, match="Invalid cookie pair"):
        driver.validate_request({**base, "cookies": {"uid": "a\r\nX: y"}})
    with pytest.raises(RepairError, match="Invalid HNAP_AUTH value"):
        driver.validate_request({**base, "hnap_auth": "a\r\nInjected: 1"})


def test_login_flow_validates_and_derives_hmac():
    steps = [
        {
            "id": "login_request",
            "path": "/HNAP1/Login",
            "soap_action": "http://purenetworks.com/HNAP1/Login",
            "soap_action_quoted": True,
            "xml_body": "<Login><Action>request</Action><Username>admin</Username>"
                        "<LoginPassword></LoginPassword><Captcha></Captcha></Login>",
            "capture_cookies": True,
            "capture_xml": ["Challenge", "PublicKey"],
            "statuses": [200],
        },
        {
            "id": "login_submit",
            "path": "/HNAP1/Login",
            "soap_action": "http://purenetworks.com/HNAP1/Login",
            "soap_action_quoted": True,
            "hmac_md5": {
                "key": {"capture": "PublicKey"},
                "text": "secret{Challenge}",
                "into": "LoginPassword",
            },
            "xml_body": "<Login><Action>login</Action><Username>admin</Username>"
                        "<LoginPassword>{LoginPassword}</LoginPassword>"
                        "<Captcha></Captcha></Login>",
            "statuses": [200],
        },
    ]

    clean = validate_steps(steps, protocol=HTTP_ASCII_HNAP_SESSION_PORT80)

    assert clean[0]["capture_xml"] == ["Challenge", "PublicKey"]
    assert clean[1]["hmac_md5"]["into"] == "LoginPassword"


def test_hmac_matches_reference_vector():
    expected = _hmac.new(b"key", b"secretchallenge",
                         hashlib.md5).hexdigest().upper()
    assert _hmac_md5_hex("key", "secretchallenge") == expected


def test_capture_xml_extracts_declared_tags_only():
    body = (b"<LoginResponse><LoginResult>OK</LoginResult>"
            b"<Challenge>abc</Challenge>"
            b"<PublicKey>k</PublicKey></LoginResponse>")
    assert _capture_xml_values(body, ["Challenge", "PublicKey", "Missing"]) == {
        "Challenge": "abc", "PublicKey": "k"}


def test_hmac_text_cannot_reference_uncaptured_value():
    with pytest.raises(RepairError, match="uncaptured value"):
        validate_steps([{
            "id": "login_submit",
            "path": "/HNAP1/Login",
            "soap_action": "http://purenetworks.com/HNAP1/Login",
            "hmac_md5": {"key": "k", "text": "x{Challenge}", "into": "P"},
            "xml_body": "<Login/>",
        }], protocol=HTTP_ASCII_HNAP_SESSION_PORT80)


def test_session_plan_requires_fatal_exit_outcome():
    plan = {
        "protocol": HTTP_ASCII_HNAP_SESSION_PORT80,
        "analysis": "login then trigger",
        "requests": [
            {"id": "control", "path": "/HNAP1/",
             "soap_action": "http://x/Get", "xml_body": "<Get/>"},
            {"id": "trigger", "path": "/HNAP1/", "expect": "fatal_exit",
             "soap_action": "http://x/Set", "xml_body": "<Set/>"},
        ],
        "confirmations": ["trigger"],
        "outcome": "fatal_exit",
    }
    clean = validate_plan(plan)
    assert clean["protocol"] == HTTP_ASCII_HNAP_SESSION_PORT80
    assert clean["outcome"] == "fatal_exit"


def test_fixed_check_inherits_firmware_hnap_protocol(tmp_path):
    class Control:
        timeout = 1.0

        def __init__(self):
            self.protocols = []

        def current_target(self):
            return {"pid": 0, "sha256": "a" * 64,
                    "lifecycle": "per-request-cgi"}

        def target_exits(self):
            return []

        def deliver(self, request, timeout=6.0, *, protocol=None):
            self.protocols.append(protocol)
            return {
                "receive": "complete",
                "response_hex": (
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
                ).hex(),
                "http_complete": True,
            }

    control = Control()
    check = {
        "request": {
            "path": "/HNAP1/",
            "soap_action": "http://purenetworks.com/HNAP1/GetDeviceSettings",
            "soap_action_quoted": True,
            "xml_body": "<GetDeviceSettings/>",
        },
        "statuses": [200],
    }

    result = run_fixed_checks(
        control, [check], tmp_path, exit_timeout=0,
        default_protocol=HTTP_ASCII_HNAP_SOAPACTION_PORT80)

    assert result == {"passed": True, "checks": 1}
    assert control.protocols == [HTTP_ASCII_HNAP_SOAPACTION_PORT80]
