"""``soap_action_quoted`` must survive every request reconstruction."""
from __future__ import annotations

from repair_tool.config import RepairError
from repair_tool.firmware.http_multi_step import validate_steps
from repair_tool.firmware.loop import FirmwareWorkflow
from repair_tool.firmware.plan import validate_plan
from repair_tool.firmware.protocol import (
    HTTP_ASCII_HNAP_SOAPACTION_PORT80, HTTP_ASCII_SOAP_MULTI_PORT,
    protocol_driver)


HNAP_PLAN = {
    "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
    "outcome": "fatal_exit",
    "analysis": "quoted SOAPAction reaches the handler",
    "requests": [
        {"id": "control", "expect": "response",
         "path": "/HNAP1/", "soap_action": "http://x/Get",
         "soap_action_quoted": True, "xml_body": "<Get/>"},
        {"id": "trigger", "expect": "fatal_exit",
         "path": "/HNAP1/", "soap_action": "http://x/Set",
         "soap_action_quoted": True, "xml_body": "<Set/>"},
    ],
    "confirmations": ["trigger"],
}


def test_hnap_plan_keeps_the_quoted_flag():
    clean = validate_plan(dict(HNAP_PLAN))
    encoded = protocol_driver(HTTP_ASCII_HNAP_SOAPACTION_PORT80).encode_request(
        {k: v for k, v in clean["requests"][0].items()
         if k not in {"id", "expect"}})
    assert b'SOAPAction: "http://x/Get"\r\n' in encoded


def test_declared_python_poc_with_quoted_action_is_authoritative(tmp_path):
    poc = tmp_path / "poc.py"
    poc.write_text(
        "def build_plan():\n"
        "    return {\n"
        "        'protocol': 'http-ascii-hnap-soapaction-port80',\n"
        "        'outcome': 'fatal_exit',\n"
        "        'analysis': 'x',\n"
        "        'requests': [\n"
        "            {'id': 'control', 'expect': 'response',\n"
        "             'soap_action': 'http://x/Get',\n"
        "             'soap_action_quoted': True, 'xml_body': '<Get/>'},\n"
        "            {'id': 'trigger', 'expect': 'fatal_exit',\n"
        "             'soap_action': 'http://x/Set',\n"
        "             'soap_action_quoted': True, 'xml_body': '<Set/>'},\n"
        "        ],\n"
        "        'confirmations': ['trigger'],\n"
        "    }\n",
        encoding="utf-8")
    plan = FirmwareWorkflow._authoritative_poc_plan(poc.read_text(encoding="utf-8"), poc)
    assert plan is not None, "a declared PoC must not fall to model transcription"
    assert plan["requests"][0]["soap_action_quoted"] is True


def test_multi_port_soap_step_keeps_the_quoted_flag():
    clean = validate_steps(
        [{"id": "s", "path": "/", "port": 49152, "soap_action": "http://x/A",
          "soap_action_quoted": True, "xml_body": "<A/>"}],
        protocol=HTTP_ASCII_SOAP_MULTI_PORT)
    assert clean[0]["soap_action_quoted"] is True


def test_quoted_flag_must_be_boolean_in_a_plan():
    bad = json_replace(HNAP_PLAN, "soap_action_quoted", "yes")
    try:
        validate_plan(bad)
    except RepairError:
        pass
    else:
        raise AssertionError("non-boolean soap_action_quoted must be rejected")


def json_replace(plan: dict, key: str, value) -> dict:
    import copy
    out = copy.deepcopy(plan)
    out["requests"][0][key] = value
    return out
