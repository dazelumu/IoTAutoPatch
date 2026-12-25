"""Protocol drivers for request validation and wire encoding.

The registry is intentionally closed.  The original DIR-825 driver accepts
ASCII GET/HEAD requests without a body; the management-plane driver adds a
bounded form POST and cookie replay contract for authenticated multi-step
scenarios.  It still does not expose arbitrary headers or raw TCP.
"""
from __future__ import annotations

from types import MappingProxyType
from typing import Protocol
from urllib.parse import quote
from xml.etree import ElementTree

from ..errors import RepairError
from .capabilities import validate_any_capability_declaration
from .udp_protocol import (
    UDP_ASCII_SSDP_MSEARCH_PORT1900,
    UDP_ASCII_SSDP_MSEARCH_PORT1900_DRIVER,
)
from .generic_protocols import (
    HTTP_GENERIC,
    HTTP_GENERIC_DRIVER,
    RTSP_ASCII_PORT554,
    RTSP_ASCII_PORT554_DRIVER,
    UDP_SNMP_V2C_GET_PORT161,
    UDP_SNMP_V2C_GET_PORT161_DRIVER,
)
from .network_protocols import (
    UDP_DHCP_PORT67,
    UDP_DHCP_PORT67_DRIVER,
    UDP_L2TP_PORT1701,
    UDP_L2TP_PORT1701_DRIVER,
    UDP_NETBIOS_PORT137,
    UDP_NETBIOS_PORT137_DRIVER,
)


PROTOCOL_CAPABILITY_SCHEMA = "protocol-capability-v1"
HTTP_ASCII_GET_HEAD_PORT80 = "http-ascii-get-head-port80"
HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80 = "http-ascii-auth-form-multi-step-port80"
HTTP_ASCII_HNAP_SOAPACTION_PORT80 = "http-ascii-hnap-soapaction-port80"
HTTP_ASCII_HNAP_SESSION_PORT80 = "http-ascii-hnap-session-port80"
HTTP_ASCII_SOAP_MULTI_PORT = "http-ascii-soap-multi-port"
FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"
HNAP_CONTENT_TYPE = "text/xml"
HNAP_PATH = "/HNAP1"
# Vendor httpd builds accept both spellings; lighttpd's ``fastcgi.server``
# routes on the exact key (``"/HNAP1/"``) and answers 301 to the bare
# form.  The path is a property of the target, declared by the case.
HNAP_PATHS = frozenset({HNAP_PATH, HNAP_PATH + "/"})
# Sub-URIs a HNAP CGI may dispatch on besides the action endpoint.
HNAP_SESSION_PATHS = frozenset({HNAP_PATH + "/", HNAP_PATH + "/Login"})
MAX_FORM_FIELDS = 32
MAX_FORM_BODY_BYTES = 16384
MAX_FORM_VALUE_BYTES = 4096
MAX_COOKIE_PAIRS = 16
MAX_BASIC_AUTH_BYTES = 64
DEFAULT_USER_AGENT = "Mozilla/5.0"
MAX_SOAP_ACTION_BYTES = 4096
# HNAP CGI handlers commonly accept up to 128 KiB (CONTENT_LENGTH < 0x20000);
# stack-overwrite PoCs for deep frames need bodies in that range.
MAX_XML_BODY_BYTES = 131072


class ProtocolDriver(Protocol):
    """Request contract for a protocol supported by a runtime."""

    name: str

    def capability_report(self) -> dict:
        """Describe the request schema and limits accepted by this driver."""
        ...

    def validate_request(self, request: dict) -> None:
        """Raise RepairError if a request contains unsupported fields or values."""
        ...

    def encode_request(self, request: dict) -> bytes:
        """Validate the request and return its HTTP wire representation as bytes."""
        ...

    def parse_response(self, raw: bytes, method: str = "GET") -> object:
        """Parse the received HTTP bytes according to the request method."""
        ...


class HttpAsciiGetHeadPort80Driver:
    """The existing DIR-825 HTTP/1.1 request encoder, unchanged."""

    name = HTTP_ASCII_GET_HEAD_PORT80

    def capability_report(self) -> dict:
        """Describe the request schema and limits accepted by this driver."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": "http",
            "methods": ["GET", "HEAD"],
            "ascii_path_only": True,
            "body": False,
            "ports": [80],
            "multi_step": False,
        }

    def validate_request(self, request: dict) -> None:
        """Raise RepairError if a request contains unsupported fields or values."""
        if not isinstance(request, dict) or set(request) - {"method", "path", "host", "port"}:
            raise RepairError("preparation_failed", "Invalid request fields")
        method, path = request.get("method", "GET"), request.get("path", "/")
        host = request.get("host", "router")
        if method not in {"GET", "HEAD"} or not isinstance(path, str) or not path.startswith("/"):
            raise RepairError("preparation_failed", "Requests require GET/HEAD and an absolute path")
        if not isinstance(host, str) or not host or any(
                ord(char) <= 32 or ord(char) >= 127 for char in host):
            raise RepairError("preparation_failed",
                              "Host must be ASCII without whitespace/control bytes")
        if isinstance(request.get("port"), bool) or not isinstance(request.get("port", 80), int):
            raise RepairError("preparation_failed", "port must be an integer")
        port = request.get("port", 80)
        if not 1 <= port <= 65535:
            raise RepairError("preparation_failed", "port must be in 1..65535")
        if port != 80:
            raise RepairError(
                "preparation_failed",
                "The current firmware HTTP transport supports port 80 only")
        if any(ord(char) <= 32 or ord(char) >= 127 for char in path):
            raise RepairError("preparation_failed", "Path must be ASCII without whitespace/control bytes")

    def encode_request(self, request: dict) -> bytes:
        """Validate the request and return its HTTP wire representation as bytes."""
        self.validate_request(request)
        method = request.get("method", "GET")
        path = request.get("path", "/")
        host = request.get("host", "router")
        return (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")

    def parse_response(self, raw: bytes, method: str = "GET"):
        # Reuse the acceptance parser; this driver adds no response semantics.
        """Parse the received HTTP bytes according to the request method."""
        from .http import parse_response
        return parse_response(raw, method)


HTTP_ASCII_GET_HEAD_PORT80_DRIVER = HttpAsciiGetHeadPort80Driver()


class HttpAsciiAuthFormMultiStepPort80Driver:
    """Bounded HTTP management-plane request encoder.

    A request may carry a form mapping and previously captured cookies, but
    all potentially dangerous bytes are urlencoded by this driver.  The model
    and operator plans never provide a raw body or arbitrary header value.
    """

    name = HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80

    def capability_report(self) -> dict:
        """Describe the request schema and limits accepted by this driver."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": "http",
            "methods": ["GET", "HEAD", "POST"],
            "ascii_path_only": True,
            "body": "form-urlencoded",
            "content_types": [FORM_CONTENT_TYPE],
            "ports": [80],
            "multi_step": True,
            "cookie_capture_replay": True,
            "basic_auth": True,
            "max_form_fields": MAX_FORM_FIELDS,
            "max_form_value_bytes": MAX_FORM_VALUE_BYTES,
            "max_body_bytes": MAX_FORM_BODY_BYTES,
            "marker_kinds": ["empty_file"],
            "raw_tcp": False,
        }

    @staticmethod
    def _ascii_token(value: str, label: str, *, header: bool = False) -> None:
        if not isinstance(value, str) or not value or len(value) > 256:
            raise RepairError("preparation_failed", f"{label} is invalid")
        forbidden = set(";=,") if header else set("\r\n\t")
        if any(ord(char) <= 32 or ord(char) >= 127 or char in forbidden
               for char in value):
            raise RepairError(
                "preparation_failed",
                f"{label} must be ASCII without whitespace/control bytes")

    def _validate_common(self, request: dict) -> tuple[str, str, str, int]:
        allowed = {"method", "path", "host", "port", "cookies", "referer",
                   "basic_auth", "user_agent"}
        if "form" in request or "content_type" in request:
            allowed |= {"form", "content_type"}
        if not isinstance(request, dict) or set(request) - allowed:
            raise RepairError("preparation_failed", "Invalid request fields")
        method = request.get("method", "GET")
        path = request.get("path", "/")
        host = request.get("host", "router")
        if method not in {"GET", "HEAD", "POST"} or not isinstance(path, str) \
                or not path.startswith("/"):
            raise RepairError(
                "preparation_failed",
                "Requests require GET/HEAD/POST and an absolute path")
        self._ascii_token(host, "Host", header=False)
        if any(ord(char) <= 32 or ord(char) >= 127 for char in path):
            raise RepairError(
                "preparation_failed",
                "Path must be ASCII without whitespace/control bytes")
        if isinstance(request.get("port"), bool) or \
                not isinstance(request.get("port", 80), int):
            raise RepairError("preparation_failed", "port must be an integer")
        port = request.get("port", 80)
        if not 1 <= port <= 65535:
            raise RepairError("preparation_failed", "port must be in 1..65535")
        if port != 80:
            raise RepairError(
                "preparation_failed",
                "The current firmware HTTP transport supports port 80 only")
        referer = request.get("referer")
        if referer is not None:
            if (not isinstance(referer, str) or not referer or len(referer) > 2048
                    or any(ord(char) <= 32 or ord(char) >= 127
                           for char in referer)):
                raise RepairError(
                    "preparation_failed",
                    "Referer must be bounded ASCII without control bytes")
        user_agent = request.get("user_agent", DEFAULT_USER_AGENT)
        if (not isinstance(user_agent, str) or not user_agent
                or len(user_agent) > 256
                or any(ord(char) < 32 or ord(char) > 126
                       for char in user_agent)):
            raise RepairError(
                "preparation_failed",
                "User-Agent must be bounded printable ASCII")
        basic_auth = request.get("basic_auth")
        if basic_auth is not None:
            if not isinstance(basic_auth, dict) or set(basic_auth) != {
                    "username", "password"}:
                raise RepairError(
                    "preparation_failed",
                    "basic_auth requires exactly username and password")
            for field in ("username", "password"):
                value = basic_auth[field]
                if not isinstance(value, str) or (
                        field == "username" and not value) \
                        or len(value) > MAX_BASIC_AUTH_BYTES:
                    raise RepairError(
                        "preparation_failed",
                        f"basic_auth {field} must be a bounded ASCII string")
                if value:
                    self._ascii_token(value, f"basic_auth {field}",
                                      header=True)
        return method, path, host, port

    def validate_request(self, request: dict) -> None:
        """Raise RepairError if a request contains unsupported fields or values."""
        method, _, _, _ = self._validate_common(request)
        if request.get("content_type", FORM_CONTENT_TYPE) != FORM_CONTENT_TYPE:
            raise RepairError(
                "preparation_failed",
                f"POST content type must be {FORM_CONTENT_TYPE}")
        form = request.get("form", {})
        if not isinstance(form, dict) or len(form) > MAX_FORM_FIELDS:
            raise RepairError(
                "preparation_failed",
                f"form must be an object with at most {MAX_FORM_FIELDS} fields")
        for name, value in form.items():
            self._ascii_token(name, "Form field name", header=False)
            if not isinstance(value, str):
                raise RepairError("preparation_failed",
                                  "Form values must be strings")
            if len(value.encode("utf-8", "strict")) > MAX_FORM_VALUE_BYTES:
                raise RepairError(
                    "preparation_failed",
                    f"Form value {name!r} exceeds {MAX_FORM_VALUE_BYTES} bytes")
        cookies = request.get("cookies", {})
        if not isinstance(cookies, dict) or len(cookies) > MAX_COOKIE_PAIRS:
            raise RepairError(
                "preparation_failed",
                f"cookies must be an object with at most {MAX_COOKIE_PAIRS} pairs")
        for name, value in cookies.items():
            self._ascii_token(name, "Cookie name", header=True)
            self._ascii_token(value, "Cookie value", header=True)
        if form and method != "POST":
            raise RepairError("preparation_failed",
                              "Only POST requests may carry a form body")
        if method == "POST" and not form:
            raise RepairError("preparation_failed", "POST requires a form object")
        if len(self._encode_form(form)) > MAX_FORM_BODY_BYTES:
            raise RepairError("preparation_failed",
                              f"Encoded form body exceeds {MAX_FORM_BODY_BYTES} bytes")

    @staticmethod
    def _encode_form(form: dict[str, str]) -> bytes:
        pairs = [
            (quote(name, safe="-_.~", encoding="ascii", errors="strict"),
             quote(value, safe="-_.~", encoding="utf-8", errors="strict"))
            for name, value in form.items()
        ]
        return "&".join(f"{name}={value}" for name, value in pairs).encode("ascii")

    def encode_request(self, request: dict) -> bytes:
        """Validate the request and return its HTTP wire representation as bytes."""
        self.validate_request(request)
        method = request.get("method", "GET")
        path = request.get("path", "/")
        host = request.get("host", "router")
        lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
        if request.get("user_agent") is not None:
            lines.append(f"User-Agent: {request['user_agent']}")
        if request.get("referer") is not None:
            lines.append(f"Referer: {request['referer']}")
        basic_auth = request.get("basic_auth")
        if basic_auth is not None:
            import base64
            credentials = base64.b64encode(
                f"{basic_auth['username']}:{basic_auth['password']}".encode(
                    "ascii")).decode("ascii")
            lines.append(f"Authorization: Basic {credentials}")
        cookies = request.get("cookies", {})
        if cookies:
            lines.append("Cookie: " + "; ".join(
                f"{name}={value}" for name, value in cookies.items()))
        if method == "POST":
            body = self._encode_form(request["form"])
            lines.extend([
                "Content-Type: " + FORM_CONTENT_TYPE,
                f"Content-Length: {len(body)}",
            ])
        else:
            body = b""
        lines.extend(["Connection: close", ""])
        return ("\r\n".join(lines) + "\r\n").encode("ascii") + body

    def parse_response(self, raw: bytes, method: str = "GET"):
        """Parse the received HTTP bytes according to the request method."""
        from .http import parse_response
        return parse_response(raw, method)


HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80_DRIVER = (
    HttpAsciiAuthFormMultiStepPort80Driver())


class HttpAsciiHnapSoapActionPort80Driver:
    """A closed HNAP CGI request contract.

    GO-RT's vulnerable input is the SOAPAction URI.  This driver exposes only
    that field (optionally as a compact bounded repeat) and a bounded
    well-formed XML body, never arbitrary HTTP headers or raw bodies.
    """

    name = HTTP_ASCII_HNAP_SOAPACTION_PORT80

    def capability_report(self) -> dict:
        """Describe the request schema and limits accepted by this driver."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": "http",
            "methods": ["POST"],
            "paths": sorted(HNAP_PATHS),
            "ascii_path_only": True,
            "body": "xml",
            "xml_body_optional": True,
            "max_xml_body_bytes": MAX_XML_BODY_BYTES,
            "content_types": [HNAP_CONTENT_TYPE],
            "ports": [80],
            "multi_step": False,
            "soap_action": "bounded-ascii",
            "soap_action_compact_repeat": True,
            "soap_action_quoted": "optional",
            "max_soap_action_bytes": MAX_SOAP_ACTION_BYTES,
            "raw_tcp": False,
        }

    @staticmethod
    def _host(request: dict) -> str:
        host = request.get("host", "router")
        if (not isinstance(host, str) or not host or len(host) > 256
                or any(ord(char) <= 32 or ord(char) >= 127 for char in host)):
            raise RepairError(
                "preparation_failed",
                "Host must be bounded ASCII without whitespace/control bytes")
        return host

    @staticmethod
    def _soap_action(value) -> str:
        if isinstance(value, dict):
            if set(value) not in ({"text", "count"},
                                  {"prefix", "text", "count"}):
                raise RepairError(
                    "preparation_failed",
                    "soap_action repeat requires text/count and optional prefix")
            prefix = value.get("prefix", "")
            text, count = value["text"], value["count"]
            if (not isinstance(text, str) or isinstance(count, bool)
                    or not isinstance(prefix, str)
                    or not isinstance(count, int)
                    or not 1 <= count <= MAX_SOAP_ACTION_BYTES):
                raise RepairError(
                    "preparation_failed",
                    "soap_action repeat text/count is invalid")
            value = prefix + text * count
        if not isinstance(value, str) or not value:
            raise RepairError("preparation_failed", "soap_action is required")
        try:
            encoded = value.encode("ascii", "strict")
        except UnicodeEncodeError as exc:
            raise RepairError(
                "preparation_failed",
                "soap_action must be ASCII without whitespace/control bytes") from exc
        if not 1 <= len(encoded) <= MAX_SOAP_ACTION_BYTES:
            raise RepairError(
                "preparation_failed",
                f"soap_action must be 1..{MAX_SOAP_ACTION_BYTES} ASCII bytes")
        if any(byte <= 0x20 or byte >= 0x7f for byte in encoded):
            raise RepairError(
                "preparation_failed",
                "soap_action must be ASCII without whitespace/control bytes")
        return value

    @staticmethod
    def _quoted(request: dict) -> bool:
        """``soap_action_quoted`` selects the RFC 3278 quoted form.

        Some HNAP CGI binaries derive the action name from the SOAPAction
        header only when it is quoted; an unquoted value yields a null
        action and the request is rejected before any handler runs.  The
        default stays unquoted so archived PoCs keep their exact bytes.
        """
        value = request.get("soap_action_quoted", False)
        if not isinstance(value, bool):
            raise RepairError(
                "preparation_failed", "soap_action_quoted must be a boolean")
        return value

    @staticmethod
    def _xml_body(value) -> bytes:
        if value is None:
            return b""
        if not isinstance(value, str):
            raise RepairError("preparation_failed", "xml_body must be a string")
        try:
            encoded = value.encode("ascii", "strict")
        except UnicodeEncodeError as exc:
            raise RepairError(
                "preparation_failed", "xml_body must be ASCII") from exc
        if len(encoded) > MAX_XML_BODY_BYTES:
            raise RepairError(
                "preparation_failed",
                f"xml_body exceeds {MAX_XML_BODY_BYTES} bytes")
        if not encoded:
            return encoded
        if b"<!DOCTYPE" in encoded.upper() or b"<!ENTITY" in encoded.upper():
            raise RepairError(
                "preparation_failed", "xml_body cannot contain DTD or entities")
        try:
            ElementTree.fromstring(encoded)
        except ElementTree.ParseError as exc:
            raise RepairError(
                "preparation_failed", "xml_body must be well-formed XML") from exc
        return encoded

    def validate_request(self, request: dict) -> None:
        """Raise RepairError if a request contains unsupported fields or values."""
        if not isinstance(request, dict) or set(request) - {
                "method", "path", "host", "port", "soap_action",
                "soap_action_quoted", "xml_body"}:
            raise RepairError("preparation_failed", "Invalid request fields")
        if request.get("method", "POST") != "POST":
            raise RepairError("preparation_failed", "HNAP requests require POST")
        if request.get("path", HNAP_PATH) not in HNAP_PATHS:
            raise RepairError(
                "preparation_failed",
                f"HNAP requests require path {HNAP_PATH} or {HNAP_PATH}/")
        self._host(request)
        if isinstance(request.get("port"), bool) or \
                not isinstance(request.get("port", 80), int):
            raise RepairError("preparation_failed", "port must be an integer")
        port = request.get("port", 80)
        if not 1 <= port <= 65535:
            raise RepairError("preparation_failed", "port must be in 1..65535")
        if port != 80:
            raise RepairError(
                "preparation_failed",
                "The current firmware HTTP transport supports port 80 only")
        self._soap_action(request.get("soap_action"))
        self._quoted(request)
        self._xml_body(request.get("xml_body"))

    def encode_request(self, request: dict) -> bytes:
        """Validate the request and return its HTTP wire representation as bytes."""
        self.validate_request(request)
        action = self._soap_action(request["soap_action"])
        if self._quoted(request):
            action = f'"{action}"'
        body = self._xml_body(request.get("xml_body"))
        return (
            f"POST {request.get('path', HNAP_PATH)} HTTP/1.1\r\n"
            f"Host: {request.get('host', 'router')}\r\n"
            f"SOAPAction: {action}\r\n"
            f"Content-Type: {HNAP_CONTENT_TYPE}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body

    def parse_response(self, raw: bytes, method: str = "POST"):
        """Parse the received HTTP bytes according to the request method."""
        from .http import parse_response
        return parse_response(raw, method)


HTTP_ASCII_HNAP_SOAPACTION_PORT80_DRIVER = (
    HttpAsciiHnapSoapActionPort80Driver())


class HttpAsciiHnapSessionPort80Driver(HttpAsciiHnapSoapActionPort80Driver):
    """HNAP request contract that also exposes the vendor login endpoint.

    HNAP challenge/response is a stateful exchange: ``Login`` with
    ``Action=request`` returns a challenge, a cookie and a public key;
    the client answers with ``Action=login`` and
    ``LoginPassword=HMAC_MD5(publickey, password + challenge)``, then
    replays the protected action with the cookie.  The driver keeps every
    field bounded and ASCII, and leaves capture/derivation to the
    multi-step executor.
    """

    name = HTTP_ASCII_HNAP_SESSION_PORT80

    def capability_report(self) -> dict:
        """Describe the request schema and limits accepted by this driver."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": "http",
            "methods": ["POST"],
            "paths": sorted(HNAP_SESSION_PATHS),
            "ascii_path_only": True,
            "body": "xml",
            "xml_body_optional": True,
            "max_xml_body_bytes": MAX_XML_BODY_BYTES,
            "content_types": [HNAP_CONTENT_TYPE],
            "ports": [80],
            "multi_step": True,
            "soap_action": "bounded-ascii",
            "soap_action_quoted": "optional",
            "max_soap_action_bytes": MAX_SOAP_ACTION_BYTES,
            "capture_xml": "optional",
            "hmac_md5": "optional",
            "raw_tcp": False,
        }

    def validate_request(self, request: dict) -> None:
        """Raise RepairError if a request contains unsupported fields or values."""
        if not isinstance(request, dict) or set(request) - {
                "method", "path", "host", "port", "soap_action",
                "soap_action_quoted", "xml_body", "cookies", "hnap_auth"}:
            raise RepairError("preparation_failed", "Invalid request fields")
        if request.get("method", "POST") != "POST":
            raise RepairError("preparation_failed", "HNAP requests require POST")
        if request.get("path", HNAP_PATH) not in HNAP_SESSION_PATHS:
            raise RepairError(
                "preparation_failed",
                "HNAP session requests require " + ", ".join(sorted(HNAP_SESSION_PATHS)))
        self._host(request)
        if isinstance(request.get("port"), bool) or \
                not isinstance(request.get("port", 80), int):
            raise RepairError("preparation_failed", "port must be an integer")
        if request.get("port", 80) != 80:
            raise RepairError(
                "preparation_failed",
                "The current firmware HTTP transport supports port 80 only")
        self._soap_action(request.get("soap_action"))
        self._quoted(request)
        self._xml_body(request.get("xml_body"))
        cookies = request.get("cookies")
        if cookies is not None:
            if not isinstance(cookies, dict) or len(cookies) > MAX_COOKIE_PAIRS:
                raise RepairError("preparation_failed", "Invalid cookies object")
            for name, value in cookies.items():
                if (not isinstance(name, str) or not isinstance(value, str)
                        or not name
                        or any(char in name for char in ";= \t\r\n")
                        or any(char in value for char in ";\r\n")):
                    raise RepairError(
                        "preparation_failed", "Invalid cookie pair")
        auth = request.get("hnap_auth")
        if auth is not None and (not isinstance(auth, str) or not auth
                                 or len(auth) > 256
                                 or any(char in auth for char in "\r\n")):
            raise RepairError("preparation_failed", "Invalid HNAP_AUTH value")

    def encode_request(self, request: dict) -> bytes:
        """Validate the request and return its HTTP wire representation as bytes."""
        self.validate_request(request)
        action = self._soap_action(request["soap_action"])
        if self._quoted(request):
            action = f'"{action}"'
        body = self._xml_body(request.get("xml_body"))
        cookies = request.get("cookies") or {}
        cookie_header = ""
        if cookies:
            cookie_header = "Cookie: " + "; ".join(
                f"{name}={value}"
                for name, value in sorted(cookies.items())) + "\r\n"
        auth = request.get("hnap_auth")
        auth_header = f"HNAP_AUTH: {auth}\r\n" if auth else ""
        return (
            f"POST {request.get('path', HNAP_PATH + '/')} HTTP/1.1\r\n"
            f"Host: {request.get('host', 'router')}\r\n"
            f"SOAPAction: {action}\r\n"
            f"{auth_header}"
            f"{cookie_header}"
            f"Content-Type: {HNAP_CONTENT_TYPE}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body


HTTP_ASCII_HNAP_SESSION_PORT80_DRIVER = HttpAsciiHnapSessionPort80Driver()


class HttpAsciiSoapMultiPortDriver:
    """A closed SOAP CGI request contract for a daemon on any TCP port.

    DIR-865L's ``soap.cgi`` listens on the UPnP port (49152) and reads
    ``?service=`` from the request line plus ``SOAPAction`` from a header.
    The driver keeps the request line ASCII, requires a bounded
    ``SOAPAction`` header and a bounded well-formed XML body, and lets the
    plan name the listening port explicitly.  Paths are never re-encoded:
    a plan that needs ``;`` or ``?`` bytes writes them literally.
    """

    name = HTTP_ASCII_SOAP_MULTI_PORT

    def capability_report(self) -> dict:
        """Describe the request schema and limits accepted by this driver."""
        return {
            "schema": PROTOCOL_CAPABILITY_SCHEMA,
            "protocol": "http",
            "methods": ["POST"],
            "ascii_path_only": True,
            "body": "xml",
            "xml_body_optional": True,
            "max_xml_body_bytes": MAX_XML_BODY_BYTES,
            "content_types": [HNAP_CONTENT_TYPE],
            "ports": "1..65535",
            "multi_step": False,
            "soap_action": "bounded-ascii",
            "soap_action_quoted": "optional",
            "max_soap_action_bytes": MAX_SOAP_ACTION_BYTES,
            "raw_tcp": False,
        }

    @staticmethod
    def _host(request: dict) -> str:
        host = request.get("host", "router")
        if (not isinstance(host, str) or not host or len(host) > 256
                or any(ord(char) <= 32 or ord(char) >= 127 for char in host)):
            raise RepairError(
                "preparation_failed",
                "Host must be bounded ASCII without whitespace/control bytes")
        return host

    @staticmethod
    def _soap_action(value) -> str:
        if not isinstance(value, str) or not value:
            raise RepairError("preparation_failed", "soap_action is required")
        try:
            encoded = value.encode("ascii", "strict")
        except UnicodeEncodeError as exc:
            raise RepairError(
                "preparation_failed",
                "soap_action must be ASCII without whitespace/control bytes") from exc
        if not 1 <= len(encoded) <= MAX_SOAP_ACTION_BYTES:
            raise RepairError(
                "preparation_failed",
                f"soap_action must be 1..{MAX_SOAP_ACTION_BYTES} ASCII bytes")
        if any(byte <= 0x20 or byte >= 0x7f or byte in b";=," for byte in encoded):
            raise RepairError(
                "preparation_failed",
                "soap_action must be ASCII without whitespace/control bytes")
        return value

    _quoted = staticmethod(HttpAsciiHnapSoapActionPort80Driver._quoted)

    @staticmethod
    def _xml_body(value) -> bytes:
        if value is None:
            return b""
        if not isinstance(value, str):
            raise RepairError("preparation_failed", "xml_body must be a string")
        try:
            encoded = value.encode("ascii", "strict")
        except UnicodeEncodeError as exc:
            raise RepairError(
                "preparation_failed", "xml_body must be ASCII") from exc
        if len(encoded) > MAX_XML_BODY_BYTES:
            raise RepairError(
                "preparation_failed",
                f"xml_body exceeds {MAX_XML_BODY_BYTES} bytes")
        if not encoded:
            return encoded
        if b"<!DOCTYPE" in encoded.upper() or b"<!ENTITY" in encoded.upper():
            raise RepairError(
                "preparation_failed", "xml_body cannot contain DTD or entities")
        try:
            ElementTree.fromstring(encoded)
        except ElementTree.ParseError as exc:
            raise RepairError(
                "preparation_failed",
                "xml_body must be well-formed XML") from exc
        return encoded

    def validate_request(self, request: dict) -> None:
        """Raise RepairError if a request contains unsupported fields or values."""
        if not isinstance(request, dict) or set(request) - {
                "method", "path", "host", "port", "soap_action",
                "soap_action_quoted", "xml_body"}:
            raise RepairError("preparation_failed", "Invalid request fields")
        if request.get("method", "POST") != "POST":
            raise RepairError("preparation_failed", "SOAP requests require POST")
        path = request.get("path", "/")
        if not isinstance(path, str) or not path.startswith("/"):
            raise RepairError(
                "preparation_failed", "Requests require an absolute path")
        if any(ord(char) <= 32 or ord(char) >= 127 for char in path):
            raise RepairError(
                "preparation_failed",
                "Path must be ASCII without whitespace/control bytes")
        self._host(request)
        if isinstance(request.get("port"), bool) or \
                not isinstance(request.get("port", 80), int):
            raise RepairError("preparation_failed", "port must be an integer")
        port = request.get("port", 80)
        if not 1 <= port <= 65535:
            raise RepairError("preparation_failed", "port must be in 1..65535")
        self._soap_action(request.get("soap_action"))
        self._quoted(request)
        self._xml_body(request.get("xml_body"))

    def encode_request(self, request: dict) -> bytes:
        """Validate the request and return its HTTP wire representation as bytes."""
        self.validate_request(request)
        action = self._soap_action(request["soap_action"])
        if self._quoted(request):
            action = f'"{action}"'
        body = self._xml_body(request.get("xml_body"))
        return (
            f"POST {request.get('path', '/')} HTTP/1.1\r\n"
            f"Host: {request.get('host', 'router')}\r\n"
            f"SOAPAction: {action}\r\n"
            f"Content-Type: {HNAP_CONTENT_TYPE}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body

    def parse_response(self, raw: bytes, method: str = "POST"):
        """Parse the received HTTP bytes according to the request method."""
        from .http import parse_response
        return parse_response(raw, method)


HTTP_ASCII_SOAP_MULTI_PORT_DRIVER = HttpAsciiSoapMultiPortDriver()


PROTOCOL_DRIVERS: MappingProxyType[str, ProtocolDriver] = MappingProxyType({
    HTTP_ASCII_GET_HEAD_PORT80_DRIVER.name: HTTP_ASCII_GET_HEAD_PORT80_DRIVER,
    HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80_DRIVER.name:
        HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80_DRIVER,
    HTTP_ASCII_HNAP_SOAPACTION_PORT80_DRIVER.name:
        HTTP_ASCII_HNAP_SOAPACTION_PORT80_DRIVER,
    HTTP_ASCII_HNAP_SESSION_PORT80_DRIVER.name:
        HTTP_ASCII_HNAP_SESSION_PORT80_DRIVER,
    HTTP_ASCII_SOAP_MULTI_PORT_DRIVER.name: HTTP_ASCII_SOAP_MULTI_PORT_DRIVER,
    UDP_ASCII_SSDP_MSEARCH_PORT1900_DRIVER.name:
        UDP_ASCII_SSDP_MSEARCH_PORT1900_DRIVER,
    HTTP_GENERIC_DRIVER.name: HTTP_GENERIC_DRIVER,
    RTSP_ASCII_PORT554_DRIVER.name: RTSP_ASCII_PORT554_DRIVER,
    UDP_SNMP_V2C_GET_PORT161_DRIVER.name: UDP_SNMP_V2C_GET_PORT161_DRIVER,
    UDP_DHCP_PORT67_DRIVER.name: UDP_DHCP_PORT67_DRIVER,
    UDP_L2TP_PORT1701_DRIVER.name: UDP_L2TP_PORT1701_DRIVER,
    UDP_NETBIOS_PORT137_DRIVER.name: UDP_NETBIOS_PORT137_DRIVER,
})

STEP_PROTOCOLS = frozenset({
    HTTP_ASCII_AUTH_FORM_MULTI_STEP_PORT80,
    HTTP_ASCII_SOAP_MULTI_PORT,
    HTTP_ASCII_HNAP_SESSION_PORT80,
    UDP_ASCII_SSDP_MSEARCH_PORT1900,
    HTTP_GENERIC,
    RTSP_ASCII_PORT554,
    UDP_SNMP_V2C_GET_PORT161,
    UDP_DHCP_PORT67,
    UDP_L2TP_PORT1701,
    UDP_NETBIOS_PORT137,
})


def protocol_names() -> tuple[str, ...]:
    """List the registered driver identifiers in declaration order."""
    return tuple(PROTOCOL_DRIVERS)


def protocol_driver(protocol: str) -> ProtocolDriver:
    """Look up a driver by identifier or raise RepairError for an unknown value."""
    try:
        return PROTOCOL_DRIVERS[protocol]
    except (KeyError, TypeError) as exc:
        raise RepairError(
            "protocol_unsupported",
            f"Unsupported firmware protocol: {protocol!r}; "
            f"registered protocols: {list(PROTOCOL_DRIVERS)}",
        ) from exc


def capability_report(protocol: str) -> dict:
    """Return the named driver’s published request contract."""
    return protocol_driver(protocol).capability_report()


def supports_protocol(protocol: str) -> bool:
    """Return whether the value names a registered driver."""
    try:
        return protocol in PROTOCOL_DRIVERS
    except TypeError:
        return False


def validate_capability_report(report: dict) -> dict:
    """Return the report if its full contract matches a registered driver."""
    name = report.get("protocol") if isinstance(report, dict) else None
    return validate_any_capability_declaration(
        report,
        (driver.capability_report() for driver in PROTOCOL_DRIVERS.values()),
        schema=PROTOCOL_CAPABILITY_SCHEMA,
        kind="Protocol",
        name=name,
    )
