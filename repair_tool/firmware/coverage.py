"""Crash route coverage, GP/input-field sink discovery, and site eligibility."""
from __future__ import annotations

import hashlib
import re
import time

from ..errors import RepairError
from .evidence import FATAL_COPY_CALLEE_NAMES, INPUT_LOOKUP_CALLEE_NAMES
from .localization_helpers import (
    COMMAND_EXECUTION_CALLEE_TOKENS,
    binding_request_strings,
    fault_context_for_prompt,
)
from .protocol import HNAP_PATH, HTTP_ASCII_HNAP_SOAPACTION_PORT80
from .query import EvidenceSession
from .semantic_oracle import is_semantic_violation_outcome
from .site_probes import STATE_STORE_CALLEE_NAMES
from .trigger import query_address

MARKER_HANDLER_WINDOW_WORDS = 8
MARKER_HANDLER_COVERAGE_LIMIT = 8
CONTROLLER_SEED_MAX_REFERENCES = 8
MEMORY_FAULT_SIGNALS = {"SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGFPE"}
BUFFER_WRITING_CALLEE_TOKENS = {
    "strcat", "strncat", "strcpy", "strncpy", "sprintf", "snprintf",
    "vsprintf", "vsnprintf", "memcpy", "memmove", "bcopy", "concat", "copy",
    "memset", "read", "recv", "fgets", "gets", "scanf",
}
INPUT_LENGTH_CALLEE_NAMES = {"strlen"}
XML_ELEMENT_NAME_ANOMALY_BYTES = 128
XML_ELEMENT_NAME_FIELD = "xml element name"
GP_REFERENCE_KINDS = {"gp_base_offset", "gp_base_addend"}
CONFIRMED_HANDLER_REFERENCE_KINDS = (
    GP_REFERENCE_KINDS | {"literal_pair", "request_source_dataflow"})
CLEANUP_OR_LIFECYCLE_CALLEE_TOKENS = {
    "fclose", "close", "free", "exit", "abort", "sleep", "usleep", "time",
    "gettimeofday", "getpid",
}


class CoverageMixin:
    """Mixin providing marker handler coverage and sink candidate discovery."""

    @classmethod
    def _semantic_site_eligibility(cls, entry: dict, fault: dict) -> dict:
        signal = str(fault.get("signal") or "").upper()
        if signal not in MEMORY_FAULT_SIGNALS:
            return {"decision": "accepted", "semantic_class": "not_memory_fault"}
        tokens = cls._callee_tokens(entry.get("callee"))
        if tokens & BUFFER_WRITING_CALLEE_TOKENS:
            return {"decision": "accepted", "semantic_class": "buffer_write"}
        if tokens & CLEANUP_OR_LIFECYCLE_CALLEE_TOKENS:
            return {"decision": "rejected", "semantic_class": "cleanup_or_lifecycle"}
        return {"decision": "accepted_with_causal_requirement", "semantic_class": "unknown"}

    @classmethod
    def _command_marker_sink_eligibility(cls, entry: dict) -> dict | None:
        """Keep marker command-injection fixes on behavior-critical sinks."""
        tokens = cls._callee_tokens(entry.get("callee"))
        if not tokens:
            return {
                "decision": "deferred",
                "semantic_class": "command_sink_identity_required",
                "missing_evidence": ["command_execution_callee_identity"],
                "required": (
                    "Identify the exact command-execution call in the "
                    "recovered request handler before nominating this site"),
            }
        if tokens & COMMAND_EXECUTION_CALLEE_TOKENS:
            return None
        return {
            "decision": "rejected",
            "semantic_class": "non_command_execution_callee",
            "required": (
                "For a confirmed command-injection marker, nominate an exact "
                "system/popen/exec-family call reached from the recovered "
                "request handler; input/state lookup evidence alone is not "
                "sufficient"),
        }

    @staticmethod
    def _query_address(value: object) -> int | None:
        return query_address(value)

    @staticmethod
    def _confirmed_marker_requests(reproduction: dict | None,
                                   plan: dict | None,
                                   fault: dict | None = None) -> list[dict]:
        if not isinstance(reproduction, dict):
            reproduction = {}
        confirmed_ids = list(reproduction.get("confirmed_ids")
                             or (plan.get("confirmations")
                                 if isinstance(plan, dict) else []) or [])
        detail = reproduction.get("detail")
        requests = detail if isinstance(detail, list) else []
        confirmed = [item.get("request") for item in requests
                if isinstance(item, dict)
                and item.get("id") in confirmed_ids
                and isinstance(item.get("request"), dict)]
        if confirmed or not isinstance(fault, dict):
            return confirmed
        marker = fault.get("marker")
        request = fault.get("request")
        outcome = fault.get("outcome")
        if ((outcome == "command_injection_marker"
             or is_semantic_violation_outcome(outcome))
                and isinstance(request, dict)
                and (isinstance(marker, dict) and marker.get("created") is True
                     or is_semantic_violation_outcome(outcome))):
            return [request]
        return []

    @staticmethod
    def _marker_request_signature(request: dict) -> str | None:
        form = request.get("form")
        parts = [request.get("method"), request.get("path")]
        if "soap_action" in request:
            # Attacker-controlled values are too large and unstable to search;
            # only the field name is a safe binary signature component.
            parts.extend(("SOAPAction", "HTTP_SOAPACTION", "SOAPACTION"))
        if "st" in request:
            parts.extend(("HTTP_ST", "ST"))
        headers = request.get("headers")
        if isinstance(headers, dict):
            for key in headers:
                if isinstance(key, str) and key.strip():
                    parts.extend((key, f"HTTP_{key.strip().upper().replace('-', '_')}"))
        if isinstance(form, dict):
            parts.extend(form.keys())
        values = [str(item).lower() for item in parts
                  if isinstance(item, (str, int)) and str(item).strip()]
        return " ".join(values) if values else None

    @staticmethod
    def _soap_action_text(value: object) -> str | None:
        """Materialize a declarative SOAPAction value."""
        if isinstance(value, str):
            return value
        if isinstance(value, dict) and "text" in value and "count" in value \
                and "prefix" not in value:
            # Keep the compact form useful without guessing a protocol prefix.
            return str(value["text"]) * int(value["count"])
        if not isinstance(value, dict):
            return None
        prefix, text, count = (value.get("prefix"), value.get("text"),
                               value.get("count"))
        if not isinstance(prefix, str) or not isinstance(text, str) or \
                type(count) is not int or count < 0:
            return None
        return prefix + text * count

    @classmethod
    def _static_hnap_action_inventory(cls, baseline: bytes) -> dict:
        """Extract bounded HNAP SOAPAction strings from baseline bytes.

        This is controller-owned static evidence, not a device profile and not
        a model claim.  It cannot prove that every client-side action is known;
        its purpose is to expose the longest embedded action and residual
        protocol variants before authorizing a source-boundary write.
        """
        actions: dict[str, dict] = {}
        uri_pattern = (
            rb"http://[A-Za-z0-9._~!$&()*+,;=:%/-]{3,510}")
        for match in re.finditer(uri_pattern, baseline):
            try:
                text = match.group(0).decode("ascii", "strict")
            except UnicodeDecodeError:
                continue
            marker = HNAP_PATH + "/"
            if marker not in text:
                continue
            action = text.split(marker, 1)[1]
            if not action or len(action) > 191:
                continue
            actions[text] = {
                "text": text,
                "length": len(text),
                "sha256": hashlib.sha256(text.encode("ascii")).hexdigest(),
                "trailing_slash": action.endswith("/"),
            }
            if len(actions) >= 64:
                break
        ordered = [actions[key] for key in sorted(actions)]
        trailing = any(item["trailing_slash"] for item in ordered)
        return {
            "schema": "hnap-action-inventory-v1",
            "source": "baseline_elf_ascii_strings",
            "source_sha256": hashlib.sha256(baseline).hexdigest(),
            "action_count": len(ordered),
            "max_action_length": max(
                (item["length"] for item in ordered), default=0),
            "actions": ordered,
            "trailing_slash_variant_observed": trailing,
            "residual_risks": [
                *([] if trailing else [
                    "unobserved_trailing_slash_action_may_be_truncated",
                ]),
                "unobserved_longer_client_action_may_exceed_runtime_bound",
            ],
        }

    def _validated_normal_hnap_scenarios(self, limit: int = 3) -> list[dict]:
        """Return distinct validated HNAP normal scenarios, never triggers.

        Capacity is estimated from normal requests that already passed the
        baseline oracle.  Generated tests are authoritative for expected
        normal behavior; synthesized near-boundary values are not invented
        here.
        """
        if self.plan.get("protocol") != HTTP_ASCII_HNAP_SOAPACTION_PORT80:
            return []
        scenarios: list[dict] = []
        identities: set[str] = set()
        for test in [*self.tests, *self.holdout]:
            if not isinstance(test, dict) or test.get("expect") != "pass" \
                    or test.get("protocol") != HTTP_ASCII_HNAP_SOAPACTION_PORT80:
                continue
            request = test.get("request")
            if not isinstance(request, dict) or "soap_action" not in request:
                continue
            try:
                from .protocol import protocol_driver
                protocol_driver(
                    HTTP_ASCII_HNAP_SOAPACTION_PORT80).validate_request(
                    {"method": request.get("method", "POST"),
                     "path": request.get("path", HNAP_PATH),
                     "soap_action": request["soap_action"]})
            except (RepairError, ValueError):
                continue
            text = self._soap_action_text(request.get("soap_action"))
            if text is None:
                continue
            identity = hashlib.sha256(text.encode(
                "ascii", "strict")).hexdigest()
            if identity in identities:
                continue
            identities.add(identity)
            scenarios.append({
                "protocol": HTTP_ASCII_HNAP_SOAPACTION_PORT80,
                "request": {
                    "method": request.get("method", "POST"),
                    "path": request.get("path", HNAP_PATH),
                    "soap_action": request["soap_action"],
                    **({"xml_body": request["xml_body"]}
                       if request.get("xml_body") is not None else {}),
                },
                "source": "baseline_generated_test",
                "test_id": test.get("id"),
            })
            if len(scenarios) >= limit:
                break
        return scenarios

    @staticmethod
    def _path_query_form(path: str) -> tuple[str, dict[str, str]]:
        if "?" not in path:
            return path, {}
        route, query = path.split("?", 1)
        form: dict[str, str] = {}
        for pair in query.split("&"):
            if "=" not in pair:
                continue
            name, value = pair.split("=", 1)
            if (name and name.isascii() and name.isprintable()
                    and value.isascii() and value.isprintable()):
                form[name] = value
        return route, form

    @classmethod
    def _crash_distinctive_requests(cls, reproduction: dict | None) -> list[dict]:
        """Recover anomalous request fields from a confirmed multi-step crash.

        Firmware overflow PoCs commonly write a benign value and then submit an
        anomalously large value on the same route.  Both form fields and
        declarative SOAPAction values are compared route-relative; growth is
        controller evidence and never supplies a patch address by itself.
        """
        if not isinstance(reproduction, dict):
            return []
        outcome = reproduction.get("outcome")
        details = reproduction.get("detail")
        if outcome is None and isinstance(details, list) and any(
                isinstance(item, dict)
                and item.get("status") == "fault_confirmed"
                for item in details):
            outcome = "fatal_exit"
        if reproduction.get("confirmed") is not True or \
                outcome != "fatal_exit":
            return []
        if not isinstance(details, list):
            return []

        routes: dict[tuple[str, str], list[dict]] = {}
        query_routes: dict[tuple[str, str], list[dict]] = {}
        soap_routes: dict[tuple[str, str], list[tuple[str, object]]] = {}
        body_routes: dict[tuple[str, str], list[dict]] = {}
        protocol_label = str(reproduction.get("protocol") or "")
        for item in details:
            if not isinstance(item, dict) or item.get("status") not in {
                    "ok", "fault_confirmed"}:
                continue
            request = item.get("request")
            if not isinstance(request, dict):
                continue
            # SOAP/XML requests may be declarative and carry neither method
            # nor path; the protocol plus SOAPAction still identifies the
            # route for a body-field growth comparison.
            body_fields = cls._xml_body_fields(
                request.get("xml_body"))
            if body_fields:
                body_route = (protocol_label,
                              str(request.get("soap_action")
                                  if isinstance(request.get("soap_action"), str)
                                  else request.get("path") or ""))
                body_routes.setdefault(body_route, []).append({
                    "status": item.get("status"),
                    "fields": body_fields,
                    "container": (
                        cls._xml_anomalous_element_container(
                            request.get("xml_body"))
                        if XML_ELEMENT_NAME_FIELD in body_fields else None),
                })
            soap_value = cls._soap_action_text(
                request.get("soap_action"))
            if soap_value is not None:
                # A declarative SOAP request need not carry method/path in
                # reproduction detail; the protocol remains a stable route.
                soap_route = (protocol_label,
                              str(request.get("path") or ""))
                soap_routes.setdefault(soap_route, []).append(
                    (soap_value, request.get("soap_action")))

            method, path, form = (request.get("method"), request.get("path"),
                                  request.get("form"))
            if not isinstance(method, str) or not isinstance(path, str):
                continue
            route_path, query_form = (
                cls._path_query_form(path))
            query_routes.setdefault((method, route_path), []).append(
                query_form)
            path = route_path
            if item.get("status") == "ok" and isinstance(form, dict):
                routes.setdefault((method, path), []).append(form)

        path_groups: dict[str, list[str]] = {}
        for item in details:
            if not isinstance(item, dict) or item.get("status") not in {
                    "ok", "fault_confirmed"}:
                continue
            request = item.get("request")
            if not isinstance(request, dict):
                continue
            method, path = request.get("method"), request.get("path")
            if isinstance(method, str) and isinstance(path, str):
                path = cls._path_query_form(path)[0]
                path_groups.setdefault(method, []).append(path)

        distinctive: list[dict] = []
        for method, paths in path_groups.items():
            for earlier, later in ((left, right)
                                   for left in paths for right in paths
                                   if left is not right):
                grew = len(later) >= 64 and \
                    len(later) >= 4 * max(1, len(earlier))
                if not grew or later == earlier:
                    continue
                request = {"method": method, "path": later}
                if request not in distinctive:
                    distinctive.append(request)
        for (method, path), forms in routes.items():
            for earlier in forms:
                for later in forms:
                    if earlier is later:
                        continue
                    for key, later_value in later.items():
                        earlier_value = earlier.get(key)
                        if not isinstance(key, str) or \
                                not isinstance(later_value, str) or \
                                not isinstance(earlier_value, str):
                            continue
                        grew = len(later_value) >= 128 and \
                            len(later_value) >= 4 * max(1, len(earlier_value))
                        if not grew or later_value == earlier_value:
                            continue
                        request = {"method": method, "path": path,
                                   "form": {key: later_value}}
                        if request not in distinctive:
                            distinctive.append(request)
        for (method, path), forms in query_routes.items():
            for earlier in forms:
                for later in forms:
                    if earlier is later:
                        continue
                    for key, later_value in later.items():
                        earlier_value = earlier.get(key)
                        if not isinstance(key, str) or \
                                not isinstance(later_value, str) or \
                                not (earlier_value is None
                                     or isinstance(earlier_value, str)):
                            continue
                        grew = len(later_value) >= 64 and \
                            len(later_value) >= 4 * max(1, len(
                                earlier_value or ""))
                        if not grew or later_value == earlier_value:
                            continue
                        request = {"method": method, "path": path,
                                   "form": {key: later_value}}
                        if request not in distinctive:
                            distinctive.append(request)

        # XML/SOAP bodies carry the attacker value inside an element.  The
        # element name is the firmware's field name (HNAP ``Action``, ...),
        # so compare the same element across requests on the same route and
        # report the measured length alongside the field name.  A normal
        # control often omits the element entirely (GetDeviceSettings has no
        # Action); that absence is the baseline, not a reason to skip it.
        for (route, path), entries in body_routes.items():
            fault_entries = [item for item in entries
                             if item.get("status") == "fault_confirmed"]
            for later in fault_entries:
                for key, later_value in later["fields"].items():
                    if not isinstance(key, str) or not key or \
                            not isinstance(later_value, str):
                        continue
                    baselines = [item["fields"][key] for item in entries
                                 if item.get("status") == "ok"
                                 and isinstance(item["fields"].get(key), str)]
                    baseline_length = min(
                        (len(value.encode("utf-8")) for value in baselines),
                        default=None)
                    later_length = len(later_value.encode("utf-8"))
                    grew = later_length >= 128 and (
                        baseline_length is None
                        or later_length >= 4 * max(1, baseline_length))
                    if not grew:
                        continue
                    request = {
                        "protocol": route, "path": path,
                        "body_field": key,
                        "body_field_length": later_length,
                        "baseline_field_length": baseline_length,
                    }
                    container = later.get("container")
                    if key == XML_ELEMENT_NAME_FIELD \
                            and isinstance(container, str):
                        request["body_field_container"] = container
                    if request not in distinctive:
                        distinctive.append(request)

        for values in soap_routes.values():
            for earlier, later in ((left, right)
                                   for left in values for right in values
                                   if left is not right):
                earlier_value, _ = earlier
                later_value, later_source = later
                grew = len(later_value) >= 128 and \
                    len(later_value) >= 4 * max(1, len(earlier_value))
                if not grew or later_value == earlier_value:
                    continue
                request = {"soap_action": later_source}
                if request not in distinctive:
                    distinctive.append(request)
        return distinctive

    @staticmethod
    def _xml_body_fields(body: object) -> dict[str, str]:
        """Return bounded ``<tag>text</tag>`` leaves from a request body.

        Only leaf text is returned.  Nested markup and attributes are left
        out so a growth comparison never treats structural XML as a value.

        An element *name* can itself be the attacker value (the firmware
        copies the local name of the first ``soap:Body`` child into a fixed
        buffer).  Such a name never matches the leaf pattern above once it
        exceeds the tag-length bound, so it is surfaced under the reserved
        ``XML_ELEMENT_NAME_FIELD`` key and takes part in the same growth
        comparison as any leaf value.
        """
        if not isinstance(body, (str, bytes)) or len(body) > 4 * 1024 * 1024:
            return {}
        if isinstance(body, bytes):
            try:
                body = body.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                return {}
        fields: dict[str, str] = {}
        for match in re.finditer(r"<([A-Za-z_][\w.:-]+)[\s>/]", body):
            tag = match.group(1)
            if len(tag) >= XML_ELEMENT_NAME_ANOMALY_BYTES \
                    and XML_ELEMENT_NAME_FIELD not in fields:
                fields[XML_ELEMENT_NAME_FIELD] = tag
        for match in re.finditer(r"<([A-Za-z_][\w.:-]{0,63})>\s*([^<]*?)\s*</\1>",
                                 body):
            tag, text = match.group(1), match.group(2)
            if tag not in fields:
                fields[tag] = text
            if len(fields) >= 64:
                break
        return fields

    @staticmethod
    def _xml_anomalous_element_container(body: object) -> str | None:
        """Name of the element that directly holds the anomalous element.

        The anomalous name is a payload (a run of one character), so it is
        useless as a binary search seed.  Its parent is protocol structure
        (``soap:Body``) and is what the handler looks up before cloning the
        child, which makes it the neutral anchor the model needs.
        """
        if not isinstance(body, str):
            return None
        stack: list[str] = []
        for match in re.finditer(r"<(/?)([A-Za-z_][\w.:-]*)([^>]*)>", body):
            closing, name, rest = match.groups()
            if closing:
                if stack and stack[-1] == name:
                    stack.pop()
                continue
            if len(name) >= XML_ELEMENT_NAME_ANOMALY_BYTES:
                return stack[-1] if stack else None
            if not rest.rstrip().endswith("/"):
                stack.append(name)
        return None

    @staticmethod
    def _fatal_route_seed_terms(requests: list[dict]) -> list[str]:
        """Return neutral strings that identify an anomalous request route."""
        terms: list[str] = []
        for request in requests:
            form = request.get("form")
            path = request.get("path")
            body_field = request.get("body_field")
            container = request.get("body_field_container")
            if "soap_action" in request:
                # CGI materializes HTTP headers as stable environment names;
                # this remains a neutral string seed, not a patch conclusion.
                terms.extend(("HTTP_SOAPACTION", "SOAPACTION"))
            if isinstance(body_field, str) and len(body_field) >= 2 \
                    and body_field != XML_ELEMENT_NAME_FIELD:
                terms.append(body_field)
            if body_field == XML_ELEMENT_NAME_FIELD \
                    and isinstance(container, str) and len(container) >= 2:
                # The element name is payload; its parent is the seed.
                terms.append(container)
            if isinstance(form, dict):
                for key in form:
                    if isinstance(key, str) and len(key) >= 4:
                        terms.append(key)
            if isinstance(path, str):
                payload = path[1:] if path.startswith("/") else path
                if (len(payload) >= 128 and payload
                        and len(set(payload)) == 1
                        and payload.isascii() and payload.isprintable()):
                    # The anomalous value is the URI itself, not a filename
                    # seed.  Use the protocol field so the controller queries
                    # bounded request-source provenance.
                    terms.extend(("path", "uri"))
                else:
                    basename = path.rsplit("/", 1)[-1]
                    # ``request_source_dataflow`` rejects field names longer
                    # than 128 chars or containing whitespace; an oversized
                    # basename is still the URI payload, not a field literal.
                    if len(basename) >= 4 and len(basename) <= 128 \
                            and basename.isascii() \
                            and not any(ch.isspace() for ch in basename):
                        terms.append(basename)
                    elif len(payload) >= 128:
                        terms.extend(("path", "uri"))
        # Preserve form-field-first order: the anomalous field is a better
        # seed than the page basename when both are available.
        return list(dict.fromkeys(terms))

    def _anomalous_request_fields(self) -> list[dict]:
        """Measured sizes of the request fields that trigger the fault.

        The repair model needs the actual trigger length to compare against
        a statically recovered destination capacity; a large capacity alone
        reads as "ample" when the oversized input is never stated.  Only
        controller-measured sizes are reported, never the payload bytes.
        """
        try:
            distinctive = self._crash_distinctive_requests(self.reproduction)
        except (AttributeError, TypeError, ValueError):
            return []
        fields: list[dict] = []
        for request in distinctive:
            form = request.get("form")
            if isinstance(form, dict):
                for key, value in form.items():
                    if isinstance(key, str) and isinstance(value, str):
                        fields.append({
                            "field": key, "location": "form",
                            "trigger_length_bytes": len(
                                value.encode("utf-8"))})
            body_field = request.get("body_field")
            if isinstance(body_field, str):
                fields.append({
                    "field": body_field, "location": "xml_body",
                    "trigger_length_bytes": request.get(
                        "body_field_length"),
                    "baseline_length_bytes": request.get(
                        "baseline_field_length"),
                    **({"container": request["body_field_container"]}
                       if isinstance(request.get("body_field_container"), str)
                       else {}),
                })
            soap = request.get("soap_action")
            if soap is not None:
                text = self._soap_action_text(soap)
                if isinstance(text, str):
                    fields.append({
                        "field": "SOAPAction", "location": "http_header",
                        "trigger_length_bytes": len(text.encode("utf-8"))})
        return fields

    @classmethod
    def _marker_handler_coverage(cls, fault: dict, reproduction: dict | None,
                                 plan: dict | None, answers,
                                 fallback_request: dict | None = None,
                                 crash_contexts: list[dict] | None = None
                                 ) -> dict:
        """Recover mandatory handler checks from the model's own evidence.

        A URL/form data table can expose several executable pointers beside a
        confirmed request string.  The model previously was only advised to
        inspect every candidate; this state lets the controller enforce that
        all nearby handlers receive at least one decisive ``function_calls``
        inspection before unrelated disassembly or nomination.  Addresses are
        derived exclusively from answers already returned to the model.
        """
        requests = cls._confirmed_marker_requests(reproduction, plan, fault)
        if fault.get("outcome") == "fatal_exit":
            requests = cls._crash_distinctive_requests(reproduction)
        if not requests and fallback_request is not None:
            requests = [fallback_request]
        signatures = [signature for signature in
                      (cls._marker_request_signature(item)
                       for item in requests) if signature]
        outcome = fault.get("outcome")
        if ((outcome not in {"command_injection_marker", "fatal_exit"}
             and not is_semantic_violation_outcome(outcome))
                or not isinstance(answers, list)):
            return {"active": False, "handlers": []}

        fault_pcs: set[int] = set()
        return_addresses: set[int] = set()
        for context in crash_contexts or []:
            if not isinstance(context, dict):
                continue
            for key in ("pc_static", "pc"):
                address = cls._query_address(context.get(key))
                if address is not None:
                    fault_pcs.add(address)
            for key in ("ra_static", "ra"):
                address = cls._query_address(context.get(key))
                if address is not None:
                    return_addresses.add(address)
        crash_addresses = fault_pcs | return_addresses

        ascii_addresses: dict[int, str] = {}
        references: dict[int, list[dict]] = {}
        tables: dict[int, list[dict]] = {}
        functions: dict[int, dict] = {}
        call_arguments: dict[int, list[dict]] = {}
        request_sources: list[dict] = []
        registered_sites: set[int] = set()
        indirect_call_answers: list[dict] = []
        argument_flow_answers: list[dict] = []
        model_inspected_fatal_calls: set[int] = set()
        evidence_bound_call_arg_sites: set[int] = set()
        eligible_callee_names = (
            (FATAL_COPY_CALLEE_NAMES - {"memset"})
            | INPUT_LOOKUP_CALLEE_NAMES
            | STATE_STORE_CALLEE_NAMES)
        for record in answers:
            if not isinstance(record, dict):
                continue
            query, answer = record.get("query"), record.get("answer")
            if not isinstance(query, dict) or not isinstance(answer, dict):
                continue
            op = query.get("op")
            address = cls._query_address(
                query.get("address") or query.get("site")
                or query.get("function") or query.get("call"))
            if op == "ascii_search":
                text = query.get("text")
                if isinstance(text, str) and any(
                        len(text) >= 4 and text.lower() in signature
                        for signature in signatures):
                    for match in answer.get("matches", []):
                        if isinstance(match, dict):
                            found = cls._query_address(match.get("address"))
                            if found is not None:
                                ascii_addresses[found] = text
            elif op == "data_references" and address is not None:
                visible = answer.get("references")
                if isinstance(visible, list):
                    references[address] = [item for item in visible
                                           if isinstance(item, dict)]
            elif op == "register_patch_site":
                registered_site = cls._query_address(answer.get("site"))
                if registered_site is not None:
                    registered_sites.add(registered_site)
            elif op == "data_table_context" and address is not None:
                visible = answer.get("words")
                if isinstance(visible, list):
                    tables[address] = [item for item in visible
                                       if isinstance(item, dict)]
            elif op in {"containing_function", "inline_copy_sequence"} \
                    and address is not None:
                function = answer.get("function")
                if isinstance(function, dict):
                    functions[address] = function
            elif op == "call_arguments" and address is not None:
                arguments = answer.get("arguments")
                if isinstance(arguments, list):
                    call_arguments[address] = [
                        item for item in arguments
                        if isinstance(item, dict)]
                cap = (answer.get("destination_stack_capacity")
                       or answer.get("capacity"))
                if (isinstance(cap, dict)
                        and cap.get("decision") == "destination_stack_frame_established"
                        and answer.get("sequence") in {
                            "canonical_16_byte", "split_t9_jalr", "direct_bl"}):
                    evidence_bound_call_arg_sites.add(address)
                if (query.get("controller_inventory") is not True
                        and str(answer.get("callee") or "").lower() in eligible_callee_names
                        and (answer.get("redirectable") is True
                             or answer.get("sequence") in {
                                 "canonical_16_byte", "split_t9_jalr", "direct_bl"})):
                    model_inspected_fatal_calls.add(address)
            elif op == "function_calls" and query.get("controller_inventory") is not True:
                for call in answer.get("calls") or []:
                    if (isinstance(call, dict)
                            and call.get("redirectable") is True
                            and str(call.get("callee") or "").lower() in eligible_callee_names):
                        vaddr = cls._query_address(call.get("vaddr"))
                        if vaddr is not None:
                            model_inspected_fatal_calls.add(vaddr)
            elif op == "request_source_dataflow":
                field = query.get("field", query.get("text"))
                if isinstance(field, str) and any(
                        len(field) >= 4 and field.lower() in signature
                        for signature in signatures):
                    request_sources.append({"field": field, "answer": answer})
            elif op == "indirect_calls":
                calls = answer.get("calls")
                if isinstance(calls, list):
                    for item in calls:
                        if isinstance(item, dict):
                            indirect_call_answers.append(item)
                            if (query.get("controller_inventory") is not True
                                    and item.get("redirectable") is True
                                    and str(item.get("callee") or "").lower() in eligible_callee_names):
                                vaddr = cls._query_address(item.get("vaddr"))
                                if vaddr is not None:
                                    model_inspected_fatal_calls.add(vaddr)
            elif op == "argument_flow" and address is not None:
                address = (cls._query_address(answer.get("address"))
                           or cls._query_address(answer.get("site"))
                           or address)
                argument_flow_answers.append({"address": address,
                                              "answer": answer})
                if (query.get("controller_inventory") is not True
                        and str(answer.get("callee") or "").lower() in eligible_callee_names
                        and (answer.get("redirectable") is True
                             or answer.get("call_sequence") in {
                                 "canonical_16_byte", "split_t9_jalr", "direct_bl"})):
                    model_inspected_fatal_calls.add(address)
                # argument_flow is a superset of call_arguments for the same
                # call (it resolves and annotates those arguments).  Count it
                # as sibling argument evidence so the model is not forced to
                # repeat a weaker query it has already surpassed.
                arguments = answer.get("arguments")
                resolved_site = (
                    cls._query_address(answer.get("site"))
                    or cls._query_address(answer.get("address"))
                    or address)
                if (isinstance(arguments, list)
                        and resolved_site is not None
                        and resolved_site not in call_arguments):
                    call_arguments[resolved_site] = [
                        item for item in arguments
                        if isinstance(item, dict)]

        recovered: dict[int, dict] = {}
        gp_reference_routes: list[dict] = []
        overflow = False
        for string_address, text in ascii_addresses.items():
            for reference in references.get(string_address, []):
                if reference.get("kind") in {
                        "gp_base_offset", "gp_base_addend", "literal_pair"}:
                    reference_address = cls._query_address(reference.get("vaddr"))
                    if reference_address is None:
                        continue
                    route = {
                        "request_string": text,
                        "string_address": string_address,
                        "string_address_hex": f"0x{string_address:08x}",
                        "reference_address": reference_address,
                        "reference_address_hex": f"0x{reference_address:08x}",
                        "reference_kind": reference.get("kind"),
                        "gp_vaddr": cls._query_address(reference.get("gp_vaddr")),
                        "base_value": cls._query_address(
                            reference.get("base_value")),
                        "addend": reference.get("addend"),
                    }
                    if route not in gp_reference_routes:
                        gp_reference_routes.append(route)
                    function = functions.get(reference_address)
                    if not isinstance(function, dict):
                        continue
                    source = {
                        **route,
                        "handler_address": function.get("start"),
                        "handler_address_hex": (
                            f"0x{function.get('start', 0):08x}"),
                    }
                    handler = cls._query_address(function.get("start"))
                    if handler is None:
                        continue
                    existing = recovered.get(handler)
                    if existing is None:
                        recovered[handler] = {
                            "address": handler,
                            "address_hex": f"0x{handler:08x}",
                            "covered": False,
                            "sources": [source],
                        }
                    elif source not in existing["sources"]:
                        existing["sources"].append(source)
                    continue
                if reference.get("kind") != "word":
                    continue
                table_address = cls._query_address(reference.get("vaddr"))
                if table_address is None:
                    continue
                words = tables.get(table_address, [])
                ordered = sorted(
                    ((index, word) for index, word in enumerate(words)
                     if cls._query_address(word.get("vaddr")) is not None),
                    key=lambda item: cls._query_address(
                        item[1].get("vaddr")))
                for index, word in ordered:
                    value = cls._query_address(word.get("value"))
                    if (word.get("classification") != "ascii_pointer"
                            or value != string_address):
                        continue
                    for direction in (-1, 1):
                        if direction < 0:
                            candidate_indices = range(
                                index - 1,
                                max(0, index - MARKER_HANDLER_WINDOW_WORDS) - 1,
                                -1)
                        else:
                            candidate_indices = range(
                                index + 1,
                                min(len(ordered),
                                    index + MARKER_HANDLER_WINDOW_WORDS + 1))
                        for candidate_index in candidate_indices:
                            handler_word = ordered[candidate_index][1]
                            if handler_word.get("classification") != \
                                    "executable_pointer":
                                continue
                            handler = cls._query_address(
                                handler_word.get("value"))
                            if handler is None:
                                continue
                            source = {
                                "request_string": text,
                                "string_address": string_address,
                                "string_address_hex":
                                    f"0x{string_address:08x}",
                                "table_address": table_address,
                                "table_address_hex":
                                    f"0x{table_address:08x}",
                                "string_word_vaddr": cls._query_address(
                                    word.get("vaddr")),
                                "handler_word_vaddr": cls._query_address(
                                    handler_word.get("vaddr")),
                                "distance_words": abs(candidate_index - index),
                            }
                            existing = recovered.get(handler)
                            if existing is None:
                                recovered[handler] = {
                                    "address": handler,
                                    "address_hex": f"0x{handler:08x}",
                                    "covered": False,
                                    "sources": [source],
                                }
                            elif source not in existing["sources"]:
                                existing["sources"].append(source)
                            break

                    # A CGI dispatch table can point to the smaller field-name
                    # table rather than directly to the string.  Follow that
                    # second table only when the model has already queried both
                    # its reference and context.
                    for second_reference in references.get(table_address, []):
                        if second_reference.get("kind") != "word":
                            continue
                        second_table = cls._query_address(
                            second_reference.get("vaddr"))
                        if second_table is None:
                            continue
                        second_words = tables.get(second_table, [])
                        second_ordered = sorted(
                            ((second_index, second_word)
                             for second_index, second_word in
                             enumerate(second_words)
                             if cls._query_address(
                                 second_word.get("vaddr")) is not None),
                            key=lambda item: cls._query_address(
                                item[1].get("vaddr")))
                        for second_index, second_word in second_ordered:
                            if (second_word.get("classification") !=
                                    "data_pointer" or
                                    cls._query_address(
                                        second_word.get("value")) != table_address):
                                continue
                            for direction in (-1, 1):
                                if direction < 0:
                                    indices = range(
                                        second_index - 1,
                                        max(0, second_index -
                                            MARKER_HANDLER_WINDOW_WORDS) - 1,
                                        -1)
                                else:
                                    indices = range(
                                        second_index + 1,
                                        min(len(second_ordered),
                                            second_index +
                                            MARKER_HANDLER_WINDOW_WORDS + 1))
                                for candidate_index in indices:
                                    handler_word = \
                                        second_ordered[candidate_index][1]
                                    if handler_word.get("classification") != \
                                            "executable_pointer":
                                        continue
                                    handler = cls._query_address(
                                        handler_word.get("value"))
                                    if handler is None:
                                        continue
                                    source = {
                                        "request_string": text,
                                        "string_address": string_address,
                                        "string_address_hex":
                                            f"0x{string_address:08x}",
                                        "table_address": second_table,
                                        "table_address_hex":
                                            f"0x{second_table:08x}",
                                        "field_table_address": table_address,
                                        "field_table_address_hex":
                                            f"0x{table_address:08x}",
                                        "string_word_vaddr": cls._query_address(
                                            second_word.get("vaddr")),
                                        "handler_word_vaddr": cls._query_address(
                                            handler_word.get("vaddr")),
                                        "distance_words": abs(
                                            candidate_index - second_index),
                                    }
                                    existing = recovered.get(handler)
                                    if existing is None:
                                        recovered[handler] = {
                                            "address": handler,
                                            "address_hex":
                                                f"0x{handler:08x}",
                                            "covered": False,
                                            "sources": [source],
                                        }
                                    elif source not in existing["sources"]:
                                        existing["sources"].append(source)

        for source in request_sources:
            answer = source["answer"]
            answer_functions: dict[int, dict] = {}
            for function in answer.get("functions", []):
                if not isinstance(function, dict):
                    continue
                start = cls._query_address(function.get("start"))
                if start is not None:
                    answer_functions[start] = function

            def source_handler(function: dict | None,
                               reference_address: int | None) -> dict | None:
                start = (cls._query_address(function.get("start"))
                         if isinstance(function, dict) else None)
                if start is None:
                    return None
                if start not in answer_functions and isinstance(function, dict):
                    answer_functions[start] = function
                route = {
                    "request_string": source["field"],
                    "reference_kind": "request_source_dataflow",
                    "reference_address": reference_address,
                    "reference_address_hex": (
                        f"0x{reference_address:08x}"
                        if reference_address is not None else None),
                    "decision": answer.get("decision"),
                }
                handler = recovered.get(start)
                if handler is None:
                    handler = {
                        "address": start,
                        "address_hex": f"0x{start:08x}",
                        "covered": False,
                        "sources": [route],
                    }
                    recovered[start] = handler
                elif route not in handler["sources"]:
                    handler["sources"].append(route)
                if isinstance(function, dict):
                    handler["function"] = function
                return handler

            first_lookup = next((
                item for item in answer.get("input_lookups", [])
                if isinstance(item, dict)), None)
            first_lookup_site = cls._query_address(
                first_lookup.get("site")) if first_lookup else None
            for function in list(answer_functions.values()):
                source_handler(function, first_lookup_site)
            for consumer in answer.get("direct_source_consumers", []):
                if not isinstance(consumer, dict):
                    continue
                handler = source_handler(
                    consumer.get("function"),
                    cls._query_address(consumer.get("site")))
                if handler is None or consumer.get("redirectable") is not True:
                    continue
                normalizer = {
                    "site": consumer.get("site"),
                    "site_hex": consumer.get("site_hex"),
                    "callee": consumer.get("callee"),
                    "origin_class": consumer.get("origin_class"),
                }
                normalizers = handler.setdefault("source_normalizers", [])
                if normalizer not in normalizers:
                    normalizers.append(normalizer)

        if len(recovered) > MARKER_HANDLER_COVERAGE_LIMIT:
            overflow = True
            fallback_distance = MARKER_HANDLER_WINDOW_WORDS + 1
            ranked = sorted(
                recovered.values(),
                key=lambda item: min(
                    source.get("distance_words", fallback_distance)
                    if type(source.get(
                        "distance_words", fallback_distance)) is int
                    else fallback_distance
                    for source in item["sources"]))
            kept = {item["address"]: item for item in
                    ranked[:MARKER_HANDLER_COVERAGE_LIMIT]}
        else:
            kept = recovered

        for record in answers:
            if not isinstance(record, dict):
                continue
            query, answer = record.get("query"), record.get("answer")
            if not isinstance(query, dict) or not isinstance(answer, dict):
                continue
            if query.get("op") != "function_calls":
                continue
            address = cls._query_address(
                query.get("address") or query.get("function")
                or query.get("site") or query.get("call"))
            handler = kept.get(address)
            answer_function = answer.get("function")
            answer_start = (
                cls._query_address(answer_function.get("start"))
                if isinstance(answer_function, dict) else None)
            if handler is None and answer_start is not None:
                # A crash-route query is issued at PC/RA, while the returned
                # function interval names the actual recovered handler.
                handler = kept.get(answer_start)
            if handler is None:
                continue
            calls = answer.get("calls")
            contains = query.get("contains")
            filtered = isinstance(contains, str) and bool(contains.strip())
            if isinstance(calls, list):
                if (not isinstance(handler.get("function"), dict)
                        and isinstance(answer.get("function"), dict)):
                    handler["function"] = answer["function"]
                existing_calls = handler.get("calls")
                if not isinstance(existing_calls, list):
                    existing_calls = []
                    handler["calls"] = existing_calls
                # Merge partial pages, but do not call a truncated broad page
                # complete.  A later sink can live beyond next_offset.
                for call in calls:
                    if isinstance(call, dict) and call not in existing_calls:
                        existing_calls.append(call)
                complete_page = False
                if filtered and calls:
                    # A decisive filtered call closes the old marker-handler
                    # coverage requirement without pretending to enumerate all calls.
                    complete_page = True
                elif not filtered:
                    start = answer.get("offset")
                    end = answer.get("next_offset")
                    if (type(end) is not int and type(start) is int
                            and type(answer.get("returned")) is int):
                        end = start + answer["returned"]
                    if type(end) is not int and type(start) is int:
                        end = start + len(calls)
                    if type(start) is int and type(end) is int:
                        pages = handler.setdefault("_pagination_pages", [])
                        pages.append((start, max(start, end)))
                        pages.sort()
                        merged: list[list[int]] = []
                        for low, high in pages:
                            if merged and low <= merged[-1][1]:
                                merged[-1][1] = max(merged[-1][1], high)
                            else:
                                merged.append([low, high])
                        total = answer.get("total")
                        complete_page = (
                            type(total) is int
                            and merged
                            and merged[0][0] <= 0
                            and merged[-1][1] >= total)
                        cursor = 0
                        for low, high in merged:
                            if low > cursor:
                                break
                            cursor = max(cursor, high)
                        handler["pending_pagination"] = {
                            "op": "function_calls",
                            "offset": cursor,
                            "reason": "broad_function_calls_page_incomplete",
                        }
                if complete_page:
                    handler["covered"] = True
                    handler.pop("pending_pagination", None)
                    if "covering_query" not in handler:
                        handler["covering_query"] = EvidenceSession.compact_query(
                            query)
                else:
                    if "pending_pagination" not in handler:
                        handler["pending_pagination"] = {
                            "op": "function_calls",
                            "offset": 0,
                            "reason": "broad_function_calls_page_incomplete",
                        }

        route_functions: dict[int, dict] = {}
        route_calls: set[int] = set()
        route_call_functions: dict[int, int] = {}
        route_call_records: dict[int, dict] = {}
        inline_copy_functions: set[int] = set()
        direct_jal_functions: set[int] = set()
        direct_jal_calls: dict[int, dict] = {}
        # Resolved, redirectable sinks from the controller's neutral static
        # inventory.  They are facts about the binary, never a nomination: a
        # site only becomes registerable once a model query has actually
        # covered it (see the disassemble/function_calls branches below).
        inventoried_sink_calls: dict[int, dict] = {}
        for record in answers:
            if not isinstance(record, dict):
                continue
            query, answer = record.get("query"), record.get("answer")
            if (not isinstance(query, dict) or not isinstance(answer, dict)
                    or query.get("op") != "function_calls"
                    or query.get("controller_inventory") is not True):
                continue
            for call in answer.get("calls", []) if isinstance(
                    answer.get("calls"), list) else []:
                if not isinstance(call, dict) \
                        or call.get("redirectable") is not True:
                    continue
                callee = str(call.get("callee") or "").lower()
                if callee not in (FATAL_COPY_CALLEE_NAMES
                                  | STATE_STORE_CALLEE_NAMES
                                  | INPUT_LENGTH_CALLEE_NAMES):
                    continue
                site = cls._query_address(call.get("vaddr"))
                if site is None:
                    continue
                inventoried_sink_calls[site] = {
                    "site": site,
                    "site_hex": f"0x{site:08x}",
                    "callee": call.get("callee"),
                    "sequence": call.get("sequence", "canonical_16_byte"),
                    "redirectable": True,
                }
        if fault.get("outcome") == "fatal_exit":
            # A disassembly window is model-visible evidence for every
            # indexed call it covers, whether or not the rehost produced a
            # PC/RA.  CGI-style rehosts often exit without registers; the
            # model's own reads must still be able to nominate a call there.
            # Only calls already in the controller's static sink inventory
            # qualify, so this never invents a candidate.
            for record in answers:
                if not isinstance(record, dict):
                    continue
                query, answer = record.get("query"), record.get("answer")
                if (not isinstance(query, dict) or not isinstance(answer, dict)
                        or query.get("op") != "disassemble"):
                    continue
                window = answer.get("window")
                instructions = (window.get("instructions")
                                if isinstance(window, dict) else None)
                if not isinstance(instructions, list):
                    continue
                covered = {
                    cls._query_address(item.get("vaddr"))
                    for item in instructions if isinstance(item, dict)}
                covered.discard(None)
                for site, call_record in inventoried_sink_calls.items():
                    if site not in covered:
                        continue
                    route_calls.add(site)
                    route_call_records.setdefault(site, {
                        **call_record, "source_query": "disassemble"})
        if fault.get("outcome") == "fatal_exit":
            # Route-sink vocabulary is loop invariant; defining it inside the
            # answer loop left ``fatal_sinks`` unbound when the model had not
            # returned any call page yet.
            fatal_sinks = {"strcpy", "strncpy", "sprintf", "snprintf",
                           "memcpy", "memmove"}
            state_sinks = {"nvram_set", "bcm_nvram_set", "atvsvc_set"}
            for record in answers:
                if not isinstance(record, dict):
                    continue
                query, answer = record.get("query"), record.get("answer")
                if not isinstance(query, dict) or not isinstance(answer, dict):
                    continue
                if query.get("controller_inventory") is True:
                    # The neutral inventory is a lookup table, never a
                    # model inspection.  It must not promote every sink.
                    continue
                address = cls._query_address(
                    query.get("address") or query.get("function")
                    or query.get("site") or query.get("call"))
                function = answer.get("function")
                start = (cls._query_address(function.get("start"))
                         if isinstance(function, dict) else None)
                end = (cls._query_address(function.get("end"))
                       if isinstance(function, dict) else None)
                if start is None and address is not None:
                    # A compacted historical function_calls answer may carry
                    # no function block; recover it from a route function
                    # that was already established to contain the address.
                    for route_start, route_function in route_functions.items():
                        if (route_function["start"] <= address
                                <= route_function.get("end", route_start)):
                            start, end = route_start, route_function.get(
                                "end", route_start)
                            break
                function_contains_fault = bool(
                    start is not None and end is not None and end >= start
                    and any(start <= fault_pc <= end
                            for fault_pc in fault_pcs))
                on_crash_address = address in crash_addresses
                known_route_start = address in route_functions
                # Without PC/RA (common for per-request CGI rehosts) a calls
                # page is still decisive when it returns a statically
                # inventoried sink.  Treat that as a crash-route seed so the
                # returned redirectable calls become registerable.
                calls_answer = answer.get("calls")
                touches_inventoried_sink = (
                    fault.get("outcome") == "fatal_exit"
                    and query.get("op") == "function_calls"
                    and isinstance(calls_answer, list)
                    and any(
                        cls._query_address(call.get("vaddr"))
                        in inventoried_sink_calls
                        for call in calls_answer if isinstance(call, dict)))
                if query.get("op") == "containing_function":
                    if (on_crash_address or function_contains_fault) \
                            and start is not None:
                        route_functions[start] = {
                            "start": start,
                            "end": end or start,
                            "source_query_address": address,
                        }
                    continue
                if query.get("op") != "function_calls":
                    if query.get("op") == "inline_copy_sequence":
                        inline_start = (
                            cls._query_address(function.get("start"))
                            if isinstance(function, dict) else None)
                        queried_start = (
                            address if address in route_functions else None)
                        recovered_start = inline_start if inline_start in (
                            route_functions) else queried_start
                        if recovered_start is not None:
                            inline_copy_functions.add(recovered_start)
                        # Inline recovery is itself model-visible evidence.
                        # Its direct JALs feed the same capability index as a
                        # function_calls answer instead of remaining a mere
                        # "function was inspected" fact.
                        for call in answer.get("direct_calls", []):
                            if not (isinstance(call, dict)
                                    and call.get("kind") == "direct_jal"
                                    and call.get("redirectable") is True):
                                continue
                            call_site = cls._query_address(call.get("vaddr"))
                            target = cls._query_address(call.get("target"))
                            if call_site is None or target is None:
                                continue
                            function_start = start or recovered_start
                            contains_fault = bool(
                                function_start is not None
                                and any(
                                    route_functions[function_start]["start"]
                                    <= fault_pc
                                    <= route_functions[function_start]["end"]
                                    for fault_pc in fault_pcs
                                    if function_start in route_functions))
                            direct_jal_calls[call_site] = {
                                "site": call_site,
                                "site_hex": f"0x{call_site:08x}",
                                "target": target,
                                "target_hex": f"0x{target:08x}",
                                "original_call_recovery": (
                                    "j original target; nop"),
                                "delay_slot_policy": "preserve_inline",
                                "trampoline_contract_version": 2,
                                "function": function_start,
                                "function_hex": (
                                    f"0x{function_start:08x}"
                                    if function_start is not None else None),
                                "contains_crash_address": contains_fault,
                                "contains_fault_pc": contains_fault,
                                "source_query": "inline_copy_sequence",
                            }
                    continue
                if not (on_crash_address or known_route_start
                        or function_contains_fault
                        or (not crash_addresses and touches_inventoried_sink)):
                    continue
                if start is not None:
                    route_functions[start] = {
                        "start": start,
                        "end": end or start,
                        "source_query_address": address,
                    }
                calls = answer.get("calls")
                if not isinstance(calls, list):
                    continue
                if start is not None and any(
                        isinstance(call, dict)
                        and call.get("kind") == "direct_jal"
                        and call.get("redirectable") is True
                        for call in calls):
                    direct_jal_functions.add(start)
                for call in calls:
                    if (isinstance(call, dict)
                            and call.get("kind") == "direct_jal"
                            and call.get("redirectable") is True):
                        call_site = cls._query_address(call.get("vaddr"))
                        target = cls._query_address(call.get("target"))
                        if call_site is not None and target is not None:
                            direct_jal_calls[call_site] = {
                                "site": call_site,
                                "site_hex": f"0x{call_site:08x}",
                                "target": target,
                                "target_hex": f"0x{target:08x}",
                                "original_call_recovery": (
                                    "j original target; nop"),
                                "delay_slot_policy": "preserve_inline",
                                "trampoline_contract_version": 2,
                                "function": start,
                                "function_hex": (
                                    f"0x{start:08x}" if start is not None
                                    else None),
                                "contains_crash_address": (
                                    function_contains_fault),
                                "contains_fault_pc": function_contains_fault,
                                "source_query": "function_calls",
                            }
                has_input_lookup = any(
                    isinstance(call, dict)
                    and str(call.get("callee") or "").lower()
                    in INPUT_LOOKUP_CALLEE_NAMES
                    for call in calls)
                route_sinks = fatal_sinks | (
                    (state_sinks | INPUT_LENGTH_CALLEE_NAMES)
                    if has_input_lookup else set())
                for call in calls:
                    callee = str(call.get("callee") or "").lower()
                    if not isinstance(call, dict) or \
                            call.get("redirectable") is not True or \
                            callee not in route_sinks:
                        continue
                    call_site = cls._query_address(call.get("vaddr"))
                    if call_site is not None:
                        route_calls.add(call_site)
                        route_call_records[call_site] = {
                            "site": call_site,
                            "site_hex": f"0x{call_site:08x}",
                            "callee": call.get("callee"),
                            "function": start,
                            "function_hex": (
                                f"0x{start:08x}" if start is not None
                                else None),
                            "sequence": call.get(
                                "sequence", "canonical_16_byte"),
                            "redirectable": True,
                            "source_query": "function_calls",
                        }
                        if start is not None:
                            route_call_functions[call_site] = start

        def handler_rank(item: dict) -> tuple[int, int]:
            distances = [source.get("distance_words")
                         for source in item.get("sources", [])
                         if isinstance(source, dict)
                         and type(source.get("distance_words")) is int]
            return (min(distances, default=999), item["address"])

        handlers = sorted(kept.values(), key=handler_rank)
        distinctive_requests = cls._crash_distinctive_requests(reproduction)
        seed_terms = cls._fatal_route_seed_terms(distinctive_requests) \
            if fault.get("outcome") == "fatal_exit" else []
        searched_seed_terms = {
            text.lower() for text in ascii_addresses.values()
        }
        controller_seed_attempted = any(
            record.get("origin") == "controller"
            and isinstance(record.get("query"), dict)
            and record["query"].get("op") == "ascii_search"
            and isinstance(record["query"].get("text"), str)
            and any(term.lower() in record["query"]["text"].lower()
                    for term in cls._fatal_route_seed_terms(
                        cls._crash_distinctive_requests(reproduction)))
            for record in answers if isinstance(record, dict))
        route_seed_required = bool(
            seed_terms
            and not any(
                term.lower() == searched or term.lower() in searched
                for term in seed_terms
                for searched in searched_seed_terms)
            and not controller_seed_attempted)
        crash_route = {
            "available": bool(crash_addresses),
            "addresses": sorted(crash_addresses),
            "address_hexes": [f"0x{item:08x}"
                              for item in sorted(crash_addresses)],
            "recovered_functions": sorted(
                route_functions.values(), key=lambda item: item["start"]),
            "eligible_calls": sorted(route_calls),
            "eligible_calls_hex": [f"0x{item:08x}"
                                   for item in sorted(route_calls)],
            "provenance": (
                "External PC/RA are untrusted query starting points; eligible "
                "calls come only from model-initiated function_calls, "
                "inline_copy_sequence, or disassemble answers that cover a "
                "statically inventoried redirectable sink"),
        } if fault.get("outcome") == "fatal_exit" else {"available": False}
        if crash_route.get("available") or route_calls:
            crash_route["fault_pcs"] = sorted(fault_pcs)
            crash_route["fault_pc_hexes"] = [
                f"0x{item:08x}" for item in sorted(fault_pcs)]
            crash_route["return_addresses"] = sorted(return_addresses)
            crash_route["return_address_hexes"] = [
                f"0x{item:08x}" for item in sorted(return_addresses)]
            crash_route["direct_jal_functions"] = sorted(
                direct_jal_functions)
            crash_route["direct_jal_functions_hex"] = [
                f"0x{item:08x}" for item in sorted(direct_jal_functions)]
            crash_route["direct_jal_calls"] = sorted(
                direct_jal_calls.values(), key=lambda item: item["site"])
            capability_by_site: dict[int, dict] = {}
            for site, record in route_call_records.items():
                direct = direct_jal_calls.get(site)
                record_function = record.get("function")
                record_function_range = (
                    route_functions.get(record_function)
                    if isinstance(route_functions.get(record_function), dict)
                    else None)
                # Only a call whose containing function is known to hold the
                # fault PC qualifies; a disassemble/inventory-sourced record
                # has no function and cannot be placed relative to the PC.
                in_crash_function = (
                    record_function_range is not None and any(
                        record_function_range["start"] <= pc
                        <= record_function_range.get("end", record_function)
                        for pc in fault_pcs))
                capability_by_site[site] = {
                    **record,
                    **({"sequence": "direct_jal",
                        "target": direct["target"],
                        "target_hex": direct["target_hex"]}
                       if direct else {}),
                    "capabilities": [
                        "wrapper_pass_or_skip",
                        "diagnostic_bounded_normalization_candidate",
                        *(["direct_redirect"] if direct else []),
                    ],
                    **({"precedes_fault_pc": True}
                       if (str(record.get("callee") or "").lower()
                           in fatal_sinks
                           and any(site < pc for pc in fault_pcs)
                           # The copy must live in the function that
                           # contains the fault PC; a sink in an unrelated
                           # lower-addressed function is not a crash-function
                           # hypothesis (DIR-1960: a model-queried strncpy in
                           # websFormHandler was mislabelled this way).
                           and in_crash_function) else {}),
                }
            for site, record in direct_jal_calls.items():
                capability_by_site[site] = {
                    **record,
                    "sequence": "direct_jal",
                    "capabilities": [
                        "direct_redirect", "wrapper_pass_or_skip",
                        "diagnostic_bounded_normalization_candidate",
                    ],
                }
            capability_index = sorted(
                capability_by_site.values(), key=lambda item: item["site"])
            # Priority registration and the final marker gate must use one
            # arbitration universe.  Direct JAL helper calls are not classic
            # string-copy sinks, but they are model-returned redirectable
            # patch capabilities and therefore valid exact sites.
            route_calls.update(
                direct_jal_calls)
            route_call_records.update({
                site: record for site, record in direct_jal_calls.items()
            })
            crash_route["patch_site_capability_index"] = capability_index
            crash_route["patch_site_capability_index_hex"] = [
                item.get("site_hex") for item in capability_index]
            crash_route["inline_copy_functions"] = sorted(
                inline_copy_functions)
            crash_route["inline_copy_functions_hex"] = [
                f"0x{item:08x}" for item in sorted(inline_copy_functions)]
            crash_route["call_functions"] = {
                str(site): function
                for site, function in sorted(route_call_functions.items())
            }
        for handler in handlers:
            handler.pop("_pagination_pages", None)
        return {
            "active": True,
            "fault_outcome": fault.get("outcome"),
            "window_words": MARKER_HANDLER_WINDOW_WORDS,
            "candidate_limit": MARKER_HANDLER_COVERAGE_LIMIT,
            "candidate_limit_applied": overflow,
            "route_seed_required": route_seed_required,
            "route_seed_terms": seed_terms,
            "controller_seed_attempted": controller_seed_attempted,
            "handlers": handlers,
            "evidence_bound_registration_sites": sorted({
                *[item["address"] for item in argument_flow_answers
                  if item["answer"].get("capacity", {}).get("decision")
                  == "destination_stack_frame_established"
                  and (any(
                      cls._query_address(call.get("vaddr")) == item["address"]
                      and call.get("redirectable") is True
                      for call in indirect_call_answers)
                      or item["answer"].get("call_sequence") in {
                          "canonical_16_byte", "split_t9_jalr", "direct_bl"})],
                *evidence_bound_call_arg_sites,
            }),
            "model_inspected_fatal_calls": sorted(model_inspected_fatal_calls),
            "request_source_dataflows": [
                {
                    "field": item["field"],
                    "decision": item["answer"].get("decision"),
                    "warnings": item["answer"].get("warnings"),
                    "candidate_source_normalizers": (
                        item["answer"].get(
                            "candidate_source_normalizers", [])),
                }
                for item in request_sources
            ],
            "registered_sites": sorted(registered_sites),
            "gp_reference_routes": gp_reference_routes,
            "call_arguments": call_arguments,
            "argument_flow_answers": [
                {"address": item["address"],
                 "address_hex": f"0x{item['address']:08x}",
                 "field": item["answer"].get("field"),
                 "callee": item["answer"].get("callee"),
                 "capacity_decision": (
                     (item["answer"].get("capacity") or {}).get("decision")
                     if isinstance(item["answer"].get("capacity"), dict)
                     else None)}
                for item in argument_flow_answers],
            "pending_reference_addresses": [
                route["reference_address"]
                for route in gp_reference_routes
                if route["reference_address"] not in functions
            ],
            "reference_prologue_addresses": sorted({
                address for address in (
                    cls._query_address(reference.get("prologue_vaddr"))
                    for references in references.values()
                    for reference in references
                    if isinstance(reference, dict))
                if address is not None
            }),
            "uncovered_addresses": [item["address"] for item in handlers
                                    if not item.get("covered")],
            "crash_route": crash_route,
            "inline_copy_gate": {
                "active": bool(
                    fault.get("outcome") == "fatal_exit"
                    and crash_route.get("available")
                    and crash_route.get("eligible_calls")),
                "rule": (
                    "Before registering a weakly bound fatal sink in a "
                    "recovered crash function, run inline_copy_sequence on "
                    "that already returned function. Inline stores are not "
                    "patch sites; direct JAL helpers are eligible only when "
                    "redirectable is true."),
            },
        }

    def _apply_marker_coverage(self, coverage: dict) -> dict:
        """Store a coverage snapshot on this instance and return it.

        ``_marker_handler_coverage`` is a classmethod and must not write
        shared state.  Every instance-level caller funnels its snapshot
        through here so ``_patch_site_terminal_status`` and the marker gate
        read the same instance-local capability set.
        """
        route = coverage.get("crash_route")
        if isinstance(route, dict):
            self._patch_site_capability_sites = {
                self._query_address(item.get("site"))
                for item in route.get("patch_site_capability_index", [])
                if isinstance(item, dict)
            } - {None}
        return coverage

    @classmethod
    def _gp_input_field_sink_candidates(
            cls, coverage: dict, excluded_sites: set[int] | None = None
            ) -> tuple[set[int], dict | None]:
        """Rank fatal sinks connected to a request field through a GP route.

        A rendering function can contain many ``sprintf`` calls that consume
        already-stored state.  If another GP-recovered handler performs both
        request lookup (``get_cgi``/``websGetVar``) and a nearby state/copy
        write, that input-to-store chain is better localization evidence.
        Exact argument/string evidence outranks proximity; proximity is only
        a fallback and never supplies an address by itself.
        """
        arguments_by_site = coverage.get("call_arguments")
        arguments_by_site = (arguments_by_site
                             if isinstance(arguments_by_site, dict) else {})
        excluded = excluded_sites or set()
        crash_route = coverage.get("crash_route")
        crash_route = crash_route if isinstance(crash_route, dict) else {}
        route_handlers = {
            address for address in (
                cls._query_address(item.get("start"))
                for item in crash_route.get("recovered_functions", [])
                if isinstance(item, dict))
            if address is not None
        }
        exact: set[int] = set()
        exact_by_handler: dict[int, set[int]] = {}
        length_guards: set[int] = set()
        length_by_handler: dict[int, set[int]] = {}
        nearby: dict[int, int] = {}
        for item in coverage.get("handlers", []):
            if not isinstance(item, dict) or not item.get("covered"):
                continue
            calls = item.get("calls")
            if not isinstance(calls, list):
                continue
            has_input_lookup = any(
                isinstance(call, dict)
                and str(call.get("callee") or "").lower()
                in INPUT_LOOKUP_CALLEE_NAMES
                for call in calls)
            if not has_input_lookup:
                continue
            sources = [
                source for source in item.get("sources", [])
                if isinstance(source, dict)
            ]
            confirmed_sources = [
                source for source in sources
                if source.get("reference_kind") in
                CONFIRMED_HANDLER_REFERENCE_KINDS
            ]
            has_state_store = any(
                isinstance(call, dict)
                and str(call.get("callee") or "").lower()
                in STATE_STORE_CALLEE_NAMES
                for call in calls)
            if not confirmed_sources and not (
                    has_input_lookup and has_state_store):
                continue
            request_strings = {
                str(source.get("request_string"))
                for source in sources
                if isinstance(source.get("request_string"), str)
            }
            reference_addresses = {
                address for address in (
                    cls._query_address(source.get("reference_address"))
                    for source in confirmed_sources)
                if address is not None
            }
            handler_length_guards: set[int] = set()
            handler_fatal_writes: set[int] = set()
            for call in calls:
                callee = str(call.get("callee") or "").lower()
                if (not isinstance(call, dict)
                        or call.get("redirectable") is not True
                        or callee not in (FATAL_COPY_CALLEE_NAMES
                                          | STATE_STORE_CALLEE_NAMES
                                          | INPUT_LENGTH_CALLEE_NAMES)):
                    continue
                site = cls._query_address(call.get("vaddr"))
                if site is None:
                    continue
                argument_names: set[str] = set()
                argument_answer = arguments_by_site.get(site, [])
                argument_answer = (argument_answer
                                   if isinstance(argument_answer, list)
                                   else [])
                for argument in argument_answer:
                    argument_names.update(binding_request_strings(argument))
                if callee in (FATAL_COPY_CALLEE_NAMES
                              | STATE_STORE_CALLEE_NAMES):
                    handler_fatal_writes.add(site)
                if argument_names & request_strings:
                    if callee in INPUT_LENGTH_CALLEE_NAMES:
                        handler_length_guards.add(site)
                        continue
                    exact.add(site)
                    handler_address = cls._query_address(item.get("address"))
                    if handler_address is not None:
                        exact_by_handler.setdefault(
                            handler_address, set()).add(site)
                    continue
                if argument_answer:
                    # A completed static answer that binds none of the
                    # confirmed request fields is not a stronger candidate by
                    # mere GP proximity.  Keep it out of the forced nomination
                    # list; the model may still investigate it explicitly.
                    continue
                distances = [abs(site - reference)
                             for reference in reference_addresses]
                if distances:
                    nearby[site] = min(distances)
                else:
                    nearby[site] = 1 << 30
                if callee in (FATAL_COPY_CALLEE_NAMES
                              | STATE_STORE_CALLEE_NAMES):
                    handler_fatal_writes.add(site)
            if handler_length_guards and handler_fatal_writes:
                length_guards.update(handler_length_guards)
                handler_address = cls._query_address(item.get("address"))
                if handler_address is not None:
                    length_by_handler.setdefault(
                        handler_address, set()).update(handler_length_guards)
        length_guards -= excluded
        exact -= excluded
        route_length_guards = {
            site for handler, sites in length_by_handler.items()
            if handler in route_handlers for site in sites
        } - excluded
        route_exact = {
            site for handler, sites in exact_by_handler.items()
            if handler in route_handlers for site in sites
        } - excluded
        # For a confirmed fatal memory fault, a field-bound copy is the
        # primary failure site.  A length guard can be useful only when no
        # such write exists (or after a guard candidate has demonstrably
        # failed), otherwise a read-only guard can be skipped by later copies.
        if route_exact:
            selected_write = min(route_exact)
            return {selected_write}, {
                "basis": "call_argument_matches_confirmed_request_field",
                "selection_basis": (
                    "earliest_field_bound_sink_on_crash_route"),
                "eligible_calls_hex": [f"0x{selected_write:08x}"],
                "note": (
                    "A crash-route handler contains a fatal copy bound to the "
                    "confirmed request field; prefer it over a read-only "
                    "length guard."),
            }
        direct_jal_sites = {
            site: record for site, record in
            ((
                cls._query_address(item.get("site")),
                item,
            ) for item in crash_route.get("direct_jal_calls", [])
              if isinstance(item, dict))
            if site is not None and site not in excluded
        }
        if direct_jal_sites:
            crash_functions = {
                address for address in (
                    cls._query_address(item.get("start"))
                    for item in crash_route.get("recovered_functions", [])
                    if isinstance(item, dict))
                if address is not None
            }
            crash_direct = {
                site: record for site, record in direct_jal_sites.items()
                if record.get("contains_fault_pc") is True
                or (record.get("contains_crash_address") is True
                    and not crash_route.get("fault_pcs"))
            }
            selected_pool = crash_direct or direct_jal_sites
            selected_direct = selected_pool[min(selected_pool)]
            return {selected_direct["site"]}, {
                "basis": "model_returned_redirectable_direct_jal",
                "selection_basis": (
                    "earliest_direct_jal_in_crash_function"
                    if crash_direct else
                    "earliest_redirectable_direct_jal_on_crash_route"),
                "eligible_calls_hex": [selected_direct["site_hex"]],
                "original_call_recovery": "j original target; nop",
                "delay_slot_policy": "preserve_inline",
                "trampoline_contract_version": 2,
                "note": (
                    "The recovered crash function returned a redirectable "
                    "direct helper call; prefer it over an upstream read-only "
                    "length guard."),
            }
        nearby = {
            site: distance for site, distance in nearby.items()
            if site not in excluded
        }
        if route_length_guards:
            selected_guard = min(route_length_guards)
            return {selected_guard}, {
                "basis": "call_argument_matches_confirmed_request_field",
                "selection_basis": (
                    "earliest_confirmed_input_length_guard_on_crash_route"),
                "eligible_calls_hex": [f"0x{selected_guard:08x}"],
                "note": (
                    "A recovered crash-route handler contains a length guard "
                    "for the confirmed request field; prefer it over similar "
                    "handlers with no crash-route binding."),
            }
        if length_guards:
            selected_guard = min(length_guards)
            return {selected_guard}, {
                "basis": "call_argument_matches_confirmed_request_field",
                "selection_basis": (
                    "earliest_confirmed_input_length_guard"),
                "eligible_calls_hex": [f"0x{selected_guard:08x}"],
                "note": (
                    "A length guard precedes downstream copies of the same "
                    "confirmed input; after a runtime hit it may qualify for "
                    "bounded request-owned normalization."),
            }
        if exact:
            if route_exact:
                exact = route_exact
            # When one handler exposes multiple exact field-bound writes, try
            # its first such copy/format site first.  Later copies frequently
            # consume a buffer that the earlier call already overflowed.
            narrowed = {
                min(sites)
                for sites in exact_by_handler.values()
                if sites
            }
            if narrowed and narrowed != exact:
                exact = narrowed
            result = {
                "basis": "call_argument_matches_confirmed_request_field",
                "eligible_calls_hex": [f"0x{item:08x}"
                                       for item in sorted(exact)],
            }
            has_multiple_exact = any(
                len(sites) > 1 for sites in exact_by_handler.values())
            if has_multiple_exact:
                result["selection_basis"] = (
                    "earliest_field_bound_sink_in_recovered_handler")
                result["note"] = (
                    "Multiple calls in the recovered handler bind the "
                    "confirmed field; the earliest is tried first and remains "
                    "a heuristic, not a runtime-order proof.")
            return exact, result
        if nearby:
            minimum = min(nearby.values())
            selected = {site for site, distance in nearby.items()
                        if distance == minimum}
            return selected, {
                "basis": "nearest_sink_to_gp_field_materialization",
                "distance_words": minimum // 4,
                "eligible_calls_hex": [f"0x{item:08x}"
                                       for item in sorted(selected)],
                "note": ("Query call_arguments for the listed site before "
                         "registration when the budget allows it."),
            }
        return set(), None

    @classmethod
    def _seed_command_sink_arguments(cls, entry: dict, fault: dict,
                                     session) -> None:
        """Fetch call_arguments for a command sink before gating it.

        Whether a stack-loaded (request-derived) value reaches a
        command-execution sink is a deterministic read-only ELF fact.  The
        controller obtains it itself so the nomination gate judges the real
        data flow even when the model registered without querying it.
        """
        outcome = fault.get("outcome") if isinstance(entry, dict) else None
        if not isinstance(entry, dict) \
                or (outcome != "command_injection_marker"
                    and not is_semantic_violation_outcome(outcome)) \
                or not (cls._callee_tokens(entry.get("callee"))
                        & COMMAND_EXECUTION_CALLEE_TOKENS):
            return
        site = cls._query_address(entry.get("site"))
        if site is None:
            return
        answers = getattr(session, "answers", [])
        if any(isinstance(item, dict) and isinstance(item.get("query"), dict)
               and item["query"].get("op") == "call_arguments"
               and cls._query_address(item["query"].get("address")) == site
               for item in answers):
            return
        try:
            session.controller_seed({"op": "call_arguments", "address": site})
        except RepairError:
            pass

    def _site_eligibility(self, entry: dict, fault: dict, session) -> dict:
        eligibility = self._semantic_site_eligibility(entry, fault)
        marker = self._marker_site_evidence_eligibility(
            entry, fault, session, self.reproduction, self.plan)
        command_sink = (
            self._command_marker_sink_eligibility(entry)
            if fault.get("outcome") == "command_injection_marker" else None
        )
        if command_sink is not None and command_sink.get("decision") in {
                "rejected", "deferred"}:
            return command_sink
        if marker.get("decision") in {"rejected", "deferred"}:
            return marker
        if marker.get("semantic_class") != "not_marker_fault":
            eligibility["marker_evidence_chain"] = marker
        return eligibility

    @staticmethod
    def _fault_prompt_view(fault: dict) -> dict:
        view = {key: fault.get(key) for key in (
            "request", "signal", "debug_context", "marker", "outcome", "protocol")}
        if view.get("signal") is None:
            del view["signal"]
        context = view.get("debug_context")
        if not isinstance(context, dict) or not context:
            exit_record = fault.get("exit_record")
            if isinstance(exit_record, dict):
                context = exit_record.get("debug_context")
        view["debug_context"] = fault_context_for_prompt(context)
        return view

    def _collect_candidate_runtime_exits(self, cursor: int | None,
                                         candidate_sha: str | None) -> list[dict]:
        """Wait briefly for asynchronous supervisor exit recording."""
        exits = self._candidate_runtime_exits(cursor, candidate_sha)
        deadline = self._loop_attr("time", time).monotonic() + 1.2
        while not exits and self._loop_attr("time", time).monotonic() < deadline:
            self._loop_attr("time", time).sleep(0.15)
            # A status RPC follows the supervisor's observe_exits pass.
            try:
                self.control.status()
            except (RepairError, OSError):
                pass
            exits = self._candidate_runtime_exits(cursor, candidate_sha)
        return exits

    @staticmethod
    def _previously_rejected_registration_gate(
            query: dict, coverage: dict) -> dict | None:
        """Turn repeated rejected nominations into query feedback."""
        if query.get("op") != "register_patch_site":
            return None
        site = query_address(query.get("address"))
        rejected_sites = {
            address for address in (
                query_address(item)
                for item in coverage.get("rejected_sites", []))
            if address is not None
        }
        if site not in rejected_sites:
            return None
        return {
            "stage_category": "previously_semantically_rejected_site",
            "error": ("This exact site was already rejected by a repair "
                      "semantic decision; select a fresh site"),
            "submitted_query": EvidenceSession.compact_query(query),
            "rejected_sites": [
                f"0x{item:08x}" for item in sorted(rejected_sites)],
            "rule": ("Never register any rejected_sites address; query and "
                     "register a different exact redirectable call"),
            "budget_charged": False,
        }
