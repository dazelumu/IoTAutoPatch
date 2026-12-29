"""Author, discover and freeze independent executable regression cases."""
from __future__ import annotations

import ast
import base64
import hashlib
import json
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from http.cookies import SimpleCookie
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, Self, TypedDict, TypeVar, Unpack

from .handler_obligations import (
    INVALID_ROLES, VALID_ROLES, HandlerObligations, parse_handler_obligations,
    validate_handler_obligations,
)
from .runtime_observations import Transport
from .v3_contracts import is_site_vaddr, validate_sha256
from .verification_records import VerificationRecord

TestRole = Literal["valid_typical", "valid_boundary", "valid_sibling", "invalid_repro", "invalid_variant"]
ALL_ROLES = VALID_ROLES | INVALID_ROLES
_REQUIRED = ("valid_typical", "invalid_repro")


@dataclass(frozen=True, slots=True)
class CaseSpec(VerificationRecord):
    """Literal declarations bound to a single top-level test function."""

    case_id: str
    role: TestRole
    holdout: bool = False
    description: str = ""
    expect_rejected_cleanly: bool = True
    expected_policy_denied: bool = False
    expected_tier2_literal_accepted: bool = False
    site_vaddr: int | None = None
    marker_paths: tuple[str, ...] = ()
    response_marker_substrings: tuple[str, ...] = ()
    post_probe_settle_seconds: float = 0.0
    expected_status_codes: tuple[int, ...] = ()
    length_tolerance: float = 0.15
    ignored_nvram_keys: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.case_id, str) or not self.case_id.strip():
            raise ValueError("Expected a nonempty case_id")
        if self.role not in ALL_ROLES or not isinstance(self.description, str):
            raise ValueError("Invalid role or description")
        if self.site_vaddr is not None and not is_site_vaddr(self.site_vaddr):
            raise ValueError("Invalid site_vaddr")
        for flag in (self.holdout, self.expect_rejected_cleanly, self.expected_policy_denied,
                     self.expected_tier2_literal_accepted):
            if type(flag) is not bool:
                raise ValueError("Expected a boolean case flag")
        for number in (self.length_tolerance, self.post_probe_settle_seconds):
            if type(number) not in (float, int) or not math.isfinite(number) or number < 0:
                raise ValueError("Expected a finite nonnegative tolerance or delay")
        for name in ("marker_paths", "response_marker_substrings", "ignored_nvram_keys"):
            self._strings(name)
        codes = self.expected_status_codes
        if not isinstance(codes, (tuple, list)) or any(
                type(code) is not int or not 100 <= code <= 599 for code in codes):
            raise ValueError("Invalid expected_status_codes")
        object.__setattr__(self, "expected_status_codes", tuple(codes))


@dataclass(frozen=True, slots=True)
class ClientResponse:
    """Detached response fields available to test code."""

    transport: Transport
    status_code: int | None
    headers: Mapping[str, str]
    text: str
    raw_bytes: bytes
    transport_ok: bool
    timed_out: bool

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))


@dataclass(frozen=True, slots=True)
class SuiteInventory(VerificationRecord):
    """Ordered cases, coverage exceptions and the fixed feedback partition."""

    cases: tuple[CaseSpec, ...]
    inapplicable_roles: Mapping[str, str]
    dev_case_ids: tuple[str, ...]
    holdout_case_ids: tuple[str, ...]
    handler_obligations: HandlerObligations | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Self:
        """Accept inventories frozen before handler declarations were supported."""
        if isinstance(data, Mapping) and "handler_obligations" not in data:
            data = {"handler_obligations": None, **data}
        return super(SuiteInventory, cls).from_dict(data)

    def __post_init__(self) -> None:
        object.__setattr__(self, "cases", tuple(
            c if isinstance(c, CaseSpec) else CaseSpec.from_dict(c) for c in self.cases))
        object.__setattr__(self, "inapplicable_roles", MappingProxyType(dict(self.inapplicable_roles)))
        self._strings("dev_case_ids")
        self._strings("holdout_case_ids")
        self._nested("handler_obligations", HandlerObligations, optional=True)


@dataclass(frozen=True, slots=True)
class FrozenSuiteRecord(VerificationRecord):
    """Bind inventory and provenance to the exact source bytes used for replay."""

    suite_path: str
    suite_sha256: str
    inventory: SuiteInventory
    provenance: str

    def __post_init__(self) -> None:
        validate_sha256(self.suite_sha256, "suite_sha256")
        if not self.provenance.strip():
            raise ValueError("Missing suite provenance")
        self._nested("inventory", SuiteInventory)


class _CaseOptions(TypedDict, total=False):
    case_id: str
    holdout: bool
    description: str
    expect_rejected_cleanly: bool
    expected_policy_denied: bool
    expected_tier2_literal_accepted: bool
    site_vaddr: int | None
    marker_paths: Sequence[str]
    response_marker_substrings: Sequence[str]
    post_probe_settle_seconds: float
    expected_status_codes: Sequence[int]
    length_tolerance: float
    ignored_nvram_keys: Sequence[str]


_F = TypeVar("_F", bound=Callable[..., object])


def _spec(name: str, role: TestRole, **metadata: Any) -> CaseSpec:
    return CaseSpec(metadata.pop("case_id", name), role, **metadata)


def case(role: TestRole, **metadata: Unpack[_CaseOptions]) -> Callable[[_F], _F]:
    """Declare one case, using the function name as its default identifier."""
    if not isinstance(role, str) or role not in ALL_ROLES:
        raise ValueError(f"Invalid case role {role!r}")

    def decorate(fn: _F) -> _F:
        setattr(fn, "__ep_case_spec__", _spec(fn.__name__, role, **metadata))
        return fn

    return decorate


class TargetClient:
    """Send case-scoped requests and postcondition declarations to the controller."""

    def __init__(self, host: str, rpc: Callable[[str, dict[str, object]], dict[str, Any]]) -> None:
        self._host = host
        self._rpc = rpc
        self._cookies: dict[str, str] = {}

    @property
    def host(self) -> str:
        """Return the target label assigned by the controller."""
        return self._host

    @property
    def cookies(self) -> dict[str, str]:
        """Return a detached snapshot of this case's cookie jar."""
        return self._cookies.copy()

    def _send(self, operation: str, port: int, body: bytes | str | None, timeout: float,
              **options: object) -> ClientResponse:
        data = {"port": port, "timeout": timeout, **options}
        if isinstance(body, bytes):
            data["body_b64"] = base64.b64encode(body).decode("ascii")
        else:
            data["body"] = body
        return self._request(operation, data)

    def _request(self, operation: str, data: dict[str, object]) -> ClientResponse:
        reply = self._rpc(operation, data)
        return ClientResponse(raw_bytes=base64.b64decode(reply.pop("raw_b64")), **reply)

    def http(self, method: str, path: str, *, port: int = 80,
             headers: Mapping[str, str] | None = None, body: bytes | str | None = None,
             timeout: float = 10.0, scheme: Literal["http", "https"] = "http",
             save_cookies: bool = True) -> ClientResponse:
        """Exchange HTTP messages, respecting an explicit Cookie header."""
        outgoing = dict(headers or {})
        if save_cookies and self._cookies and not any(k.lower() == "cookie" for k in outgoing):
            outgoing["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._cookies.items())
        reply = self._send("http", port, body, timeout, method=method, path=path,
                           headers=outgoing, scheme=scheme)
        if save_cookies:
            for key, value in reply.headers.items():
                if key.lower() == "set-cookie":
                    for name, morsel in SimpleCookie(value).items():
                        if morsel["max-age"] == "0":
                            self._cookies.pop(name, None)
                        else:
                            self._cookies[name] = morsel.value
        return reply

    def udp(self, port: int, payload: bytes, *, timeout: float = 5.0) -> ClientResponse:
        """Exchange one datagram."""
        return self._send("udp", port, payload, timeout)

    def tcp(self, port: int, payload: bytes, *, timeout: float = 5.0) -> ClientResponse:
        """Exchange one binary TCP message."""
        return self._send("tcp", port, payload, timeout)

    def tcp_exchange(
        self, port: int, steps: Sequence[Mapping[str, Any]], *, timeout: float = 10.0,
    ) -> ClientResponse:
        """Run all steps on one TCP connection and return the consumed response bytes."""
        return self._request("tcp_exchange", {"port": port, "steps": list(steps), "timeout": timeout})

    def expect_body_contains(self, text: str) -> None:
        """Require a literal in the final response."""
        self._rpc("expect_body_contains", {"value": text})

    def expect_body_regex(self, pattern: str) -> None:
        """Require a regular expression to match the final response."""
        self._rpc("expect_body_regex", {"value": pattern})

    def expect_nvram_changed(self, key: str | None = None) -> None:
        """Require a state change, optionally for a particular key."""
        self._rpc("expect_nvram_changed", {"value": key})

    def expect_status_in(self, codes: Sequence[int]) -> None:
        """Require one of the specified final HTTP status codes."""
        self._rpc("expect_status_in", {"value": list(codes)})

    def expect_policy_denied(self) -> None:
        """Require independent evidence of access denial."""
        self._rpc("expect_policy_denied", {})


def split_dev_holdout(cases: Sequence[CaseSpec]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Respect explicit splits or reserve secondary examples in source order."""
    if len({c.case_id for c in cases}) != len(cases):
        raise ValueError("Duplicate case ID")
    held = {c.case_id for c in cases if c.holdout}
    if not held:
        for roles, primary in zip((VALID_ROLES, INVALID_ROLES), _REQUIRED):
            group = [c for c in cases if c.role in roles]
            secondary = [c for c in group if c.role != primary]
            held.update(c.case_id for c in secondary or group[1:])
    for role in _REQUIRED:
        ids = {c.case_id for c in cases if c.role == role}
        if ids and ids <= held:
            raise ValueError(f"Must retain a development case for {role}")
    return (tuple(c.case_id for c in cases if c.case_id not in held),
            tuple(c.case_id for c in cases if c.case_id in held))


def _discover_case(fn: ast.FunctionDef, decorator: ast.Call) -> CaseSpec:
    if all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
           for s in fn.body):
        raise ValueError(f"Empty case {fn.name}")
    try:
        args = [ast.literal_eval(a) for a in decorator.args]
        kwargs = {k.arg: ast.literal_eval(k.value) for k in decorator.keywords if k.arg}
        if len(kwargs) != len(decorator.keywords):
            raise ValueError("Duplicate or expanded keyword")
        return _spec(fn.name, *args, **kwargs)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid @case on {fn.name}: {exc}") from exc


def _discover_obligations(value: ast.Dict) -> HandlerObligations:
    # literal_eval would silently keep the last occurrence of each repeated key.
    for node in ast.walk(value):
        if isinstance(node, ast.Dict):
            names = set()
            for key in node.keys:
                if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
                    raise ValueError("Expected literal string keys in HANDLER_OBLIGATIONS")
                if key.value in names:
                    raise ValueError(f"Duplicate HANDLER_OBLIGATIONS key {key.value!r}")
                names.add(key.value)
    return parse_handler_obligations(ast.literal_eval(value))


def discover_suite_source(source: str) -> SuiteInventory:
    """Parse literal declarations without importing or evaluating suite code."""
    return _discover_suite(source)[0]


def _discover_suite(source: str) -> tuple[SuiteInventory, dict[str, str]]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise ValueError(f"Invalid suite syntax: {exc}") from exc
    exceptions: dict[str, str] | None = None
    obligations = None
    for stmt in tree.body:
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete)):
            continue
        targets = stmt.targets if isinstance(stmt, (ast.Assign, ast.Delete)) else [stmt.target]
        for target in targets:
            for node in ast.walk(target):
                if not isinstance(getattr(node, "ctx", None), (ast.Store, ast.Del)):
                    continue
                base = node
                while isinstance(base, ast.Subscript):
                    base = base.value
                if (isinstance(base, ast.Name) and base.id in ("HANDLER_OBLIGATIONS", "INAPPLICABLE_ROLES")
                        and (base is not target or isinstance(stmt, (ast.AugAssign, ast.Delete)))):
                    raise ValueError(f"Cannot mutate {base.id} after declaration")
        if isinstance(stmt, (ast.AugAssign, ast.Delete)):
            continue
        if any(isinstance(t, ast.Name) and t.id == "HANDLER_OBLIGATIONS" for t in targets):
            if obligations is not None or len(targets) != 1 or not isinstance(stmt.value, ast.Dict):
                raise ValueError("Expected one literal HANDLER_OBLIGATIONS dictionary")
            obligations = _discover_obligations(stmt.value)
        if any(isinstance(t, ast.Name) and t.id == "INAPPLICABLE_ROLES" for t in targets):
            if exceptions is not None or not isinstance(stmt.value, ast.Dict):
                raise ValueError("Expected one literal INAPPLICABLE_ROLES dictionary")
            exceptions = ast.literal_eval(stmt.value)
            if not isinstance(exceptions, dict) or len(exceptions) != len(stmt.value.keys):
                raise ValueError("Invalid INAPPLICABLE_ROLES")

    cases: list[CaseSpec] = []
    names: set[str] = set()
    functions: dict[str, str] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for dec in node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            if not ((isinstance(target, ast.Name) and target.id == "case") or
                    (isinstance(target, ast.Attribute) and target.attr == "case")):
                continue
            if not isinstance(node, ast.FunctionDef) or node not in tree.body or not isinstance(dec, ast.Call):
                raise ValueError("Expected @case(...) on a top-level synchronous function")
            if node.name in names:
                raise ValueError(f"Duplicate case function {node.name}")
            names.add(node.name)
            spec = _discover_case(node, dec)
            cases.append(spec)
            functions[spec.case_id] = node.name
    if not cases:
        raise ValueError("No top-level cases")
    return SuiteInventory(tuple(cases), exceptions or {}, *split_dev_holdout(cases), obligations), functions


def discover_suite_file(path: Path) -> SuiteInventory:
    """Discover cases from a UTF-8 Python file without importing it."""
    return discover_suite_source(path.read_text(encoding="utf-8"))


def validate_inventory(
    inventory: SuiteInventory, *, require_full_roles: bool = True, require_handler_obligations: bool = False,
) -> tuple[bool, tuple[str, ...]]:
    """Check mandatory coverage, documented exceptions and the feedback partition."""
    issues: list[str] = []
    if inventory.handler_obligations is not None:
        _, coverage_issues = validate_handler_obligations(inventory.handler_obligations, inventory.cases)
        issues.extend(coverage_issues)
    elif require_handler_obligations:
        issues.append("Missing HANDLER_OBLIGATIONS declaration")
    roles = {c.role for c in inventory.cases}
    for role, reason in inventory.inapplicable_roles.items():
        if role not in ALL_ROLES or role in _REQUIRED or role in roles:
            issues.append(f"Cannot mark {role} inapplicable")
        if not isinstance(reason, str) or not reason.strip():
            issues.append(f"Missing justification for {role}")
    for role in sorted(ALL_ROLES if require_full_roles else _REQUIRED):
        if role not in roles and (role in _REQUIRED or role not in inventory.inapplicable_roles):
            issues.append(f"Missing role {role}")
    try:
        if split_dev_holdout(inventory.cases) != (inventory.dev_case_ids, inventory.holdout_case_ids):
            issues.append("Invalid development/holdout partition")
    except ValueError as exc:
        issues.append(str(exc))
    return not issues, tuple(issues)


def freeze_suite(source_path: Path, dest_dir: Path, *, provenance: str = "independent_qa_phase0b",
                 require_full_roles: bool = True) -> FrozenSuiteRecord:
    """Validate and exclusively create a read-only suite and its digest manifest."""
    data = source_path.read_bytes()
    inventory = discover_suite_source(data.decode("utf-8"))
    ok, issues = validate_inventory(inventory, require_full_roles=require_full_roles)
    if not ok:
        raise ValueError("; ".join(issues))
    dest_dir.mkdir(parents=True, exist_ok=True)
    path = dest_dir.resolve() / "ep_suite.py"
    record = FrozenSuiteRecord(str(path), hashlib.sha256(data).hexdigest(), inventory, provenance)
    with path.open("xb") as stream:
        stream.write(data)
    path.chmod(0o444)
    manifest = dest_dir / "frozen_suite.json"
    with manifest.open("x", encoding="utf-8") as output:
        json.dump(record.to_dict(), output, indent=2)
    manifest.chmod(0o444)
    return record


def _extension_body(source: str) -> list[ast.stmt]:
    # Role exceptions are compared separately, since adding a role may retire one.
    body = []
    for stmt in ast.parse(source).body:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            if len(targets) == 1 and isinstance(targets[0], ast.Name) and targets[0].id == "INAPPLICABLE_ROLES":
                continue
        body.append(stmt)
    return body


def _simple_annotation(node: ast.expr | None) -> bool:
    while isinstance(node, ast.Attribute):
        node = node.value
    return node is None or isinstance(node, ast.Name)


def verify_append_only_dev_extension(
    original: FrozenSuiteRecord, extended_source: str, *, require_full_roles: bool = True,
) -> tuple[SuiteInventory, tuple[str, ...]]:
    """Prove the original cases, their shared helpers and the sealed split are unchanged."""
    path = Path(original.suite_path)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != original.suite_sha256:
        raise ValueError("Frozen suite digest mismatch")
    source = data.decode("utf-8")
    old, functions = _discover_suite(source)
    new = discover_suite_source(extended_source)
    for inventory in (old, new):
        ok, issues = validate_inventory(inventory, require_full_roles=require_full_roles)
        if not ok:
            raise ValueError("; ".join(issues))
    if old != original.inventory:
        raise ValueError("Frozen inventory disagrees with source")
    if new.holdout_case_ids != old.holdout_case_ids:
        raise ValueError("Holdout partition changed")
    if not new.inapplicable_roles.items() <= old.inapplicable_roles.items():
        raise ValueError("Cannot relax role coverage")
    if new.cases[:len(old.cases)] != old.cases:
        raise ValueError("Existing case declarations changed")
    added = new.cases[len(old.cases):]
    if not added or any(c.holdout or c.role not in VALID_ROLES or c.case_id not in new.dev_case_ids
                        for c in added):
        raise ValueError("Append one or more valid Dev cases only")

    before, after = _extension_body(source), _extension_body(extended_source)
    if len(after) != len(before) + len(added) or any(
            ast.dump(a, include_attributes=False) != ast.dump(b, include_attributes=False)
            for a, b in zip(before, after)):
        raise ValueError("Existing suite code changed or unexpected top-level statements added")
    reserved = {node.id for stmt in before for node in ast.walk(stmt) if isinstance(node, ast.Name)}
    reserved.update(stmt.name for stmt in before if isinstance(stmt, (ast.FunctionDef, ast.ClassDef)))
    held = {functions[case_id] for case_id in old.holdout_case_ids}
    for fn in after[len(before):]:
        if not isinstance(fn, ast.FunctionDef) or fn.name in reserved:
            raise ValueError("New case would shadow existing suite code")
        args = fn.args
        if (len(args.args) != 1 or args.posonlyargs or args.defaults or args.kwonlyargs
                or args.vararg or args.kwarg or not _simple_annotation(args.args[0].annotation)
                or not _simple_annotation(fn.returns)):
            raise ValueError("Expected one positional Dev case parameter and simple annotations")
        if any(isinstance(node, ast.Name) and node.id in held for node in ast.walk(fn)):
            raise ValueError("Dev case references a holdout function")
    return new, tuple(c.case_id for c in added)
