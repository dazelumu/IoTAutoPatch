"""PR-Q8 tests: static QA preflight, MIPS-I wrappers/flags, in-rootfs symlinks & diagnostics."""
from __future__ import annotations

import base64
import hashlib
import struct
import sys
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock

import pytest

from repair_tool.arch.mips32 import MIPS32BE_BACKEND, MIPS32LE_BACKEND, Mips32BigEndianBackend
from repair_tool.arch.mips32_implant import wrapper_source
from repair_tool.arch.names import ARM32LE, MIPS32BE, MIPS32LE
from repair_tool.arch.platforms import ARCHITECTURE_PLATFORMS, adapt_mips_compiler_flags, elf_e_flags
from repair_tool.arch.wrapper_abi import check_mips_wrapper
from repair_tool.firmware.ep_suite import (
    CaseSpec,
    FrozenSuiteRecord,
    SuiteInventory,
    case as suite_case,
    discover_suite_source,
    validate_suite_code,
)
from repair_tool.firmware.handler_obligations import parse_handler_obligations
from repair_tool.firmware.propose import proposal_prompt
from repair_tool.firmware.runtimes.firmae_live import FirmAELiveSession
from repair_tool.firmware.runtime_observations import (
    NvramSnapshot,
    ProtocolObservation,
    ServiceLivenessObservation,
)
from repair_tool.firmware.webroots import resolve_in_rootfs


def _minimal_valid_suite(body: str) -> str:
    return (
        "from repair_tool.firmware.ep_suite import case, TargetClient\n\n"
        'INAPPLICABLE_ROLES = {\n'
        '    "valid_boundary": "enum",\n'
        '    "valid_sibling": "single endpoint",\n'
        '    "invalid_variant": "single pattern",\n'
        '}\n\n'
        '@case("valid_typical")\n'
        "def ok_case(client: TargetClient) -> None:\n"
        f"{body}\n\n"
        '@case("invalid_repro")\n'
        "def bad_case(client: TargetClient) -> None:\n"
        '    client.http("GET", "/bad")\n'
    )


def _status_suite(arguments: str) -> str:
    return _minimal_valid_suite(
        "    resp = client.http('GET', '/')\n    s = resp.status_code\n    options = {}\n    key = 'codes'\n"
        f"    client.expect_status_in({arguments})"
    )


class TestValidateSuiteCode:
    """Verify static preflight catches runtime errors while accepting valid Python suites."""

    def test_accepts_helpers_comprehensions_walrus_local_annotations_and_classes(self) -> None:
        """Accept valid Python 3.11+ suites including walrus, PEP 526 annotations, properties, lambdas and globals."""
        src = (
            "from repair_tool.firmware.ep_suite import case, TargetClient\n\n"
            "URL = (base := '/api') + '/v1'\n"
            "DEFERRED = lambda: PREFIX\n"
            "PREFIX = '/api'\n\n"
            "class Helper:\n"
            "    default_path = '/ok'\n"
            "    @property\n"
            "    def tag(self) -> str:\n"
            "        return 'ok'\n"
            "    @tag.setter\n"
            "    def tag(self, value: str) -> None:\n"
            "        del value\n"
            "    def label(self, path=default_path):\n"
            "        return (__class__.__name__, path)\n\n"
            "def _gen_items():\n"
            "    yield 'a'\n\n"
            "def _helper(cli: TargetClient, items: list[str]) -> list[int | None]:\n"
            "    global RUNTIME_FLAG\n"
            "    RUNTIME_FLAG = True\n"
            "    return [cli.http('GET', f'{PREFIX}/{x}').status_code for x in items if x and RUNTIME_FLAG]\n\n"
            "@case('valid_typical')\n"
            "def typical(client: TargetClient) -> None:\n"
            "    resp: ClientResponse = client.http('GET', DEFERRED())\n"
            "    if (second := client.http('GET', Helper().label()[1])):\n"
            "        client.expect_body_contains(second.text or resp.text)\n"
            "    _helper(client, list(_gen_items()))\n"
            "    client.expect_status_in([200])\n"
            "    client.expect_status_in(b'\\xc8')\n"
        )
        ok, issues = validate_suite_code(src)
        assert ok and issues == ()

    @pytest.mark.skipif(sys.version_info < (3, 12), reason="PEP 695 generic syntax requires Python 3.12+")
    def test_accepts_pep695_generics_and_rejects_type_param_in_default(self) -> None:
        """Accept PEP 695 generic annotations/bodies while rejecting type parameters in argument defaults."""
        good = (
            "from repair_tool.firmware.ep_suite import case, TargetClient\n\n"
            "def _generic[T](x: T) -> T:\n"
            "    return x\n\n"
            "@case('valid_typical')\n"
            "def typical(client: TargetClient) -> None:\n"
            "    client.http('GET', _generic('/ok'))\n"
        )
        assert validate_suite_code(good) == (True, ())

        bad_default = (
            "from repair_tool.firmware.ep_suite import case, TargetClient\n\n"
            "def _bad[T](x=T):\n"
            "    return x\n\n"
            "@case('valid_typical')\n"
            "def typical(client: TargetClient) -> None:\n"
            "    client.http('GET', '/ok')\n"
        )
        ok, issues = validate_suite_code(bad_default)
        assert not ok and any("Undefined name 'T'" in msg for msg in issues)

        bad_generic_gen = (
            "from repair_tool.firmware.ep_suite import case, TargetClient\n\n"
            "@case('valid_typical')\n"
            "def ok_case[T](client: TargetClient):\n"
            "    yield client.http('GET', '/')\n"
        )
        ok_gen, gen_issues = validate_suite_code(bad_generic_gen)
        assert not ok_gen and any("cannot be a generator" in msg for msg in gen_issues)

        lazy_cls_alias = (
            "from repair_tool.firmware.ep_suite import case, TargetClient\n\n"
            "class C:\n"
            "    type A = T\n"
            "    type B[S] = tuple[T, S]\n"
            "    T = str\n\n"
            "@case('valid_typical')\n"
            "def ok_case(client: TargetClient) -> None:\n"
            "    assert C.A.__value__ is str\n"
            "    client.http('GET', '/')\n"
        )
        assert validate_suite_code(lazy_cls_alias) == (True, ())

    def test_accepts_valid_python_without_false_positives(self) -> None:
        """Never reject valid Python constructs (closures, shadowing, dict overrides, dunders, annotations)."""
        valid_cases = [
            _minimal_valid_suite(
                '    def helper():\n        return lambda: client.http("GET", "/")\n    helper()()'
            ),
            _minimal_valid_suite(
                '    r = client.http("GET", "/")\n    paths = [(s := r) for r in ["a"]]\n'
                '    client.http("GET", "/" + s.upper() + paths[0])'
            ),
            _minimal_valid_suite(
                '    url = (lambda: (client := "x") and client.upper())()\n    client.http("GET", "/" + url)'
            ),
            _minimal_valid_suite(
                '    s = client.http("GET", "/").status_code\n'
                '    client.expect_status_in(**{"codes": [600], **{"codes": [s]}})\n'
                '    client.expect_status_in(**{"codes": [s], "codes": [200]})'
            ),
            _minimal_valid_suite(
                '    class Choices:\n        def __pos__(self):\n            return [200]\n'
                '    client.http("GET", "/")\n    client.expect_status_in(+Choices())'
            ),
            _minimal_valid_suite(
                '    _ = client.__class__\n    x: client.NoSuchType = 1\n    client.http("GET", f"/{x}")'
            ),
            'class Types:\n    TargetClient = str\n'
            'def _str_helper(s: Types.TargetClient) -> str:\n    return s.upper()\n'
            + _minimal_valid_suite('    client.http("GET", "/" + _str_helper("a"))'),
            _minimal_valid_suite('    d, d["x"] = {}, "/"\n    client.http("GET", d["x"])'),
            'str = 1\ndel str\nVAL = str(4)\n' + _minimal_valid_suite('    client.http("GET", "/" + VAL)'),
            _minimal_valid_suite('    client.http("GET", "/")') + '\ndel TargetClient\ndel __package__\n',
            _minimal_valid_suite(
                '    while True:\n        if False:\n            break\n        path = "/"\n        break\n'
                '    client.http("GET", path)'
            ),
            _minimal_valid_suite('    for path in ["/a", "/b"]:\n        pass\n    client.http("GET", path)'),
            _minimal_valid_suite(
                '    global PATH\n    PATH = "/"\n    get_path = lambda: PATH\n    client.http("GET", get_path())'
            ),
            _minimal_valid_suite('    d = {"a": (p := "/"), p: 1}\n    client.http("GET", d["a"])'),
            _minimal_valid_suite('    paths = [p for s in ["/"] if (p := s.strip())]\n    client.http("GET", paths[0])'),
            _minimal_valid_suite('    paths = [(lambda: p)() for p in ["/"]]\n    client.http("GET", paths[0])'),
            _minimal_valid_suite(
                '    r = client.http("GET", "/")\n    r = {}\n    client.http("GET", r.get("k", "/"))'
            ),
            _minimal_valid_suite(
                '    r = client.http("GET", "/")\n    xs = [r.upper() for r in ["a"]]\n    client.http("GET", "/" + xs[0])'
            ),
            'class C:\n    g = (path for _ in range(1))\npath = "/"\n'
            + _minimal_valid_suite('    client.http("GET", next(C.g))'),
            _minimal_valid_suite('    client.http("GET", "/")') + '\nbackup = ok_case\ndel backup\n',
        ]
        for src in valid_cases:
            assert validate_suite_code(src) == (True, ()), src

    def test_rejects_never_assigned_locals_annotations_and_scope_errors(self) -> None:
        """Catch bare-annotation-only locals, undefined delete targets, nested global shadowing and class comprehension leaks."""
        cases = [
            (
                'path = "/"\n' + _minimal_valid_suite('    path: str\n    client.http("GET", path)'),
                "Undefined name 'path'",
            ),
            (_minimal_valid_suite('    del ghost\n    client.http("GET", "/")'), "Undefined name 'ghost'"),
            ('del str\n' + _minimal_valid_suite('    client.http("GET", "/")'), "Undefined name 'str'"),
            (
                _minimal_valid_suite('    p = "/"\n    def helper():\n        global p\n        return p\n    client.http("GET", helper())'),
                "Undefined name 'p'",
            ),
            (
                _minimal_valid_suite("    class C:\n        x = 1\n        y = [x for _ in range(1)]\n    client.http('GET', '/')"),
                "Undefined name 'x'",
            ),
            (
                "class Outer:\n    x = 1\n    class Inner:\n        y = [x for _ in range(1)]\n"
                + _minimal_valid_suite("    client.http('GET', '/')"),
                "Undefined name 'x'",
            ),
        ]
        for src, expected in cases:
            ok, issues = validate_suite_code(src)
            assert not ok and any(expected in msg for msg in issues), (expected, issues)

    def test_rejects_undefined_globals_and_isolated_worker_site_builtins(self) -> None:
        """Catch annotation-only globals, star imports, match classes, missing site builtins and bare client methods."""
        cases = [
            ("PATH: str\n" + _minimal_valid_suite('    client.http("GET", PATH)'), "Undefined name 'PATH'"),
            (
                "PATH = MISSING_BASE + '/x'\n" + _minimal_valid_suite('    client.http("GET", PATH)'),
                "Undefined name 'MISSING_BASE'",
            ),
            (
                "from math import *\n" + _minimal_valid_suite('    client.http("GET", missing)'),
                "Wildcard import",
            ),
            (
                _minimal_valid_suite("    match 1:\n        case MissingType():\n            pass"),
                "Undefined name 'MissingType'",
            ),
            (
                _minimal_valid_suite('    help(client)\n    client.http("GET", "/ok")'),
                "Undefined name 'help'",
            ),
            (
                _minimal_valid_suite('    client.http("GET", "/ok")\n    expect_status_in([200])'),
                "Undefined name 'expect_status_in'",
            ),
        ]
        for src, expected in cases:
            ok, issues = validate_suite_code(src)
            assert not ok and any(expected in msg for msg in issues), (expected, issues)

    def test_rejects_client_response_alias_chained_and_walrus_receiver_misuse(self) -> None:
        """Catch TargetClient and ClientResponse attribute errors across aliases, chains and direct walrus receivers."""
        cases = [
            ('    resp = client.http("GET", "/ok")\n    resp.expect_status_in([200])', "ClientResponse has no attribute 'expect_status_in'"),
            ('    resp = client.http("GET", "/ok")\n    alias = resp\n    alias.expect_status_in([200])', "ClientResponse has no attribute 'expect_status_in'"),
            ('    a = b = client.http("GET", "/ok")\n    a.expect_status_in([200])', "ClientResponse has no attribute 'expect_status_in'"),
            ('    if (resp := client.http("GET", "/ok")):\n        resp.expect_status_in([200])', "ClientResponse has no attribute 'expect_status_in'"),
            ('    (resp := client.http("GET", "/ok")).expect_status_in([200])', "ClientResponse has no attribute 'expect_status_in'"),
            ('    (c := client).get("/ok")', "TargetClient has no attribute 'get'"),
            ('    r = client.http("GET", "/ok")\n    (x := r).expect_status_in([200])', "ClientResponse has no attribute 'expect_status_in'"),
            ('    d = {}\n    r = d["response"] = client.http("GET", "/ok")\n    r.expect_status_in([200])', "ClientResponse has no attribute 'expect_status_in'"),
            ('    client.http("GET", "/ok").expect_body_contains("ok")', "ClientResponse has no attribute 'expect_body_contains'"),
            ('    alias = client\n    alias.get("/ok")', "TargetClient has no attribute 'get'"),
        ]
        for body, expected in cases:
            ok, issues = validate_suite_code(_minimal_valid_suite(body))
            assert not ok and any(expected in msg for msg in issues), (expected, issues)

    def test_rejects_invalid_expect_status_in_bindings_and_literal_elements(self) -> None:
        """Validate argument binding (including with **kwargs), scalars, empty lists and invalid literal codes."""
        for arguments in [
            "", "[200], codes=[301]", "[200], codes=[201], **{}", "status=[200]", "200", "+200", "200, 302",
            "[]", '["200"]', "[True]", "[600]", "[+600]", "[-1.0]", "[[200]]", "[*[]]", 'b""', "*(200,)",
            '[200], **{"codes": [300]}', "**{}", '**{"codes": [s, 600]}', '[200], **{"codes": [s]}',
            "*([s], [200])", "[*[s, 600]]", "*([s], *([200],))", '**{**{"codes": [s, 600]}}',
            "{600: s}", "[*{600: s}]", "resp.status_code",
        ]:
            ok, issues = validate_suite_code(_status_suite(arguments))
            assert not ok and any("expect_status_in" in msg for msg in issues), (arguments, issues)

    def test_rejects_generators_nested_yield_default_and_class_scope_leak(self) -> None:
        """Catch compiled generator @case functions (including yield in defaults/comprehensions) and class leakage."""
        bad_nonlocal = _minimal_valid_suite("    nonlocal ghost\n    client.http('GET', '/ok')")
        assert not validate_suite_code(bad_nonlocal)[0]

        user_ann = 'def __annotate__():\n    return MISSING\n' + _minimal_valid_suite('    client.http("GET", "/ok")')
        ok_u, issues_u = validate_suite_code(user_ann)
        assert not ok_u and any("Undefined name 'MISSING'" in msg for msg in issues_u)

        uninit_ann = _minimal_valid_suite('    _ = __annotations__\n    client.http("GET", "/ok")')
        ok_ua, issues_ua = validate_suite_code(uninit_ann)
        assert not ok_ua and any("Undefined name '__annotations__'" in msg for msg in issues_ua)

        for gen_body in (
            "    yield client.http('GET', '/ok')",
            "    def helper(path=(yield '/')):\n        return path\n    client.http('GET', helper())",
            "    xs = [x for x in (yield '/')]\n    client.http('GET', str(xs))",
        ):
            ok, issues = validate_suite_code(_minimal_valid_suite(gen_body))
            assert not ok and any("cannot be a generator" in msg for msg in issues), (gen_body, issues)

        bad_cls = _minimal_valid_suite(
            "    class Box:\n"
            "        secret_attr = 1\n"
            "        def method(self):\n"
            "            return secret_attr\n"
            '    client.http("GET", "/ok")\n'
        )
        ok, issues = validate_suite_code(bad_cls)
        assert not ok and any("Undefined name 'secret_attr'" in msg for msg in issues)

    @pytest.mark.parametrize("rebinding", [
        "def convert():\n        nonlocal r\n        r = r.text\n    convert()",
        "class C:\n        def convert(self):\n            nonlocal r\n            r = r.text\n    C().convert()",
        "class C:\n        nonlocal r\n        r = r.text",
        "f = lambda x=(r := r.text): x",
        "f = lambda *, x=(r := r.text): x",
        "def f(x=(r := r.text)): pass",
        "async def f(*, x=(r := r.text)): pass",
        "@(lambda f, x=(r := r.text): f)\n    def f(): pass",
        "@(lambda f, x=(r := r.text): f)\n    async def f(): pass",
        "@(lambda c, x=(r := r.text): c)\n    class C: pass",
        "class C(type(r := r.text)): pass",
        "class C(metaclass=type(type(r := r.text))): pass",
        "d = {}\n    d[(r := 'hi')]: int",
    ])
    def test_receiver_rebound_outside_nested_bodies(self, rebinding: str) -> None:
        src = _minimal_valid_suite(
            '    r = client.http("GET", "/")\n    ' + rebinding + "\n    r.upper()"
        )
        assert validate_suite_code(src) == (True, ())

    @pytest.mark.skipif(sys.version_info >= (3, 14), reason="PEP 649 forbids annotation walruses")
    @pytest.mark.parametrize("header", [
        "def f(x: (r := r.text))", "async def f() -> (r := r.text)",
        "def f(*args: (r := r.text))", "def f(**kw: (r := r.text))",
    ])
    def test_eager_annotations_can_rebind(self, header: str) -> None:
        src = _minimal_valid_suite(
            '    r = client.http("GET", "/")\n    ' + header + ":\n        pass\n    r.upper()"
        )
        assert validate_suite_code(src) == (True, ())

    @pytest.mark.skipif(sys.version_info < (3, 12), reason="PEP 695 requires Python 3.12+")
    @pytest.mark.parametrize("nested", [
        "def f[client](): return client.__bound__",
        "async def f[r](): return r.__bound__",
        "class C[client](list[client.__bound__]):\n        value = client.__bound__",
        "class C[r](metaclass=type(r.__bound__) or type):\n        def f(self): return r.__bound__",
        "def f[TargetClient](c: TargetClient): return c.upper()",
        "class C[TargetClient]:\n        def f(self, c: TargetClient): return c.upper()",
        "type Path[client: str] = client.__bound__",
        "type Path[r: str, T: r.__bound__] = T",
    ])
    def test_generic_parameters_shadow_outer_receivers(self, nested: str) -> None:
        src = _minimal_valid_suite('    r = client.http("GET", "/")\n    ' + nested)
        assert validate_suite_code(src) == (True, ())

    @pytest.mark.skipif(sys.version_info < (3, 13), reason="Type parameter defaults require Python 3.13+")
    def test_type_alias_default_shadows_client(self) -> None:
        src = _minimal_valid_suite("    type Path[client: str, T = client.__bound__] = T")
        assert validate_suite_code(src) == (True, ())

    @pytest.mark.parametrize("declaration", ["global r", "r: str", "if True:\n            r: str"])
    def test_class_declaration_hides_enclosing_response(self, declaration: str) -> None:
        src = "r = 'ok'\n" + _minimal_valid_suite(
            "    r = client.http('GET', '/')\n    class Code:\n"
            f"        {declaration}\n        upper = r.upper()"
        )
        assert validate_suite_code(src) == (True, ())

    def test_parenthesized_class_annotation_preserves_response(self) -> None:
        src = _minimal_valid_suite("    r = client.http('GET', '/')\n    class C:\n        (r): str\n        v = r.upper()")
        ok, issues = validate_suite_code(src)
        assert not ok and any("ClientResponse has no attribute 'upper'" in msg for msg in issues)

    @pytest.mark.parametrize("body", [
        'class C:\n        value = client.get("/ok")',
        'class C:\n        def f(self, x=client.get("/")): pass',
        'class C:\n        client = {}\n        def f(self): return client.get("/")',
        'class C:\n        def f(self, client): pass\n        value = client.get("/")',
        'class C:\n        client = {}\n        values = [client.get("/") for _ in [1]]',
        'def nested():\n        client = {}\n    client.get("/")',
        'client: TargetClient\n    client.get("/")',
        'class C(client.get("/")): pass',
    ])
    def test_class_and_function_scopes_preserve_outer_client(self, body: str) -> None:
        ok, issues = validate_suite_code(_minimal_valid_suite("    " + body))
        assert not ok and any("TargetClient has no attribute 'get'" in msg for msg in issues)

    @pytest.mark.parametrize("assignment", ["client = {}", "client: dict = {}", "client, x = {}, 0"])
    def test_class_attribute_shadows_client_in_body_and_defaults(self, assignment: str) -> None:
        src = _minimal_valid_suite(
            "    class C:\n        " + assignment + "\n        v = client.get('k')\n"
            "        def f(self, x=client.get('k')): return x"
        )
        assert validate_suite_code(src) == (True, ())

    def test_only_sole_case_establishes_final_callable(self) -> None:
        decorators = (
            "import functools\n"
            "def with_path(fn): return functools.wraps(fn)(lambda client: fn(client, '/'))\n"
            "def consume(fn): return functools.wraps(fn)(lambda client: list(fn(client)))\n"
            "def respond(fn): return functools.wraps(fn)(lambda client: fn(client.http('GET', '/')))\n"
        )
        case = "@case('valid_typical')\n"
        for wrapper, definition, error in [
            ("with_path", "def normal(client, path): client.http('GET', path)", "one positional"),
            ("consume", "def stream(client): yield client.http('GET', '/')", "cannot be a generator"),
            ("respond", "def read(response): return response.text", "TargetClient has no attribute 'text'"),
        ]:
            other = f"@{wrapper}\n"
            for prefix in (case + other, other + case):
                src = decorators + prefix + definition
                assert validate_suite_code(src) == (True, ())
                spec, = discover_suite_source(src).cases
                namespace = {"case": suite_case}
                exec(src, namespace)
                fn = namespace[spec.case_id]
                assert fn.__ep_case_spec__ == spec
                fn(Mock())
            ok, issues = validate_suite_code(case + definition)
            assert not ok and any(error in msg for msg in issues)

    @pytest.mark.parametrize("decorators", [
        "@case('valid_typical')\n@sync", "@sync\n@case('valid_typical')",
        "@ep_suite.case('valid_typical')\n@sync", "@case('valid_typical')",
    ])
    def test_async_case_rejected_by_preflight_and_discovery(self, decorators: str) -> None:
        src = (
            "import asyncio, functools, ep_suite\n"
            "def sync(fn): return functools.wraps(fn)(lambda client: asyncio.run(fn(client)))\n"
            f"{decorators}\nasync def coro(client): client.http('GET', '/')"
        )
        ok, issues = validate_suite_code(src)
        assert not ok and any("cannot be async" in msg for msg in issues)
        with pytest.raises(ValueError, match="top-level synchronous"):
            discover_suite_source(src)

    def test_module_annotations_follow_compiler_setup(self) -> None:
        body = _minimal_valid_suite('    _ = __annotations__\n    client.http("GET", "/")')
        src = "foo: str\n" + body
        if sys.version_info < (3, 14):
            assert validate_suite_code(src) == (True, ())
        else:
            ok, issues = validate_suite_code(src)
            assert not ok and any("Undefined name '__annotations__'" in msg for msg in issues)
        assert validate_suite_code("__annotations__ = {}\n" + body) == (True, ())
        assert validate_suite_code("from __future__ import annotations\n" + src) == (True, ())
        for name in ("__conditional_annotations__", "__annotate__"):
            assert not validate_suite_code(f"{name} = None\n" + body)[0]

    def test_deferred_annotations_do_not_execute_client_expressions(self) -> None:
        body = _minimal_valid_suite("    def f(arg: client.get('/')): pass")
        assert validate_suite_code("from __future__ import annotations\n" + body) == (True, ())
        if sys.version_info >= (3, 14):
            assert validate_suite_code(body) == (True, ())
        else:
            ok, issues = validate_suite_code(body)
            assert not ok and any("TargetClient has no attribute 'get'" in msg for msg in issues)

    @pytest.mark.skipif(sys.version_info < (3, 14), reason="PEP 649 requires Python 3.14+")
    def test_lazy_annotate_and_user_function_have_distinct_code(self) -> None:
        user = "def __annotate__(x: MissingType): return x\n"
        for src in (
            user, user + "foo: MissingType\n", "foo: MissingType\n" + user,
            "def __annotate__(format): return x\nfoo: MissingType\nx = 1\n",
            "class C:\n    foo: MissingType\n    " + user,
            "def outer(t):\n    def __annotate__(x: (t, MissingType)): return x, t\n",
        ):
            assert validate_suite_code(src) == (True, ())
            ok, issues = validate_suite_code(src.replace("return x", "return MISSING"))
            assert not ok and any("Undefined name 'MISSING'" in msg for msg in issues)
            assert all("MissingType" not in msg for msg in issues)
        for params in ("", "[T]"):
            src = (
                "@case('valid_typical')\n"
                f"def __annotate__{params}(client: MissingType): yield client.http('GET', '/')"
            )
            ok, issues = validate_suite_code(src)
            assert not ok and len(issues) == 1 and "cannot be a generator" in issues[0]

    @pytest.mark.parametrize("src", [
        "def outer(TargetClient):\n    def f(x: TargetClient): return x.upper()",
        "def outer():\n    TargetClient = str\n    def f(x: 'TargetClient'): return x.upper()",
        "class C:\n    TargetClient = str\n    def f(self, x: TargetClient): return x.upper()",
        "from ep_suite import TargetClient\n"
        "def outer():\n    def swap():\n        global TargetClient\n        TargetClient = str\n"
        "def f(x: TargetClient): return x.upper()",
        "def f(x: 'ep_suite.TargetClient'): return x.upper()",
        "import unrelated as ep_suite\ndef f(x: ep_suite.TargetClient): return x.upper()",
        "class ep_suite:\n    TargetClient = str\ndef f(x: ep_suite.TargetClient): return x.upper()",
        "import ep_suite\nep_suite = type('T', (), {'TargetClient': str})\n"
        "def f(x: 'ep_suite.TargetClient'): return x.upper()",
        "import ep_suite\ndef swap():\n    global ep_suite\n    ep_suite = str\n"
        "def f(x: ep_suite.TargetClient): return x.upper()",
        "import ep_suite\ndef outer(ep_suite):\n    def f(x: ep_suite.TargetClient): return x.upper()",
        "import ep_suite\nclass C:\n    ep_suite = str\n"
        "    def f(self, x: 'ep_suite.TargetClient'): return x.upper()",
        "TargetClient = str\nclass C:\n    from ep_suite import TargetClient\n"
        "    def method(self):\n        def inner(x: TargetClient): return x.upper()",
        "class C:\n    import ep_suite\n"
        "    def method(self):\n        def inner(x: 'ep_suite.TargetClient'): return x.upper()",
    ])
    def test_untrusted_client_annotations(self, src: str) -> None:
        assert validate_suite_code(src) == (True, ())

    @pytest.mark.parametrize("src", [
        "def f(x: TargetClient): return x.get('/')",
        "from ep_suite import TargetClient\ndef f(x: 'TargetClient'): return x.get('/')",
        "import ep_suite\ndef f(x: ep_suite.TargetClient): return x.get('/')",
        "import repair_tool.firmware.ep_suite as ep_suite\n"
        "def f(x: 'ep_suite.TargetClient'): return x.get('/')",
        "from repair_tool.firmware import ep_suite\ndef f(x: ep_suite.TargetClient): return x.get('/')",
        "def outer():\n    import ep_suite\n    def f(x: ep_suite.TargetClient): return x.get('/')",
        "def shadow(TargetClient): pass\ndef f(x: TargetClient): return x.get('/')",
        "import ep_suite\ndef shadow(ep_suite): pass\ndef f(x: ep_suite.TargetClient): return x.get('/')",
        "class C:\n    TargetClient = str\n"
        "    def method(self):\n        def inner(x: TargetClient): return x.get('/')",
        "TargetClient = str\nclass C:\n    from ep_suite import TargetClient\n"
        "    def method(self, x: TargetClient): return x.get('/')",
    ])
    def test_real_client_annotations_remain_checked(self, src: str) -> None:
        ok, issues = validate_suite_code(src)
        assert not ok and any("TargetClient has no attribute 'get'" in msg for msg in issues)

    @pytest.mark.parametrize(("outer", "binding", "annotation"), [
        ("TargetClient = str", "from ep_suite import TargetClient", "TargetClient"),
        ("class ep_suite: TargetClient = str", "import ep_suite", "ep_suite.TargetClient"),
    ])
    def test_class_import_only_affects_later_methods(self, outer: str, binding: str, annotation: str) -> None:
        src = f"{outer}\nclass C:\n    def before(self, x: {annotation}): return x.upper()\n    {binding}\n"
        assert validate_suite_code(src) == (True, ())
        ok, issues = validate_suite_code(src + f"    def after(self, x: {annotation}): return x.upper()")
        assert not ok and any("TargetClient has no attribute 'upper' in after" in msg for msg in issues)

    @pytest.mark.parametrize("body", [
        "class Info:\n        client.last_response = client.http('GET', '/')\n        text = client.last_response.text",
        "def init(): client.last_response = client.http('GET', '/')\n    init()",
        "async def init(): client.last_response = client.http('GET', '/')\n    import asyncio\n    asyncio.run(init())",
        "def read(): return client.last_response.text\n    def init():\n        alias = client\n"
        "        alias.last_response = client.http('GET', '/')\n    init()\n    read()",
    ])
    def test_nested_client_writes_reach_outer_scope(self, body: str) -> None:
        src = _minimal_valid_suite("    " + body + "\n    _ = client.last_response.text")
        assert validate_suite_code(src) == (True, ())

    def test_dynamic_client_attributes_are_function_local(self) -> None:
        good = _minimal_valid_suite(
            "    alias = client\n    alias.last_response = client.http('GET', '/')\n"
            "    _ = client.last_response\n    client.name = 'n'\n    _ = alias.name\n"
            "    if hasattr(client, 'cache'):\n        _ = client.cache\n        del alias.cache"
        )
        assert validate_suite_code(good) == (True, ())
        for src in [
            good + "\ndef f(c: TargetClient): return c.last_response",
            _minimal_valid_suite("    def f(client): client.last_response = 1\n    _ = client.last_response"),
            _minimal_valid_suite("    def f(): client = object(); client.last_response = 1\n    _ = client.last_response"),
            _minimal_valid_suite("    class C: client = object(); client.last_response = 1\n    _ = client.last_response"),
            _minimal_valid_suite("    other = object()\n    other.last_response = 1\n    _ = client.last_response"),
            _minimal_valid_suite("    client.last_response = 1\n    _ = client.http('GET', '/').last_response"),
            _minimal_valid_suite(
                "    client.last_response = 1\n    def f(client: TargetClient): return client.last_response"
            ),
            _minimal_valid_suite(
                "    client.last_response = 1\n    def f(other: TargetClient):\n"
                "        client = other\n        return client.last_response"
            ),
        ]:
            ok, issues = validate_suite_code(src)
            assert not ok and any("has no attribute 'last_response'" in msg for msg in issues)

    @pytest.mark.parametrize("nested", [
        "def read(): return client.last_response",
        "async def read(): return client.last_response",
        "read = lambda: client.last_response",
        "class C:\n        value = client.last_response",
        "class C:\n        client = None\n        def read(self): return client.last_response",
        "def read():\n        alias = client\n        return lambda: alias.last_response",
    ])
    def test_dynamic_client_attributes_follow_closures(self, nested: str) -> None:
        src = _minimal_valid_suite("    client.last_response = client.http('GET', '/')\n    " + nested)
        assert validate_suite_code(src) == (True, ())

    @pytest.mark.parametrize("arguments", [
        "{200: s, 200.0: s}", "{200: s, **{200.0: s}}", "{**{200: s}, 200.0: s}",
        "{s: 1, 200.0: 2}", "{**options, 200.0: s}", "{**{s: 1}, **{200.0: 2}}",
        "{s, 200.0}", "{200, 200.0, s}", "{*[s], 200.0}", "{s, *[200.0]}", "{s, 200+0j}",
        "[*{200: s, 200.0: s}]", "*{(200,): s, (200.0,): s}",
        "*{(s,): 1, (s,): 2}", "*{(s,): 1, (200,): 2}",
        "*{(200,): s, **{(200.0,): s}}", "*{s: s}", "*{**options}",
        "**{**{'codes': [600], **options}}", "**{'codes': [600], **{**options}}",
        "**{**{'codes': [600], key: [200]}}", "**{**options, 'codes': [200]}",
        "**{'codes': [600], **{**options, 'codes': [200]}}",
        "**{**{**options, 'codes': [600]}, **options}", "**{**{**options}}",
    ])
    def test_valid_or_dynamic_status_arguments(self, arguments: str) -> None:
        src = _status_suite(arguments)
        assert validate_suite_code(src) == (True, ())

    @pytest.mark.parametrize(("arguments", "expected"), [
        ("{200.0: s, 200: s}", "not 200.0"), ("{**{200.0: s}, 200: s}", "not 200.0"),
        ("{200.0: s, **options}", "not 200.0"), ("{200.0, s}", "not 200.0"),
        ("{200+0j, s}", "not (200+0j)"), ("{s, True}", "not True"), ("{s: 1, 600.0: s}", "not 600.0"),
        ("{s, 200.5}", "not 200.5"), ("[s, 200.0]", "not 200.0"),
        ("{f'{s}': s}", "not str"), ("{**{not s: s}}", "not bool"),
        ("*{200: s}", "scalar int"), ("*{200: s, 200.0: s}", "scalar int"),
        ("*{f'{s}': 1}", "scalar str"), ("*{not s: 1}", "scalar bool"), ("*{(s, 600): 1}", "not 600"),
        ("*{200: s, 201: s}", "exactly one"), ("*{(600,): s}", "not 600"),
        ("*{**{200: s}}", "scalar int"), ("*{**options, 200: s}", "scalar int"),
        ("**{**{**options, 'codes': [600]}}", "not 600"),
        ("**{'codes': [200], **{**options, 'codes': [600]}}", "not 600"),
        ("**{**{key: [200], 'codes': [s, 600]}}", "not 600"),
        ("**{**{**options}, 'codes': [600], **{}}", "not 600"),
        ("[200], **{'codes': [600], **options}", "exactly one"),
        ("f'{s}'", "scalar str"), ("[s, f'{s}']", "not str"), ("(not s,)", "not bool"),
        ("[s, *[not s]]", "not bool"), ("**{'codes': [f'{s}']}", "not str"),
    ])
    def test_invalid_status_arguments(self, arguments: str, expected: str) -> None:
        src = _status_suite(arguments)
        ok, issues = validate_suite_code(src)
        assert not ok and any("expect_status_in" in msg and expected in msg for msg in issues)

    def test_mcp_submit_ep_suite_blocks_before_saving(self, tmp_path: Path) -> None:
        """Ensure submit_ep_suite rejects invalid code before staging ep_suite.py."""
        from repair_tool.firmware.iotpatch_mcp import RepairTools

        target = tmp_path / "target.sh"
        target.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        web = tmp_path / "web"
        web.mkdir()
        state = tmp_path / "state"
        state.mkdir()
        tools = RepairTools(state, target, web, mode="qa")

        bad_src = _minimal_valid_suite('    resp = client.http("GET", "/ok")\n    resp.expect_status_in([200])')
        res = tools.submit_ep_suite(bad_src, "bad suite", require_full_roles=False)
        assert res["submitted"] is False and res["valid"] is False
        assert any("ClientResponse has no attribute 'expect_status_in'" in msg for msg in res["issues"])
        assert not (state / "ep_suite.py").exists()

        good_src = _minimal_valid_suite(
            '    client.http("GET", "/ok")\n'
            "    client.expect_status_in([200])\n"
            '    client.expect_body_contains("ok")\n'
        )
        res_ok = tools.submit_ep_suite(good_src, "good suite", require_full_roles=False)
        assert res_ok["submitted"] is True and res_ok["valid"] is True
        assert (state / "ep_suite.py").is_file()


class TestFailureCodeAndWorkerDiagnostics:
    """Verify calibration diagnostics distinguish 404 fallback and strict worker envelope error types."""

    def test_404_error_fallback_vs_auth_wall_and_strict_worker_error_type(self, tmp_path: Path) -> None:
        """Check 404 maps to error_fallback, KeyError('ValueError') reports KeyError, and RuntimeError('ValueError') reports none."""
        from repair_tool.firmware.ep_runner import calibrate_baseline

        class _Guest:
            host = "127.0.0.1"

            def __init__(self, status: int, body: str) -> None:
                self._status = status
                self._body = body

            def deliver_protocol(
                self, *, scheme: str, port: int, method: str | None, path: str,
                headers: object, body: object, timeout_seconds: float,
            ) -> ProtocolObservation:
                del scheme, headers, body, timeout_seconds
                raw = self._body.encode("utf-8")
                return ProtocolObservation(
                    "http", method or "GET", path, port, self._status,
                    base64.b64encode(raw).decode("ascii"), len(raw), self._body,
                    {}, "complete", True, False, 1.0,
                )

            def snapshot_nvram(self) -> NvramSnapshot:
                return NvramSnapshot(True, True, "mock", "persistent_disk", False, {}, {})

            def check_service_alive(self, *, serial_offset: int) -> ServiceLivenessObservation:
                del serial_offset
                return ServiceLivenessObservation(True, True, True, (), True)

        def _calibrate(source: str, guest: _Guest, tag: str):
            suite_dir = tmp_path / tag
            suite_dir.mkdir()
            suite_path = suite_dir / "ep_suite.py"
            suite_path.write_text(source, encoding="utf-8")
            inv = SuiteInventory(
                (CaseSpec("normal", "valid_typical"), CaseSpec("invalid", "invalid_repro")),
                {}, ("normal", "invalid"), (),
            )
            frozen = FrozenSuiteRecord(
                str(suite_path), hashlib.sha256(suite_path.read_bytes()).hexdigest(), inv, "test",
            )
            return calibrate_baseline(
                frozen, guest, baseline_sha256="a" * 64,
                vuln_class="buffer_overflow", require_persistent_nvram_check=False,
                dest_dir=suite_dir / "out",
            )

        base_suite = (
            '@case("valid_typical")\n'
            "def normal(client):\n"
            '    client.http("GET", "/missing")\n'
            '@case("invalid_repro")\n'
            "def invalid(client):\n"
            '    client.http("GET", "/bad")\n'
        )
        rec_404 = _calibrate(base_suite, _Guest(404, "<h1>404 Not Found</h1>"), "c404")
        assert "normal: error_fallback" in rec_404.issues
        assert "normal: auth-wall" not in rec_404.issues

        rec_401 = _calibrate(base_suite, _Guest(401, "Unauthorized"), "c401")
        assert "normal: auth-wall" in rec_401.issues

        key_err_suite = (
            '@case("valid_typical")\n'
            "def normal(client):\n"
            '    client.http("GET", "/ok")\n'
            "    raise KeyError('ValueError')\n"
            '@case("invalid_repro")\n'
            "def invalid(client):\n"
            '    client.http("GET", "/bad")\n'
        )
        rec_key = _calibrate(key_err_suite, _Guest(200, "ok"), "ckey")
        assert any("worker_error_type=KeyError" in issue for issue in rec_key.issues)
        assert not any("worker_error_type=ValueError" in issue for issue in rec_key.issues)

        rt_err_suite = (
            '@case("valid_typical")\n'
            "def normal(client):\n"
            '    client.http("GET", "/ok")\n'
            "    raise RuntimeError('failed\\nValueError: detail')\n"
            '@case("invalid_repro")\n'
            "def invalid(client):\n"
            '    client.http("GET", "/bad")\n'
        )
        rec_rt = _calibrate(rt_err_suite, _Guest(200, "ok"), "crt")
        assert "normal: worker_failed" in rec_rt.issues
        assert not any("worker_error_type=" in issue for issue in rec_rt.issues)

        multiline_val_suite = (
            '@case("valid_typical")\n'
            "def normal(client):\n"
            '    client.http("GET", "/ok")\n'
            "    raise ValueError('bad\\nfield')\n"
            '@case("invalid_repro")\n'
            "def invalid(client):\n"
            '    client.http("GET", "/bad")\n'
        )
        rec_mval = _calibrate(multiline_val_suite, _Guest(200, "ok"), "cmval")
        assert any("worker_error_type=ValueError" in issue for issue in rec_mval.issues)

        unicode_err_suite = (
            "class 错误(Exception):\n    pass\n"
            '@case("valid_typical")\n'
            "def normal(client):\n"
            '    client.http("GET", "/ok")\n'
            "    raise 错误('bad\\nKeyError: detail')\n"
            '@case("invalid_repro")\n'
            "def invalid(client):\n"
            '    client.http("GET", "/bad")\n'
        )
        rec_uni = _calibrate(unicode_err_suite, _Guest(200, "ok"), "cuni")
        assert "normal: worker_failed" in rec_uni.issues
        assert not any("worker_error_type=" in issue for issue in rec_uni.issues)


class TestHandlerObligationsAndMipsIsaFlags:
    """Verify obligation diagnostics, MIPS-I/II flag adaptation and ISA-aware wrapper ABI verification."""

    def test_calling_contexts_unexpected_key_reports_unexpected_and_allowed(self) -> None:
        """Report unexpected and allowed keys clearly for calling_contexts schema errors."""
        with pytest.raises(ValueError) as exc:
            parse_handler_obligations({
                "calling_contexts": {
                    "uuid_branch": {"valid_cases": ["v1"], "invalid_cases": ["i1"]},
                },
            })
        msg = str(exc.value)
        assert "unexpected keys ['invalid_cases']" in msg
        assert "allowed: ['valid_cases']" in msg

    def test_mips_repair_flags_elf_e_flags_and_proposal_prompt(self) -> None:
        """Adapt MIPS -march for MIPS-I/II, parse raw ELF e_flags, preserve custom flags and update prompts."""
        be = ARCHITECTURE_PLATFORMS[MIPS32BE]
        le = ARCHITECTURE_PLATFORMS[MIPS32LE]
        arm = ARCHITECTURE_PLATFORMS[ARM32LE]
        assert be.repair_flags_for_elf_flags(0x00001007) == ("-march=mips1", "-mabi=32", "-EB", "-G0")
        assert le.repair_flags_for_elf_flags(0x10001007) == ("-march=mips2", "-mabi=32", "-EL", "-G0")
        assert be.repair_flags_for_elf_flags(0x50001007) == ("-march=mips32", "-mabi=32", "-EB", "-G0")
        assert be.repair_flags_for_elf_flags(None) == ("-march=mips32", "-mabi=32", "-EB", "-G0")
        assert arm.repair_flags_for_elf_flags(0x05000000) == arm.repair_compiler_flags
        assert adapt_mips_compiler_flags(("-march=mips32", "-EB", "-msoft-float"), 0x00001007) == (
            "-march=mips1", "-EB", "-msoft-float",
        )

        hdr = bytearray(52)
        hdr[0:6] = b"\x7fELF\x01\x02"
        hdr[36:40] = (0x00001007).to_bytes(4, "big")
        assert elf_e_flags(bytes(hdr)) == 0x00001007

        custom = Mips32BigEndianBackend()
        object.__setattr__(custom, "compiler_flags", ("-march=mips2", "-mabi=32", "-EB", "-G0", "-msoft-float"))
        assert custom.compiler_flags_for_elf(None) == ("-march=mips2", "-mabi=32", "-EB", "-G0", "-msoft-float")
        assert custom.compiler_flags_for_elf(0x00001007) == ("-march=mips1", "-mabi=32", "-EB", "-G0", "-msoft-float")

        prompt = proposal_prompt(
            {"target_sha256": "a" * 64, "model_code_sites": [], "target_e_flags": 0x00001007},
            {"signal": "SIGSEGV"},
            rounds_left=1,
            architecture=MIPS32BE,
        )
        assert "-march=mips1" in prompt

    @pytest.mark.parametrize("flags", [0x20001007, 0x30001007, 0x40001007])
    @pytest.mark.parametrize(("arch", "backend", "endian"), [
        (MIPS32BE, MIPS32BE_BACKEND, "-EB"),
        (MIPS32LE, MIPS32LE_BACKEND, "-EL"),
    ])
    def test_pre_mips32_o32_flags_and_prompt(self, flags, arch, backend, endian) -> None:
        expected = ("-march=mips2", "-mabi=32", endian, "-G0")
        assert ARCHITECTURE_PLATFORMS[arch].repair_flags_for_elf_flags(flags) == expected
        assert backend.compiler_flags_for_elf(flags) == expected
        prompt = proposal_prompt(
            {"target_sha256": "a" * 64, "model_code_sites": [], "target_e_flags": flags},
            {"signal": "SIGSEGV"}, rounds_left=1, architecture=arch,
        )
        assert "-march=mips2" in prompt and "-march=mips32" not in prompt
        assert endian in prompt

    def test_mips1_abi_check_requires_interleaved_forwarding_and_rejects_legacy_hazard(self) -> None:
        """Accept interleaved $t0/$t1 forwarding on MIPS-I while rejecting unsafe legacy sequential forwarding."""
        for src in (
            wrapper_source("int repair_entry(void) { return 0; }"),
            wrapper_source("int repair_entry(void) { return 0; }", original_target=0x401000),
        ):
            assert '"lw $t0, 72($sp)\\n\\t"\n        "lw $t1, 76($sp)\\n\\t"' in src
            assert '"sw $t0, 16($sp)\\n\\t"\n        "sw $t1, 20($sp)\\n\\t"' in src

        site = {
            "vaddr": 0x402000, "sequence": "direct_jal", "target": 0x401000,
            "bytes_hex": "0c10040000000000", "redirect_span": 4,
        }
        built = MIPS32BE_BACKEND.build_patch_trampoline(
            site, "wrapper_gate", 0x410000, entry_offset=0x80,
        )
        tramp = bytes.fromhex(built["code_hex"])
        words = list(struct.unpack(f">{len(tramp) // 4}I", tramp))
        assert tuple(words[9:13]) == (0x8fa80048, 0x8fa9004c, 0xafa80010, 0xafa90014)
        check_mips_wrapper(tramp, 0x410080, 0x410000, site, ">", e_flags=0x00001007)

        # Mutate forwarding back to legacy sequential (lw t0, sw t0, lw t0, sw t0).
        legacy_words = list(words)
        legacy_words[9:13] = [0x8fa80048, 0xafa80010, 0x8fa8004c, 0xafa80014]
        legacy_tramp = struct.pack(f">{len(legacy_words)}I", *legacy_words)
        # Valid on MIPS32, rejected on MIPS-I.
        check_mips_wrapper(legacy_tramp, 0x410080, 0x410000, site, ">", e_flags=0x50001007)
        with pytest.raises(ValueError, match="stack arguments five and six"):
            check_mips_wrapper(legacy_tramp, 0x410080, 0x410000, site, ">", e_flags=0x00001007)


class TestInRootfsSymlinkWebrootExtraction:
    """Verify chroot-bounded symlink resolution, ENOTDIR semantics and independent root budgets."""

    def test_resolve_in_rootfs_enforces_enotdir_and_blocks_escapes_and_loops(self, tmp_path: Path) -> None:
        """Reject trailing slashes or dot-components after regular files, root escapes and symlink loops."""
        rootfs = tmp_path / "rootfs"
        outside = tmp_path / "host_secret.html"
        outside.write_text("SECRET_HOST", encoding="utf-8")

        (rootfs / "var/www").mkdir(parents=True)
        (rootfs / "var/www/index.html").write_text("ok", encoding="utf-8")
        (rootfs / "usr/ui").mkdir(parents=True)
        (rootfs / "usr/ui/page.html").write_text("page", encoding="utf-8")
        (rootfs / "var/www/web").symlink_to("/usr/ui")
        (rootfs / "var/www/escape.html").symlink_to("../../../host_secret.html")
        (rootfs / "var/www/loop_a").symlink_to("loop_b")
        (rootfs / "var/www/loop_b").symlink_to("loop_a")

        assert resolve_in_rootfs(rootfs, "var/www/index.html/") is None
        assert resolve_in_rootfs(rootfs, "var/www/index.html/.") is None
        assert resolve_in_rootfs(rootfs, "var/www/index.html/..") is None
        assert resolve_in_rootfs(rootfs, "var/www/escape.html") is None
        assert resolve_in_rootfs(rootfs, "var/www/loop_a") is None
        assert resolve_in_rootfs(rootfs, "var/www/web/page.html") == (
            rootfs.resolve() / "usr/ui/page.html"
        )

    def test_extract_handles_overlapping_root_aliases_backslash_names_and_extensionless_targets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Ensure overlapping symlinked roots keep independent budgets and bad alias names never abort extraction."""
        rootfs = tmp_path / "rootfs"
        out = tmp_path / "out"
        (rootfs / "bin").mkdir(parents=True)
        (rootfs / "bin/target").write_bytes(b"ELF_PLACEHOLDER")
        (rootfs / "assets").mkdir(parents=True)
        (rootfs / "assets/index").write_text("<html>alias</html>", encoding="utf-8")
        (rootfs / "assets/weird").write_text("<html>weird</html>", encoding="utf-8")

        (rootfs / "htdocs/pages").mkdir(parents=True)
        (rootfs / "htdocs/pages/index.html").write_text("htdocs_ok", encoding="utf-8")

        # 510 subdirs under /www plus an alias pointing to /htdocs (overlapping root!).
        (rootfs / "www").mkdir(parents=True)
        for idx in range(510):
            (rootfs / "www" / f"d_{idx:03d}").mkdir()
        (rootfs / "www/z_htdocs_alias").symlink_to("/htdocs")
        (rootfs / "www/index.html").symlink_to("/assets/index")
        (rootfs / "www/bad\\name.html").symlink_to("/assets/weird")

        class _Images:
            needs_sudo = False

            @contextmanager
            def mount_work_image(self, *, read_only: bool = True):
                assert read_only
                yield rootfs

        session = object.__new__(FirmAELiveSession)
        monkeypatch.setattr(session, "stop", lambda: None)
        monkeypatch.setattr(session, "_images", lambda: _Images())

        res = session.extract_target_and_webroot("bin/target", out, max_web_files=50, max_file_bytes=65536)
        assert "www/index.html" in res["web_files"]
        assert "htdocs/pages/index.html" in res["web_files"]
        assert not any("\\" in f for f in res["web_files"])
        assert (out / "htdocs/pages/index.html").read_text(encoding="utf-8") == "htdocs_ok"

    def test_extract_deduplicates_identical_webroot_aliases_against_global_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Repeated identical root symlinks must not exhaust the 4096-dir global traversal budget."""
        from repair_tool.firmware.webroots import WEBROOT_DIRS

        rootfs = tmp_path / "rootfs"
        out = tmp_path / "out"
        (rootfs / "bin").mkdir(parents=True)
        (rootfs / "bin/target").write_bytes(b"ELF_PLACEHOLDER")
        (rootfs / "shared").mkdir()
        for idx in range(511):
            (rootfs / "shared" / f"s_{idx:03d}").mkdir()
        for web in WEBROOT_DIRS[:8]:
            link = rootfs / web
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to("/shared")
        tail_root = rootfs / WEBROOT_DIRS[8]
        tail_root.mkdir(parents=True, exist_ok=True)
        (tail_root / "real.html").write_text("reached", encoding="utf-8")

        class _Images:
            needs_sudo = False

            @contextmanager
            def mount_work_image(self, *, read_only: bool = True):
                assert read_only
                yield rootfs

        session = object.__new__(FirmAELiveSession)
        monkeypatch.setattr(session, "stop", lambda: None)
        monkeypatch.setattr(session, "_images", lambda: _Images())

        res = session.extract_target_and_webroot("bin/target", out, max_web_files=50, max_file_bytes=65536)
        assert f"{WEBROOT_DIRS[8]}/real.html" in res["web_files"]
