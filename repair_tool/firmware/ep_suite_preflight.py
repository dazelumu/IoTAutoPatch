"""Conservative static preflight checks for independent executable regression suites.

This preflight runs before calibration to reject deterministic authoring errors with
zero false positives on valid Python 3.11+ code:
1. Syntax and compilation errors via CPython's own ``compile(..., dont_inherit=True)``.
2. Wildcard ``from ... import *`` statements.
3. Top-level ``@case`` signature and compiled generator/coroutine/async violations
   (including PEP 695 generic ``@case`` functions).
4. Undefined global names (matching standard static linters) and never-assigned fast
   locals, verified directly from CPython's compiled bytecode (handling ``-I -S``
   isolated-worker builtins, PEP 526/649 annotations, PEP 695 scopes, and
   class/comprehension scopes natively).
5. Unambiguous ``TargetClient`` / ``ClientResponse`` attribute errors and invalid
   ``client.expect_status_in(...)`` calls on single-assignment (SSA) and direct receivers.

Dynamic control-flow errors (such as branch-dependent ``UnboundLocalError`` or runtime
rebinding) remain verified authoritatively by the isolated calibration worker.
"""
from __future__ import annotations

import ast
import builtins
import dis
import inspect
import sys
import types
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from typing import Literal

_TRANSPORT_METHODS = frozenset({"http", "udp", "tcp", "tcp_exchange"})
_SITE_BUILTINS = frozenset({"copyright", "credits", "exit", "help", "license", "quit"})
_WORKER_PREBOUND_GLOBALS = frozenset({
    "__name__", "__doc__", "__package__", "__loader__", "__spec__", "__builtins__",
    "case", "TargetClient",
})
_SUITE_BUILTINS = frozenset(dir(builtins)) - _SITE_BUILTINS
_GENERATOR_FLAGS = inspect.CO_GENERATOR | inspect.CO_ASYNC_GENERATOR | inspect.CO_COROUTINE
_UNEVALUABLE = object()

_SINGLE_LOAD_FAST = frozenset({
    "LOAD_FAST", "LOAD_FAST_CHECK", "LOAD_FAST_BORROW", "DELETE_FAST",
})
_PAIR_LOAD_FAST = frozenset({
    "LOAD_FAST_LOAD_FAST", "LOAD_FAST_BORROW_LOAD_FAST_BORROW",
})


def _is_case_decorator(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    return (
        (isinstance(target, ast.Name) and target.id == "case")
        or (isinstance(target, ast.Attribute) and target.attr == "case")
    )


def _direct_case(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """An outer wrapper can copy the case metadata while changing the callable."""
    return len(fn.decorator_list) == 1 and _is_case_decorator(fn.decorator_list[0])


def _is_target_client_annotation(node: ast.expr | None, trusted: set[str]) -> bool:
    if isinstance(node, ast.Name):
        text = node.id
    elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        text = f"{node.value.id}.{node.attr}"
    elif isinstance(node, ast.Constant) and isinstance(node.value, str):
        text = node.value.strip()
    else:
        return False
    return text in ("TargetClient", "ep_suite.TargetClient") and text.partition(".")[0] in trusted


def _type_params(node: ast.AST) -> set[str]:
    return {getattr(tp, "name", "") for tp in getattr(node, "type_params", ())}


def _defaults(args: ast.arguments) -> Iterator[ast.expr]:
    yield from args.defaults
    yield from (d for d in args.kw_defaults if d is not None)


def _annotations(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[ast.expr]:
    args = fn.args
    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
        if arg is not None and arg.annotation is not None:
            yield arg.annotation
    if fn.returns is not None:
        yield fn.returns


def _arg_names(args: ast.arguments) -> set[str]:
    params = (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg)
    return {a.arg for a in params if a is not None}


def _collect_lambda_walrus_names(node: ast.AST, out: set[str]) -> None:
    if isinstance(node, ast.Lambda):
        for default in _defaults(node.args):
            _collect_lambda_walrus_names(default, out)
        return
    if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
        out.add(node.target.id)
    for child in ast.iter_child_nodes(node):
        _collect_lambda_walrus_names(child, out)


def _case_signature_ok(fn: ast.FunctionDef) -> bool:
    args = fn.args
    pos_total = len(args.posonlyargs) + len(args.args)
    min_pos = pos_total - len(args.defaults)
    return min_pos <= 1 and (pos_total >= 1 or args.vararg is not None) and None not in args.kw_defaults


def _compiler_annotate_ids(instrs: Sequence[dis.Instruction]) -> set[int]:
    """Identify lazy annotation functions by their use in the parent bytecode."""
    generated: set[int] = set()
    if sys.version_info < (3, 14):
        return generated
    instrs = [ins for ins in instrs if ins.opname != "EXTENDED_ARG"]
    previous = current = None
    for i, ins in enumerate(instrs):
        if ins.opname == "MAKE_FUNCTION":
            load = instrs[i - 1]
            previous, current = current, load.argval if load.opname == "LOAD_CONST" else None
        elif ins.opname == "SET_FUNCTION_ATTRIBUTE" and ins.arg == 16:
            # CPython makes the annotation function first, then its owner.
            # Either can have an intervening SET_FUNCTION_ATTRIBUTE for a closure.
            if isinstance(previous, types.CodeType) and previous.co_name == "__annotate__":
                generated.add(id(previous))
        elif ins.opname == "STORE_NAME" and isinstance(current, types.CodeType):
            if current.co_name != "__annotate__" or instrs[i - 1].opname not in (
                "MAKE_FUNCTION", "SET_FUNCTION_ATTRIBUTE",
            ):
                continue
            # Class annotations have a dedicated slot. The module prologue
            # initializes its conditional-annotation set immediately after the store.
            if ins.argval == "__annotate_func__" or (
                ins.argval == "__annotate__" and i + 2 < len(instrs)
                and instrs[i + 1].opname == "BUILD_SET"
                and instrs[i + 2].opname == "STORE_NAME"
                and instrs[i + 2].argval == "__conditional_annotations__"
            ):
                generated.add(id(current))
            current = None
    return generated


def _find_top_level_fn_code(
    module_code: types.CodeType, fn: ast.FunctionDef, annotate_ids: set[int],
) -> types.CodeType | None:
    """Locate the compiled code object for a top-level function, including PEP 695 generics."""
    expected_lines = {fn.lineno}
    if fn.decorator_list:
        expected_lines.add(fn.decorator_list[0].lineno)
    generic_wrapper = f"<generic parameters of {fn.name}>"
    candidates: list[types.CodeType] = []
    for const in module_code.co_consts:
        if not isinstance(const, types.CodeType):
            continue
        if const.co_name == fn.name and id(const) not in annotate_ids:
            candidates.append(const)
        elif const.co_name == generic_wrapper:
            for inner in const.co_consts:
                if isinstance(inner, types.CodeType) and inner.co_name == fn.name and id(inner) not in annotate_ids:
                    candidates.append(inner)
    for code in candidates:
        if code.co_firstlineno in expected_lines:
            return code
    return candidates[-1] if candidates else None


def _param_varnames(co: types.CodeType) -> set[str]:
    count = co.co_argcount + co.co_kwonlyargcount
    if co.co_flags & inspect.CO_VARARGS:
        count += 1
    if co.co_flags & inspect.CO_VARKEYWORDS:
        count += 1
    return set(co.co_varnames[:count])


def _check_compiled_names(
    module_code: types.CodeType,
    target_client_public: frozenset[str],
    issues: list[str],
) -> tuple[Counter[str], set[int]]:
    """Check compiled lookups and return global store counts and lazy annotation code identities."""
    global_stores: Counter[str] = Counter()
    annotate_ids: set[int] = set()

    def collect_global_stores(co: types.CodeType, *, is_module: bool) -> None:
        instrs = list(dis.get_instructions(co))
        annotate_ids.update(_compiler_annotate_ids(instrs))
        for ins in instrs:
            if ins.opname == "STORE_GLOBAL" or (is_module and ins.opname == "STORE_NAME"):
                global_stores[ins.argval] += 1
            elif is_module and ins.opname == "SETUP_ANNOTATIONS":
                global_stores["__annotations__"] += 1
        for const in co.co_consts:
            if isinstance(const, types.CodeType) and id(const) not in annotate_ids:
                collect_global_stores(const, is_module=False)

    collect_global_stores(module_code, is_module=True)
    module_names = _WORKER_PREBOUND_GLOBALS | global_stores.keys()
    defined_globals = _SUITE_BUILTINS | module_names

    def report_undefined(name: str, scope: str) -> None:
        if name in target_client_public:
            issues.append(
                f"Undefined name {name!r} in {scope} "
                f"(call it on TargetClient, e.g. client.{name}(...))"
            )
        else:
            issues.append(f"Undefined name {name!r} in {scope}")

    def walk_code(
        co: types.CodeType, *, is_module: bool, enclosing_class_stores: frozenset[str],
    ) -> None:
        if id(co) in annotate_ids:
            return
        instrs = list(dis.get_instructions(co))
        local_name_stores = {
            ins.argval for ins in instrs
            if ins.opname == "STORE_NAME" and isinstance(ins.argval, str)
        }
        has_setup_annotations = any(ins.opname == "SETUP_ANNOTATIONS" for ins in instrs)
        is_class = (
            not is_module
            and "__module__" in local_name_stores
            and "__qualname__" in local_name_stores
        )
        if is_class and has_setup_annotations:
            local_name_stores.add("__annotations__")
        class_stores = frozenset(local_name_stores) if is_class else frozenset()
        implicit_scope_names = {"__annotations__"} if has_setup_annotations else set()
        if "__conditional_annotations__" in local_name_stores:
            implicit_scope_names.add("__conditional_annotations__")

        for ins in instrs:
            op, arg = ins.opname, ins.argval
            if not isinstance(arg, str):
                continue
            if op == "LOAD_GLOBAL":
                if arg not in defined_globals:
                    report_undefined(arg, co.co_name)
            elif op == "LOAD_NAME":
                allowed = (
                    defined_globals | implicit_scope_names
                    if is_module else (defined_globals | class_stores | implicit_scope_names)
                )
                if arg not in allowed:
                    report_undefined(arg, co.co_name)
            elif op == "LOAD_FROM_DICT_OR_GLOBALS":
                if arg not in (defined_globals | enclosing_class_stores):
                    report_undefined(arg, co.co_name)
            elif op == "DELETE_GLOBAL":
                if arg not in module_names:
                    report_undefined(arg, co.co_name)
            elif op == "DELETE_NAME":
                allowed_del = module_names if is_module else class_stores
                if arg not in allowed_del:
                    report_undefined(arg, co.co_name)

        # In regular function scopes (not module/class), a non-parameter, non-cell/free fast
        # local read or deleted without any STORE_FAST* instruction can never be initialized.
        if not is_module and not is_class:
            stored_fast: set[str] = set()
            used_fast: list[str] = []
            for ins in instrs:
                op, arg = ins.opname, ins.argval
                if op == "STORE_FAST" and isinstance(arg, str):
                    stored_fast.add(arg)
                elif op == "STORE_FAST_STORE_FAST" and isinstance(arg, tuple):
                    stored_fast.update(n for n in arg if isinstance(n, str))
                elif op == "STORE_FAST_LOAD_FAST" and isinstance(arg, tuple) and len(arg) == 2:
                    if isinstance(arg[0], str):
                        stored_fast.add(arg[0])
                    if isinstance(arg[1], str):
                        used_fast.append(arg[1])
                elif op in _SINGLE_LOAD_FAST and isinstance(arg, str):
                    used_fast.append(arg)
                elif op in _PAIR_LOAD_FAST and isinstance(arg, tuple):
                    used_fast.extend(n for n in arg if isinstance(n, str))
            params = _param_varnames(co)
            closure_vars = set(co.co_cellvars) | set(co.co_freevars)
            for name in used_fast:
                if name not in params and name not in closure_vars and name not in stored_fast:
                    report_undefined(name, co.co_name)

        if is_class:
            child_class_stores = class_stores
        elif co.co_name.startswith("<generic parameters of "):
            child_class_stores = enclosing_class_stores
        else:
            child_class_stores = frozenset()
        for const in co.co_consts:
            if isinstance(const, types.CodeType):
                walk_code(const, is_module=False, enclosing_class_stores=child_class_stores)

    walk_code(module_code, is_module=True, enclosing_class_stores=frozenset())
    return global_stores, annotate_ids


# A client is identified by its defining parameter. Aliases share that identity
# across closures, while a new parameter with the same spelling never does.
_Receiver = ast.arg | Literal["response"]


def _expr_kind(node: ast.AST, var_kinds: Mapping[str, _Receiver]) -> _Receiver | None:
    if isinstance(node, ast.Name):
        return var_kinds.get(node.id)
    if isinstance(node, ast.NamedExpr):
        return _expr_kind(node.value, var_kinds)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(_expr_kind(node.func.value, var_kinds), ast.arg)
        and node.func.attr in _TRANSPORT_METHODS
    ):
        return "response"
    return None


def _try_static_literal(node: ast.expr) -> object:
    """Safely evaluate literal expressions (constants, unary +/-, containers, unpacks)."""
    if isinstance(node, ast.Constant):
        return node.value
    # Complex literals with a real part are parsed as addition or subtraction.
    if (isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub))
            and isinstance(node.right, ast.Constant) and isinstance(node.right.value, complex)):
        try:
            return ast.literal_eval(node)
        except (ValueError, OverflowError):
            return _UNEVALUABLE
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        val = _try_static_literal(node.operand)
        if val is _UNEVALUABLE or not isinstance(val, (int, float, complex)):
            return _UNEVALUABLE
        return +val if isinstance(node.op, ast.UAdd) else -val
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        items: list[object] = []
        for el in node.elts:
            if isinstance(el, ast.Starred):
                val = _try_static_literal(el.value)
                if val is _UNEVALUABLE or not isinstance(
                    val, (list, tuple, set, frozenset, bytes, bytearray, str, dict)
                ):
                    return _UNEVALUABLE
                items.extend(val)
            else:
                val = _try_static_literal(el)
                if val is _UNEVALUABLE:
                    return _UNEVALUABLE
                items.append(val)
        if isinstance(node, ast.Tuple):
            return tuple(items)
        if isinstance(node, ast.Set):
            try:
                return set(items)
            except TypeError:
                return _UNEVALUABLE
        return items
    if isinstance(node, ast.Dict):
        out: dict[object, object] = {}
        for k_node, v_node in zip(node.keys, node.values):
            v = _try_static_literal(v_node)
            if v is _UNEVALUABLE:
                return _UNEVALUABLE
            if k_node is None:
                if not isinstance(v, dict):
                    return _UNEVALUABLE
                out.update(v)
            else:
                k = _try_static_literal(k_node)
                if k is _UNEVALUABLE:
                    return _UNEVALUABLE
                try:
                    out[k] = v
                except TypeError:
                    return _UNEVALUABLE
        return out
    return _UNEVALUABLE


def _validate_static_codes_value(val: object, fn_name: str, issues: list[str]) -> None:
    if isinstance(val, str) or not isinstance(
        val, (list, tuple, set, frozenset, bytes, bytearray, dict)
    ):
        issues.append(
            f"expect_status_in in {fn_name} expects a sequence of status codes (e.g. [200]), "
            f"not scalar {type(val).__name__}"
        )
        return
    items = list(val)
    if not items:
        issues.append(
            f"expect_status_in in {fn_name} requires a nonempty sequence of HTTP status codes"
        )
        return
    for item in items:
        if type(item) is not int or not 100 <= item <= 599:
            issues.append(
                f"expect_status_in in {fn_name} expects integer HTTP status codes in 100..599, "
                f"not {item!r}"
            )
            return


def _non_integer_kind(node: ast.expr) -> str | None:
    if isinstance(node, ast.JoinedStr):
        return "str"
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return "bool"
    return None


def _is_scalar_status_arg(arg: ast.expr, var_kinds: Mapping[str, _Receiver]) -> str | None:
    if isinstance(arg, ast.Constant):
        if isinstance(arg.value, (int, float, bool, complex, type(None), str)):
            return type(arg.value).__name__
        return None
    if isinstance(arg, ast.Attribute) and arg.attr == "status_code":
        if _expr_kind(arg.value, var_kinds) == "response":
            return "ClientResponse.status_code"
    return _non_integer_kind(arg)


def _iter_dict_keys(node: ast.Dict) -> Iterator[ast.expr | None]:
    """Yield keys in insertion order, with None marking an unknown ** expansion."""
    for key, value in zip(node.keys, node.values):
        if key is None and isinstance(value, ast.Dict):
            yield from _iter_dict_keys(value)
        else:
            yield key


def _check_partial_status_sequence(
    arg: ast.expr, fn_name: str, issues: list[str], seen: set[object] | None = None,
) -> bool:
    """Check partial containers in order, sharing key history through unpacking."""
    if not isinstance(arg, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
        return True
    if seen is None and isinstance(arg, (ast.Dict, ast.Set)):
        seen = set()

    def possible_code(item: object) -> bool:
        if item is _UNEVALUABLE or (type(item) is int and 100 <= item <= 599):
            if seen is not None:
                seen.add(item)
            return True
        # Dicts and sets retain the first equal object. An unknown earlier
        # insertion can hide a numeric literal only if it equals a valid code.
        if seen is not None and isinstance(item, (float, complex, bool)):
            return item in seen or (_UNEVALUABLE in seen and item in range(100, 600))
        return False

    error = f"expect_status_in in {fn_name} expects integer HTTP status codes in 100..599"
    elements = _iter_dict_keys(arg) if isinstance(arg, ast.Dict) else arg.elts
    for el in elements:
        if isinstance(el, ast.Starred):
            if isinstance(el.value, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
                if not _check_partial_status_sequence(el.value, fn_name, issues, seen):
                    return False
                continue
            value = _try_static_literal(el.value)
            if value is _UNEVALUABLE:
                items = (_UNEVALUABLE,)
            elif isinstance(value, (list, tuple, set, frozenset, bytes, bytearray, dict, str)):
                items = value
            else:
                issues.append(f"expect_status_in in {fn_name} cannot unpack non-iterable {type(value).__name__}")
                return False
        elif isinstance(el, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
            issues.append(error)
            return False
        elif el is not None and (kind := _non_integer_kind(el)) is not None:
            issues.append(f"{error}, not {kind}")
            return False
        else:
            items = (_UNEVALUABLE if el is None else _try_static_literal(el),)
        for item in items:
            if not possible_code(item):
                issues.append(f"{error}, not {item!r}")
                return False
    return True


def _unpack_starred_positional(
    expr: ast.expr, pos_args: list[tuple[ast.expr | None, object]], fn_name: str, issues: list[str],
) -> tuple[int | None, bool]:
    """Collect candidates and return minimum arity (None on error) and possible extra arguments."""
    if isinstance(expr, ast.Dict):
        seen: set[object] = set()
        dynamic = False
        start = len(pos_args)
        for key in _iter_dict_keys(expr):
            if key is None:
                dynamic = True
                continue
            literal = _try_static_literal(key)
            if literal is not _UNEVALUABLE:
                try:
                    if literal in seen:
                        continue
                    seen.add(literal)
                except TypeError:
                    issues.append(f"expect_status_in in {fn_name} cannot unpack an unhashable dictionary key")
                    return None, False
            pos_args.append((key, literal))
        # Dynamic keys can coincide with each other or with known keys.
        return len(seen) or int(len(pos_args) > start), dynamic
    val = _try_static_literal(expr)
    if val is not _UNEVALUABLE:
        if not isinstance(val, (list, tuple, set, frozenset, bytes, bytearray, dict, str)):
            issues.append(
                f"expect_status_in in {fn_name} cannot unpack non-iterable {type(val).__name__}"
            )
            return None, False
        pos_args.extend((None, elem) for elem in val)
        return len(val), False
    if isinstance(expr, (ast.List, ast.Tuple)):
        count = 0
        has_dyn = False
        for el in expr.elts:
            if isinstance(el, ast.Starred):
                size, sub_dyn = _unpack_starred_positional(el.value, pos_args, fn_name, issues)
                if size is None:
                    return None, False
                count += size
                has_dyn = has_dyn or sub_dyn
            else:
                count += 1
                pos_args.append((el, _try_static_literal(el)))
        return count, has_dyn
    return 0, True


def _unpack_dict_mapping(
    expr: ast.expr, fn_name: str, issues: list[str],
) -> tuple[bool, dict[str, tuple[ast.expr | None, object]], bool, bool]:
    """Return success, known entries, possible trailing codes override, and any dynamic keys."""
    if not isinstance(expr, ast.Dict):
        val = _try_static_literal(expr)
        if val is _UNEVALUABLE:
            return True, {}, True, True
        issues.append(
            f"expect_status_in in {fn_name} cannot keyword-unpack non-mapping {type(val).__name__}"
        )
        return False, {}, False, False

    out: dict[str, tuple[ast.expr | None, object]] = {}
    trailing_dyn = any_dyn = False
    for key, value in zip(expr.keys, expr.values):
        if key is None:
            ok, sub_map, sub_trailing, sub_dyn = _unpack_dict_mapping(value, fn_name, issues)
            if not ok:
                return False, {}, False, False
            any_dyn |= sub_dyn
            out.update(sub_map)
            if sub_trailing or "codes" in sub_map:
                trailing_dyn = sub_trailing
        else:
            literal = _try_static_literal(key)
            if literal is _UNEVALUABLE:
                trailing_dyn = any_dyn = True
            elif isinstance(literal, str):
                out[literal] = (value, _try_static_literal(value))
                if literal == "codes":
                    trailing_dyn = False
            else:
                issues.append(f"expect_status_in in {fn_name} keywords must be strings")
                return False, {}, False, False
    # The key is still guaranteed present even when its final value is unknown.
    if trailing_dyn and "codes" in out:
        out["codes"] = (None, _UNEVALUABLE)
    return True, out, trailing_dyn, any_dyn


def _check_expect_status_in_call(
    call: ast.Call, fn_name: str, var_kinds: Mapping[str, _Receiver], issues: list[str],
) -> None:
    pos_args: list[tuple[ast.expr | None, object]] = []
    pos_count = 0
    has_dynamic_star = False
    for arg in call.args:
        if isinstance(arg, ast.Starred):
            size, sub_dyn = _unpack_starred_positional(arg.value, pos_args, fn_name, issues)
            if size is None:
                return
            pos_count += size
            has_dynamic_star = has_dynamic_star or sub_dyn
        else:
            pos_count += 1
            pos_args.append((arg, _try_static_literal(arg)))

    kw_codes: list[tuple[ast.expr | None, object]] = []
    bad_kw: list[str] = []
    has_dynamic_dstar = False
    for kw in call.keywords:
        if kw.arg is None:
            ok, kw_map, _, sub_dyn = _unpack_dict_mapping(kw.value, fn_name, issues)
            if not ok:
                return
            has_dynamic_dstar = has_dynamic_dstar or sub_dyn
            for k, entry in kw_map.items():
                if k == "codes":
                    kw_codes.append(entry)
                else:
                    bad_kw.append(k)
        elif kw.arg == "codes":
            kw_codes.append((kw.value, _try_static_literal(kw.value)))
        else:
            bad_kw.append(kw.arg)

    if bad_kw:
        issues.append(
            f"expect_status_in in {fn_name} received unexpected keyword argument(s) {bad_kw} "
            "(expected positional or keyword 'codes')"
        )
        return
    if pos_count + len(kw_codes) > 1:
        issues.append(
            f"expect_status_in in {fn_name} expects exactly one 'codes' sequence, "
            "e.g. client.expect_status_in([200])"
        )
        return
    if not (pos_args or kw_codes or has_dynamic_star or has_dynamic_dstar):
        issues.append(f"expect_status_in in {fn_name} requires one sequence of status codes, "
                      "e.g. client.expect_status_in([200])")
    for arg_node, static_val in pos_args or kw_codes:
        if static_val is not _UNEVALUABLE:
            _validate_static_codes_value(static_val, fn_name, issues)
            continue
        if arg_node is None:
            continue
        scalar_kind = _is_scalar_status_arg(arg_node, var_kinds)
        if scalar_kind is not None:
            issues.append(
                f"expect_status_in in {fn_name} expects a sequence of status codes (e.g. [200]), "
                f"not scalar {scalar_kind}"
            )
            return
        _check_partial_status_sequence(arg_node, fn_name, issues)


class _ScopeBindings(ast.NodeVisitor):
    """Collect writes executed in a single lexical scope, including nested definition headers."""

    def __init__(
        self, scope: ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef,
        skip_annotations: bool, *, body: Sequence[ast.stmt] | None = None,
    ) -> None:
        self.skip_annotations = skip_annotations
        self.in_function = isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
        self.in_class = isinstance(scope, ast.ClassDef)
        self.writes: Counter[str] = Counter()
        self.imports: Counter[str] = Counter()
        self.simple_rhs: dict[str, ast.expr] = {}
        self.attr_writes: list[ast.Attribute] = []
        self.in_comp = False
        self.non_ssa: set[str] = set()
        if self.in_function:
            # A nonlocal write can change this binding even several scopes down.
            for node in ast.walk(scope):
                if isinstance(node, ast.Nonlocal):
                    self.non_ssa.update(node.names)
        for stmt in (scope.body if body is None else body):
            self.visit(stmt)

    def annotation_names(
        self, inherited: set[str], *, global_stores: Counter[str] | None = None,
    ) -> set[str]:
        """Trust only unshadowed names and unambiguous imports of the suite API."""
        names = inherited - self.writes.keys() - self.non_ssa
        if global_stores is not None:
            names.difference_update(global_stores)
        for name, count in self.imports.items():
            if count == self.writes[name] and name not in self.non_ssa:
                if global_stores is None or global_stores[name] == count:
                    names.add(name)
        return names

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = alias.asname or alias.name.split(".", 1)[0]
            self.writes[name] += 1
            if name == "ep_suite" and alias.name in ("ep_suite", "repair_tool.firmware.ep_suite"):
                self.imports[name] += 1

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            name = alias.asname or alias.name
            self.writes[name] += 1
            if node.level or name != alias.name:
                continue
            if name == "TargetClient" and node.module in ("ep_suite", "repair_tool.firmware.ep_suite"):
                self.imports[name] += 1
            elif name == "ep_suite" and node.module == "repair_tool.firmware":
                self.imports[name] += 1

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.writes[node.name] += 1
        for expr in (*node.decorator_list, *_defaults(node.args)):
            self.visit(expr)
        if not self.skip_annotations:
            for expr in _annotations(node):
                self.visit(expr)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.writes[node.name] += 1
        for expr in (*node.decorator_list, *node.bases, *node.keywords):
            self.visit(expr)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in _defaults(node.args):
            self.visit(default)

    def visit_TypeAlias(self, node: ast.TypeAlias) -> None:
        self.visit(node.name)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.writes[node.id] += 1

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.attr_writes.append(node)
        self.visit(node.value)

    def visit_Global(self, node: ast.Global | ast.Nonlocal) -> None:
        self.non_ssa.update(node.names)

    visit_Nonlocal = visit_Global

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.writes[node.name] += 1
        self.generic_visit(node)

    def visit_MatchAs(self, node: ast.MatchAs | ast.MatchStar) -> None:
        if node.name:
            self.writes[node.name] += 1
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest:
            self.writes[node.rest] += 1
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.simple_rhs[target.id] = node.value
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
            self.visit(node.target)
            if isinstance(node.target, ast.Name):
                self.simple_rhs[node.target.id] = node.value
        elif isinstance(node.target, ast.Name):
            # A class annotation blocks closure lookup without storing a value.
            if self.in_class and node.simple == 1:
                self.non_ssa.add(node.target.id)
        else:
            # A bare annotation evaluates the target's components without storing.
            self.generic_visit(node.target)
        if not self.in_function and not self.skip_annotations:
            self.visit(node.annotation)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        if not self.in_comp and isinstance(node.target, ast.Name):
            self.simple_rhs[node.target.id] = node.value
        self.generic_visit(node)

    def visit_ListComp(self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp) -> None:
        # Loop targets are local to the comprehension. Walruses bind outside
        # but their values may depend on those shadowed targets.
        enclosing = self.in_comp
        for gen in node.generators:
            self.visit(gen.iter)
            self.in_comp = True
            for cond in gen.ifs:
                self.visit(cond)
        if isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(node.value)
        else:
            self.visit(node.elt)
        self.in_comp = enclosing

    visit_SetComp = visit_DictComp = visit_GeneratorExp = visit_ListComp


def _infer_ssa_receiver_kinds(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, *, is_case: bool,
    outer_kinds: Mapping[str, _Receiver], trusted: set[str], bindings: _ScopeBindings,
) -> dict[str, _Receiver]:
    """Infer unambiguous TargetClient/ClientResponse kinds for single-assignment bindings only."""
    params = _arg_names(fn.args) | _type_params(fn)
    pos_params = (*fn.args.posonlyargs, *fn.args.args)
    written_any = bindings.writes.keys() | bindings.non_ssa
    kinds = {k: v for k, v in outer_kinds.items() if k not in params and k not in written_any}
    if is_case and pos_params and pos_params[0].arg not in written_any:
        kinds[pos_params[0].arg] = pos_params[0]
    for arg in (*pos_params, *fn.args.kwonlyargs):
        if _is_target_client_annotation(arg.annotation, trusted) and arg.arg not in written_any:
            kinds[arg.arg] = arg

    changed = True
    while changed:
        changed = False
        for name, rhs in bindings.simple_rhs.items():
            if bindings.writes[name] != 1 or name in bindings.non_ssa or name in params or name in kinds:
                continue
            inferred = _expr_kind(rhs, kinds)
            if inferred is not None:
                kinds[name] = inferred
                changed = True
    return kinds


def _check_api_usage(
    tree: ast.Module,
    target_client_public: frozenset[str],
    client_response_public: frozenset[str],
    target_client_attrs: frozenset[str],
    client_response_attrs: frozenset[str],
    *,
    global_stores: Counter[str],
    skip_annotations: bool,
    issues: list[str],
) -> None:
    """Check TargetClient/ClientResponse attributes and expect_status_in on unambiguous receivers."""
    # A closure can initialize a captured client even after a reader is defined.
    # Resolve reads after visiting all scopes, keyed by the defining parameter.
    stores: set[tuple[ast.arg, str]] = set()
    reads: list[tuple[ast.arg, str, str]] = []

    def check_body(
        owner: ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef,
        body_kinds: dict[str, _Receiver], trusted: set[str], bindings: _ScopeBindings,
        deleted: set[tuple[ast.arg, str]],
        *, class_closure: tuple[dict[str, _Receiver], set[str]] | None = None,
    ) -> None:
        scope = "<module>" if isinstance(owner, ast.Module) else owner.name
        deleted = deleted.copy()
        for attr in bindings.attr_writes:
            client = _expr_kind(attr.value, body_kinds)
            if isinstance(client, ast.arg):
                target = stores if isinstance(attr.ctx, ast.Store) else deleted
                target.add((client, attr.attr))

        def check_node(node: ast.AST, kinds: dict[str, _Receiver]) -> None:
            # Class attributes are visible in the body and method headers, but
            # methods, lambdas and comprehensions capture the enclosing scope.
            closure, closure_names = kinds, trusted
            if class_closure is not None and kinds is body_kinds:
                closure, closure_names = class_closure
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for expr in (*node.decorator_list, *_defaults(node.args)):
                    check_node(expr, kinds)
                type_params = _type_params(node)
                if not skip_annotations:
                    ann_kinds = {k: v for k, v in kinds.items() if k not in type_params}
                    for annotation in _annotations(node):
                        check_node(annotation, ann_kinds)
                bindings = _ScopeBindings(node, skip_annotations)
                fn_kinds = _infer_ssa_receiver_kinds(
                    node, is_case=isinstance(owner, ast.Module) and _direct_case(node),
                    outer_kinds=closure, trusted=trusted - type_params, bindings=bindings,
                )
                fn_names = bindings.annotation_names(closure_names - type_params - _arg_names(node.args))
                check_body(node, fn_kinds, fn_names, bindings, deleted)
                return
            if isinstance(node, ast.ClassDef):
                for dec in node.decorator_list:
                    check_node(dec, kinds)
                type_params = _type_params(node)
                header = {k: v for k, v in kinds.items() if k not in type_params}
                for expr in (*node.bases, *node.keywords):
                    check_node(expr, header)
                bindings = _ScopeBindings(node, skip_annotations)
                captured = {k: v for k, v in closure.items() if k not in type_params}
                shadow = bindings.writes.keys() | bindings.non_ssa
                local = {k: v for k, v in captured.items() if k not in shadow}
                captured_names = closure_names - type_params
                check_body(node, local, captured_names, bindings, deleted, class_closure=(captured, captured_names))
                return
            if sys.version_info >= (3, 12) and isinstance(node, ast.TypeAlias):
                type_params = _type_params(node)
                alias_kinds = {k: v for k, v in kinds.items() if k not in type_params}
                for expr in (*node.type_params, node.value):
                    check_node(expr, alias_kinds)
                return
            if isinstance(node, ast.AnnAssign):
                if isinstance(owner, (ast.Module, ast.ClassDef)) and not skip_annotations:
                    check_node(node.annotation, kinds)
                check_node(node.target, kinds)
                if node.value is not None:
                    check_node(node.value, kinds)
                return
            if isinstance(node, ast.Lambda):
                for default in _defaults(node.args):
                    check_node(default, kinds)
                shadow = _arg_names(node.args)
                _collect_lambda_walrus_names(node.body, shadow)
                check_node(node.body, {k: v for k, v in closure.items() if k not in shadow})
                return
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                comp_kinds = dict(closure)
                for idx, gen in enumerate(node.generators):
                    check_node(gen.iter, kinds if idx == 0 else comp_kinds)
                    for target in ast.walk(gen.target):
                        if isinstance(target, ast.Name) and isinstance(target.ctx, ast.Store):
                            comp_kinds.pop(target.id, None)
                    for cond in gen.ifs:
                        check_node(cond, comp_kinds)
                if isinstance(node, ast.DictComp):
                    check_node(node.key, comp_kinds)
                    check_node(node.value, comp_kinds)
                else:
                    check_node(node.elt, comp_kinds)
                return
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
                recv_kind = _expr_kind(node.value, kinds)
                if isinstance(recv_kind, ast.arg) and node.attr not in target_client_attrs:
                    if (recv_kind, node.attr) not in deleted:
                        reads.append((recv_kind, node.attr, scope))
                elif recv_kind == "response" and node.attr not in client_response_attrs:
                    if node.attr in target_client_public:
                        issues.append(
                            f"ClientResponse has no attribute {node.attr!r} in {scope} "
                            f"(call {node.attr} on TargetClient instead, e.g. client.{node.attr}(...))"
                        )
                    else:
                        issues.append(
                            f"ClientResponse has no attribute {node.attr!r} in {scope} "
                            f"(valid: {', '.join(sorted(client_response_public))})"
                        )
            elif isinstance(node, ast.Call):
                if (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(_expr_kind(node.func.value, kinds), ast.arg)
                    and node.func.attr == "expect_status_in"
                ):
                    _check_expect_status_in_call(node, scope, kinds, issues)
            for child in ast.iter_child_nodes(node):
                check_node(child, kinds)

        for stmt in owner.body:
            check_node(stmt, body_kinds)
            if class_closure is not None:
                # Method headers see the class namespace at their definition.
                step = _ScopeBindings(owner, skip_annotations, body=(stmt,))
                trusted = step.annotation_names(trusted)

    module = _ScopeBindings(tree, skip_annotations)
    trusted = module.annotation_names({"TargetClient"}, global_stores=global_stores)
    check_body(tree, {}, trusted, module, set())
    for client, attr, scope in reads:
        if (client, attr) not in stores:
            issues.append(
                f"TargetClient has no attribute {attr!r} in {scope} "
                f"(valid: {', '.join(sorted(target_client_public))})"
            )


def validate_suite_code(
    source: str,
    *,
    target_client_public: frozenset[str],
    client_response_public: frozenset[str],
    target_client_attrs: frozenset[str] | None = None,
    client_response_attrs: frozenset[str] | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Statically validate QA suite source code before calibration execution."""
    try:
        tree = ast.parse(source)
        code_obj = compile(source, "ep_suite.py", "exec", dont_inherit=True)
    except (SyntaxError, ValueError) as exc:
        return False, (f"Invalid suite syntax: {exc}",)

    issues: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names):
            issues.append("Wildcard import is not allowed in ep_suite.py; import names explicitly")

    global_stores, annotate_ids = _check_compiled_names(code_obj, target_client_public, issues)
    for stmt in tree.body:
        if isinstance(stmt, ast.AsyncFunctionDef) and any(map(_is_case_decorator, stmt.decorator_list)):
            issues.append(f"Case function {stmt.name!r} cannot be async/coroutine (use regular def)")
        elif isinstance(stmt, ast.FunctionDef) and _direct_case(stmt):
            if not _case_signature_ok(stmt):
                issues.append(
                    f"Case function {stmt.name!r} must be callable with one positional TargetClient argument"
                )
            fn_code = _find_top_level_fn_code(code_obj, stmt, annotate_ids)
            if fn_code is not None and fn_code.co_flags & _GENERATOR_FLAGS:
                issues.append(f"Case function {stmt.name!r} cannot be a generator (remove yield/yield from)")

    future_annotations = any(
        isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__"
        and any(alias.name == "annotations" for alias in stmt.names)
        for stmt in tree.body
    )
    skip_annotations = future_annotations or sys.version_info >= (3, 14)

    _check_api_usage(
        tree,
        target_client_public,
        client_response_public,
        target_client_attrs if target_client_attrs is not None else target_client_public,
        client_response_attrs if client_response_attrs is not None else client_response_public,
        global_stores=global_stores,
        skip_annotations=skip_annotations,
        issues=issues,
    )
    return not issues, tuple(dict.fromkeys(issues))
