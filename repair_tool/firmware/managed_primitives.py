"""Closed freestanding repair catalog. Only integer literals enter emitted C."""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from ..arch.registry import architecture_backend
from ..errors import RepairError
from .implant import MAX_CODE_BYTES

# The parameter defaults also define the complete ABI for each callee.
_BOF = {
    "bof_strcpy_guard": dict(src_arg=1),
    "bof_strcat_guard": dict(dst_arg=0, src_arg=1),
    "bof_memcpy_guard": dict(dst_arg=0, src_arg=1, len_arg=2),
    "bof_sprintf_str_guard": dict(src_arg=2),
    "bof_sscanf_delim_guard": dict(src_arg=0, delim_byte=59, eq_byte=61,
                                  skip_to_eq=True, max_scan=4096),
    "bof_bounded_copy_leaf": dict(dst_arg=0, src_arg=1),
}
_TIER1 = "ci_tier1_allowlist"
_TIER2 = "ci_tier2_posix_quote"
_QUOTING_CONTEXTS = ("unquoted", "single_quoted")
MANAGED_PRIMITIVE_IDS = frozenset((*_BOF, _TIER1, _TIER2))
TIER1_GRAMMARS = frozenset(("ipv4", "ipv6", "host_target", "port", "uint", "mac",
                            "iface", "enum", "safe_path", "timezone", "domain"))
MAX_OBJECT_BYTES = 65536
MAX_TEMPLATE_BYTES = 128


@dataclass(frozen=True, slots=True)
class EmittedPrimitive:
    """Controller-generated repair_entry, with its normalized parameters and ABI."""

    primitive_id: str
    params: Mapping
    mode: str
    source: str


def _integer(value, name, minimum=1, maximum=MAX_OBJECT_BYTES):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer in {minimum}..{maximum}")
    return value


def compute_posix_single_quote_capacity(plen: int, slen: int, olen: int, k: int,
                                        quoting_context: str = "unquoted") -> int:
    """Count bytes including NUL for olen input bytes containing k apostrophes."""
    for n in (plen, slen, olen):
        _integer(n, "length", 0, 0xffffffff)
    _integer(k, "apostrophes", 0, olen)
    if type(quoting_context) is not str or quoting_context not in _QUOTING_CONTEXTS:
        raise ValueError("unknown quoting context")
    return plen + slen + olen + 3 * k + (2 if quoting_context == "unquoted" else 0) + 1


def _parameter_layout(name):
    """Return the required keys, defaults and all accepted optional keys."""
    if name in _BOF:
        required = {"n_obj"}
        if name == "bof_sprintf_str_guard":
            required.add("fixed_literal_bytes")
        defaults = _BOF[name]
        # Source-only guards accept an explicit destination without binding one by default.
        optional = defaults.keys() | {"dst_arg"}
        if name == "bof_sprintf_str_guard":
            optional = optional | {"format_string"}
        return required, defaults, optional

    defaults = dict(arg_idx=0, suffix="", forbid_leading_dash=True, max_operand_len=256)
    if name == _TIER1:
        defaults.update(allow_empty=False, enum_values=None)
        required = {"prefix", "grammar"}
    elif name == _TIER2:
        defaults.update(quoting_context="unquoted")
        required = {"prefix", "buffer_capacity_bytes"}
    else:
        raise ValueError("unknown managed primitive")
    return required, defaults, defaults.keys()


def managed_primitive_schema(primitive_id: str) -> dict:
    """Describe the JSON parameters accepted by the managed primitive normalizer."""
    required, defaults, optional = _parameter_layout(primitive_id)
    examples = dict(n_obj=64, fixed_literal_bytes=4, format_string="prefix %s",
                    prefix="tool ", grammar="uint",
                    buffer_capacity_bytes=512)
    types = {int: "integer", str: "string", bool: "boolean"}
    fields = {k: types[type(v)] for k, v in {**examples, **defaults}.items() if v is not None}
    fields.update(dst_arg="integer", enum_values="array[string] | null")
    schema = dict(required={k: fields[k] for k in sorted(required)},
                  optional={k: fields[k] for k in sorted(optional)},
                  example={k: examples[k] for k in sorted(required)})
    if primitive_id == _TIER1:
        schema["grammar_choices"] = sorted(TIER1_GRAMMARS)
        schema["enum_values_rule"] = "Required for enum grammar only"
    elif primitive_id == _TIER2:
        schema["quoting_context_choices"] = list(_QUOTING_CONTEXTS)
    elif primitive_id == "bof_sprintf_str_guard":
        schema["input_alternatives"] = [["n_obj", "fixed_literal_bytes"],
                                        ["n_obj", "format_string"]]
        schema["format_string_rule"] = (
            "Exactly one bare %s substitution; ordinary UTF-8 bytes and %% each count one byte")
    return schema


def _ci_params(name, p):
    _integer(p["arg_idx"], "arg_idx", 0, 3)
    limit = _integer(p["max_operand_len"], "max_operand_len", 1, 512)
    for key in ("prefix", "suffix"):
        if type(p[key]) is not str or not re.fullmatch(r"[ -~]*", p[key]):
            raise ValueError("expected printable ASCII template")
    size = len(p["prefix"]) + len(p["suffix"])
    if not p["prefix"].strip() or size > MAX_TEMPLATE_BYTES:
        raise ValueError("missing or oversized fixed command template")
    if type(p["forbid_leading_dash"]) is not bool:
        raise ValueError("invalid option policy")
    if name == _TIER2:
        needed = compute_posix_single_quote_capacity(size, 0, 0, 0, p["quoting_context"])
        _integer(p["buffer_capacity_bytes"], "buffer_capacity_bytes", needed, 0xffffffff)
        if p["quoting_context"] == "single_quoted" and not (
                p["prefix"].endswith("'") and p["suffix"].startswith("'")):
            raise ValueError("single-quoted slot requires both surrounding quotes")
    else:
        if (type(p["allow_empty"]) is not bool or type(p["grammar"]) is not str
                or p["grammar"] not in TIER1_GRAMMARS):
            raise ValueError("invalid allowlist policy")
        values = p["enum_values"]
        if p["grammar"] == "enum":
            if (type(values) not in (list, tuple) or not values
                    or any(type(v) is not str or not re.fullmatch(r"[A-Za-z0-9_./:+-]+", v)
                           or len(v) > limit for v in values)
                    or sum(len(v) + 1 for v in values) + size > MAX_TEMPLATE_BYTES):
                raise ValueError("invalid fixed enum")
            p["enum_values"] = tuple(values)
        elif values is not None:
            raise ValueError("unexpected enum values")
    return p


def normalize_primitive_params(primitive_id: str, params: Mapping) -> dict:
    """Type-check the closed schema, expand defaults and freeze enum sequences."""
    if type(primitive_id) is not str or primitive_id not in MANAGED_PRIMITIVE_IDS:
        raise ValueError("unknown managed primitive")
    if not isinstance(params, Mapping) or any(type(key) is not str for key in params):
        raise ValueError("expected parameter object")
    required, defaults, optional = _parameter_layout(primitive_id)
    if primitive_id == "bof_sprintf_str_guard":
        allowed = {"n_obj", "fixed_literal_bytes", "format_string"} | set(optional)
        if ("n_obj" not in params or set(params) - allowed
                or not ({"fixed_literal_bytes", "format_string"} & params.keys())):
            raise ValueError(
                "bof_sprintf_str_guard requires n_obj and either fixed_literal_bytes or format_string")
    elif not required <= params.keys() <= required | optional:
        kind = "buffer" if primitive_id in _BOF else "command"
        raise ValueError(f"missing or unknown {kind} parameter")
    p = {**defaults, **params}
    if primitive_id not in _BOF:
        return _ci_params(primitive_id, p)
    n = _integer(p["n_obj"], "n_obj")
    if primitive_id == "bof_sprintf_str_guard":
        if "format_string" in p:
            count = count_sprintf_fixed_literal_bytes(p["format_string"])
            if "fixed_literal_bytes" in params:
                supplied = _integer(params["fixed_literal_bytes"], "fixed_literal_bytes", 0, n - 1)
                if supplied != count:
                    raise ValueError("fixed_literal_bytes does not match format_string UTF-8 byte count")
            p["fixed_literal_bytes"] = count
            p.pop("format_string", None)
    if "fixed_literal_bytes" in p:
        # Literal bytes exclude NUL. One byte must always remain for it.
        _integer(p["fixed_literal_bytes"], "fixed_literal_bytes", 0, n - 1)
    for key in p:
        if key.endswith("_arg"):
            _integer(p[key], key, 0, 3)
    args = [v for k, v in p.items() if k.endswith("_arg")]
    if len(set(args)) != len(args):
        raise ValueError("overlapping argument indices")
    if "max_scan" in p:
        _integer(p["max_scan"], "max_scan")
        for key in ("eq_byte", "delim_byte"):
            _integer(p[key], key, 1, 255)
        if type(p["skip_to_eq"]) is not bool or p["eq_byte"] == p["delim_byte"]:
            raise ValueError("invalid token layout")
    return p


def count_sprintf_fixed_literal_bytes(format_string: str) -> int:
    """Count fixed UTF-8 bytes around exactly one bare ``%s`` substitution."""
    if type(format_string) is not str:
        raise ValueError("format_string must be a string")
    if "\x00" in format_string:
        raise ValueError("format_string must not contain NUL")
    try:
        raw = format_string.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise ValueError("format_string must contain valid UTF-8 text") from exc
    count = substitutions = 0
    index = 0
    while index < len(raw):
        if raw[index] != ord("%"):
            count += 1
            index += 1
            continue
        if index + 1 < len(raw) and raw[index + 1] == ord("%"):
            count += 1
            index += 2
        elif index + 1 < len(raw) and raw[index + 1] == ord("s"):
            substitutions += 1
            index += 2
        else:
            raise ValueError("format_string permits only %% and one bare %s specifier")
    if substitutions != 1:
        raise ValueError("format_string must contain exactly one bare %s substitution")
    return count


def _bof_source(name, p):
    n = p["n_obj"]
    body = f'const unsigned char *s = (const unsigned char *)a{p["src_arg"]};\n'
    if "dst_arg" in p:
        body += f'unsigned char *d = (unsigned char *)a{p["dst_arg"]};\n'
    if name == "bof_memcpy_guard":
        return body + f'return !d || !s || (unsigned)a{p["len_arg"]} > {n}u;'
    if name == "bof_bounded_copy_leaf":
        return body + f"""
    if (!d || !s) return d;
    unsigned i = 0;
    while (i < {n - 1}u && s[i]) {{ d[i] = s[i]; ++i; }}
    d[i] = 0;
    return d;"""
    body += "if (!s) return 1;\n"
    if "dst_arg" in p:
        body += "if (!d) return 1;\n"
    if name == "bof_sscanf_delim_guard":
        scan = p["max_scan"]
        body += "unsigned k = 0;\n"
        if p["skip_to_eq"]:
            body += f"""
    while (k < {scan}u && s[k] && s[k] != {p['eq_byte']}) ++k;
    if (k == {scan}u || !s[k]) return 1;
    ++k;"""
        return body + f"""
    unsigned start = k;
    while (k < {scan}u && k - start < {n}u) {{
        if (!s[k] || s[k] == {p['delim_byte']}) return 0;
        ++k;
    }}
    return 1;"""
    # Scan exactly max_src_len + 1 bytes, including the possible terminator.
    available = n - p.get("fixed_literal_bytes", 0)
    body += f"unsigned left = {available}u;\n"
    if name == "bof_strcat_guard":
        body += "while (left && *d++) --left;\n"
    return body + """
    while (left) { if (!*s++) return 0; --left; }
    return 1;"""


def _packed_bytes(data: bytes) -> str:
    """Use immediate word stores, avoiding compiler-generated constant pools."""
    words = [data[i:i+4].ljust(4, b"\0") for i in range(0, len(data), 4)]
    def stores(order):
        return "\n".join(f"    words[{i}] = 0x{int.from_bytes(w, order):08x}u;"
                         for i, w in enumerate(words))
    return f"""
    unsigned words[{len(words)}];
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
{stores('big')}
#else
{stores('little')}
#endif
    const unsigned char *fixed = (const unsigned char *)words;
"""


# These are shell-safe lexical overapproximations, not network address parsers.
_DIGIT = "(unsigned)(c - 48) < 10u"
_ALPHA = "(unsigned)((c | 32) - 97) < 26u"
_HEX = "(unsigned)((c | 32) - 97) < 6u"
_LEXICAL = {
    "ipv4": (False, "."), "ipv6": (_HEX, ":."), "mac": (_HEX, ":-"),
    "port": (False, ""), "uint": (False, ""), "host_target": (_ALPHA, ".-_:"),
    "domain": (_ALPHA, ".-"), "iface": (_ALPHA, "._:-"),
    "safe_path": (_ALPHA, "._-/"), "timezone": (_ALPHA, "._-+/"),
}


def _allowlist(p, size):
    grammar = p["grammar"]
    if grammar == "enum":
        length = sum(len(v) + 1 for v in p["enum_values"])
        return f"""
    unsigned j = {size};
    while (j < {size + length}u) {{
        unsigned i = 0;
        while (fixed[j] && i < len && fixed[j] == operand[i]) {{ ++j; ++i; }}
        if (!fixed[j] && i == len) return 0;
        while (fixed[j]) ++j;
        ++j;
    }}
    return 1;"""
    alpha, punctuation = _LEXICAL[grammar]
    tests = [_DIGIT] + ([alpha] if alpha else []) + [f"c == {ord(c)}" for c in punctuation]
    return f"""
    for (unsigned i = 0; i < len; ++i) {{
        unsigned c = operand[i];
        if (!({' || '.join(tests)})) return 1;
    }}
    return 0;"""


def _command_source(name, p):
    prefix, suffix = p["prefix"], p["suffix"]
    plen, slen = len(prefix), len(suffix)
    size = plen + slen
    limit = p["max_operand_len"]
    data = prefix + suffix + "".join(v + "\0" for v in p.get("enum_values") or ())
    scan = min(p.get("buffer_capacity_bytes", 0xffffffff), size + limit + 1)
    # A NUL at index scan lies outside the authorized read range.
    body = _packed_bytes(data.encode("ascii")) + f"""
    unsigned char *s = (unsigned char *)a{p['arg_idx']};
    if (!s) return 1;
    unsigned total = 0;
    while (total < {scan}u && s[total]) ++total;
    if (total == {scan}u || total < {size}u) return 1;
    for (unsigned i = 0; i < {plen}u; ++i)
        if (s[i] != fixed[i]) return 1;
    unsigned len = total - {size}u;
    unsigned char *operand = s + {plen};
"""
    if slen:
        body += f"""
    for (unsigned i = 0; i < {slen}u; ++i)
        if (operand[len + i] != fixed[{plen} + i]) return 1;
"""
    if name == _TIER1:
        body += f"    if (!len) return {0 if p['allow_empty'] else 1};\n"
    if p["forbid_leading_dash"]:
        body += "    if (len && *operand == 45) return 1;\n"
    if name == _TIER1:
        return body + _allowlist(p, size)
    wrap = p["quoting_context"] == "unquoted"
    quote = "*out++ = 39;" if wrap else ""
    # Snapshot the operand before modifying anything. The original suffix
    # has already been matched and can be restored from fixed after expansion.
    return body + f"""
    unsigned char scratch[{limit}];
    unsigned needed = total + {3 if wrap else 1}u;
    for (unsigned i = 0; i < len; ++i) {{
        scratch[i] = operand[i];
        if (scratch[i] == 39) needed += 3;
    }}
    if (needed > {p['buffer_capacity_bytes']}u) return 1;
    unsigned char *out = operand;
    {quote}
    for (unsigned i = 0; i < len; ++i) {{
        unsigned char c = scratch[i];
        if (c == 39) {{ *out++ = 39; *out++ = 92; *out++ = 39; }}
        *out++ = c;
    }}
    {quote}
    for (unsigned i = 0; i < {slen}u; ++i) *out++ = fixed[{plen} + i];
    *out = 0;
    return 0;"""


def emit_managed_primitive(primitive_id: str, params: Mapping) -> EmittedPrimitive:
    """Generate a freestanding entry using four native word argument registers."""
    p = normalize_primitive_params(primitive_id, params)
    leaf = primitive_id == "bof_bounded_copy_leaf"
    result = "unsigned char *" if leaf else "int"
    args = ", ".join(f"unsigned long a{i}" for i in range(4))
    body = (_bof_source if primitive_id in _BOF else _command_source)(primitive_id, p)
    source = f"{result} repair_entry({args}) {{\n    {body}\n}}\n"
    return EmittedPrimitive(primitive_id, MappingProxyType(p), "leaf" if leaf else "wrapper", source)


def compile_and_verify_primitive(primitive: EmittedPrimitive, *, architecture: str,
                                 workdir: Path, original_target: int | None = None,
                                 max_code_bytes: int = MAX_CODE_BYTES) -> dict:
    """Validate standalone entry size or the full trampoline when a target is supplied.

    Without a target the result is a preflight of repair_entry only. Placement
    always revalidates the real wrapper and its relocations in the implant stage.
    """
    _integer(max_code_bytes, "max_code_bytes", 1, MAX_CODE_BYTES)
    backend = architecture_backend(architecture)
    canonical = emit_managed_primitive(primitive.primitive_id, primitive.params)
    if canonical != primitive:
        raise ValueError("primitive differs from controller emission")
    mode, source = "leaf", canonical.source
    if canonical.mode == "wrapper" and original_target is not None:
        _integer(original_target, "original_target", 1, 0xffffffff)
        if original_target % 4:
            raise ValueError("unaligned original target")
        source = backend.wrapper_source(source, original_target=original_target)
        mode = "wrapper"
    path = backend.compile_repair(source, Path(workdir))
    report = backend.validate_repair_object(path, mode=mode, original_target=original_target,
                                            max_code_bytes=max_code_bytes)
    if canonical.primitive_id == _TIER2 and report.get("trampoline_offset", report["size"]) > 1900:
        raise RepairError("repair_invalid", "quote entry exceeds trampoline budget")
    return {**report, "primitive_id": canonical.primitive_id, "object_path": str(path)}
