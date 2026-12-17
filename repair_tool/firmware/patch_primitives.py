"""Architecture-neutral declarative patch primitive compiler.

Converts structured repair intent specs (bounds guards, charset guards,
bounded copies, auth gates, constant returns) into bounded freestanding C
``repair_entry`` sources plus matching audit contracts.
"""
from __future__ import annotations

from ..errors import RepairError

PATCH_PRIMITIVE_KINDS = frozenset({
    "bounds_guard",
    "charset_guard",
    "bounded_copy",
    "auth_gate",
    "const_return",
})


def _c_char_escape(ch: str) -> str:
    if ch == "\\":
        return "\\\\"
    if ch == "'":
        return "\\'"
    if ch == "\n":
        return "\\n"
    if ch == "\r":
        return "\\r"
    if ch == "\t":
        return "\\t"
    return ch


def validate_patch_primitive(spec: object) -> dict:
    """Validate and normalize a declarative patch primitive dictionary."""
    if not isinstance(spec, dict):
        raise RepairError("model_output_invalid", "primitive must be an object")
    kind = spec.get("kind")
    if kind not in PATCH_PRIMITIVE_KINDS:
        raise RepairError(
            "model_output_invalid",
            f"Unsupported primitive kind: {kind!r}; expected one of {sorted(PATCH_PRIMITIVE_KINDS)}",
        )
    out: dict = {"kind": kind}
    if kind in {"bounds_guard", "charset_guard", "bounded_copy", "auth_gate"}:
        arg_idx = spec.get("arg_index", 1)
        if type(arg_idx) is not int or not 0 <= arg_idx <= 5:
            raise RepairError("model_output_invalid", "primitive.arg_index must be 0..5")
        out["arg_index"] = arg_idx
    if kind in {"bounds_guard", "bounded_copy"}:
        max_len = spec.get("max_len")
        if type(max_len) is not int or not 1 <= max_len <= 65536:
            raise RepairError("model_output_invalid", "primitive.max_len must be 1..65536")
        out["max_len"] = max_len
    if kind == "charset_guard":
        blocked = spec.get("blocked_chars", ";|`$><&\n\r'\"\\")
        if not isinstance(blocked, str) or not 1 <= len(blocked) <= 64:
            raise RepairError("model_output_invalid", "primitive.blocked_chars must be 1..64 chars")
        out["blocked_chars"] = blocked
    if kind == "const_return":
        out["allow"] = bool(spec.get("allow", False))
    out["null_action"] = spec.get("null_action", "skip")
    if out["null_action"] not in {"skip", "allow"}:
        raise RepairError("model_output_invalid", "primitive.null_action must be 'skip' or 'allow'")
    return out


def compile_patch_primitive(spec: dict) -> dict:
    """Compile a validated primitive spec into freestanding C source and contract."""
    norm = validate_patch_primitive(spec)
    kind = norm["kind"]
    sig = "int repair_entry(unsigned long a0, unsigned long a1, unsigned long a2, unsigned long a3, unsigned long a4, unsigned long a5)"
    null_ret = "1" if norm["null_action"] == "skip" else "0"

    if kind == "const_return":
        ret = "0" if norm["allow"] else "1"
        source = f"{sig} {{\n  (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;\n  return {ret};\n}}\n"
        return {
            "source": source,
            "contract": {
                "abi": "6-arg freestanding wrapper entry (0=call original, nonzero=skip)",
                "bounds": "no memory reads or writes",
                "preserve": "returns deterministic gate verdict without modifying caller buffers",
                "invalid": "skips original call when gate denies execution",
            },
        }

    arg_expr = f"((const char *)a{norm['arg_index']})"
    if kind == "bounds_guard":
        max_len = norm["max_len"]
        source = (
            f"{sig} {{\n"
            f"  const char *s = {arg_expr};\n"
            "  unsigned int n = 0;\n"
            "  (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;\n"
            f"  if (!s) return {null_ret};\n"
            f"  while (n < {max_len}) {{ if (s[n] == 0) return 0; n++; }}\n"
            "  return 1;\n"
            "}\n"
        )
        return {
            "source": source,
            "contract": {
                "abi": f"wrapper gate inspecting arg {norm['arg_index']} before original call",
                "bounds": f"read-only bounded scan up to {max_len} bytes; no writes",
                "preserve": f"strings shorter than {max_len} bytes execute original call",
                "invalid": f"strings >= {max_len} bytes return nonzero to skip overflow sink",
            },
        }

    if kind == "bounded_copy":
        max_len = norm["max_len"]
        source = (
            f"{sig} {{\n"
            "  char *dst = (char *)a0;\n"
            f"  const char *src = {arg_expr};\n"
            "  unsigned int n = 0;\n"
            "  (void)a1;(void)a2;(void)a3;(void)a4;(void)a5;\n"
            "  if (!dst || !src) return 1;\n"
            f"  while (n + 1 < {max_len} && src[n]) {{ dst[n] = src[n]; n++; }}\n"
            "  dst[n] = 0;\n"
            "  return 1;\n"
            "}\n"
        )
        return {
            "source": source,
            "contract": {
                "abi": f"bounded copy replacement into a0 (dst) up to {max_len} bytes",
                "bounds": f"writes at most {max_len} bytes including NUL terminator into dst",
                "preserve": f"copies normal inputs < {max_len} bytes verbatim and skips unbounded copy",
                "invalid": f"truncates oversized inputs safely with NUL termination",
            },
        }

    if kind == "charset_guard":
        conds = " || ".join(f"c == '{_c_char_escape(ch)}'" for ch in norm["blocked_chars"])
        source = (
            f"{sig} {{\n"
            f"  const char *s = {arg_expr};\n"
            "  unsigned int n = 0;\n"
            "  (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;\n"
            f"  if (!s) return {null_ret};\n"
            "  while (n < 4096) {\n"
            "    char c = s[n];\n"
            "    if (c == 0) return 0;\n"
            f"    if ({conds}) return 1;\n"
            "    n++;\n"
            "  }\n"
            "  return 1;\n"
            "}\n"
        )
        return {
            "source": source,
            "contract": {
                "abi": f"read-only charset guard inspecting arg {norm['arg_index']}",
                "bounds": "read-only scan up to 4096 bytes; no writes",
                "preserve": "clean inputs free of dangerous metacharacters proceed to original call",
                "invalid": "inputs containing dangerous metacharacters return nonzero to skip call",
            },
        }

    # kind == "auth_gate": reject empty/missing session or credential pointer
    source = (
        f"{sig} {{\n"
        f"  const char *s = {arg_expr};\n"
        "  (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;\n"
        "  if (!s || s[0] == 0) return 1;\n"
        "  return 0;\n"
        "}\n"
    )
    return {
        "source": source,
        "contract": {
            "abi": f"auth gate inspecting credential/session token arg {norm['arg_index']}",
            "bounds": "reads at most first byte of auth/session string",
            "preserve": "authenticated non-empty token passes to original handler",
            "invalid": "missing or empty auth token is denied before protected handler runs",
        },
    }
