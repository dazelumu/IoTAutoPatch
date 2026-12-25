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
    "allowlist_charset_guard",
    "bounded_copy",
    "bounded_append",
    "formatted_bounds_guard",
    "auth_gate",
    "const_return",
    "path_traversal_guard",
})


def _emit_token_match_checks(tokens: list[str], max_scan: int) -> str:
    """Render C sliding-window byte comparisons for ASCII tokens without string literals."""
    lines: list[str] = []
    for tok in tokens:
        tbytes = tok.encode("ascii")
        nlen = len(tbytes)
        cond = " && ".join(f"s[i + {idx}] == 0x{b:02x}" for idx, b in enumerate(tbytes))
        lines.append(
            f"  for (unsigned int i = 0; i + {nlen} <= {max_scan}; i++) {{\n"
            f"    if (s[i] == 0) break;\n"
            f"    if ({cond}) return 1;\n"
            f"  }}"
        )
    return "\n".join(lines)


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
    if kind in {
        "bounds_guard", "charset_guard", "allowlist_charset_guard",
        "bounded_copy", "bounded_append", "auth_gate", "path_traversal_guard",
    }:
        arg_idx = spec.get("arg_index", 0 if kind == "path_traversal_guard" else 1)
        if type(arg_idx) is not int or not 0 <= arg_idx <= 5:
            raise RepairError("model_output_invalid", "primitive.arg_index must be 0..5")
        out["arg_index"] = arg_idx
    if kind in {"bounds_guard", "bounded_copy", "bounded_append", "formatted_bounds_guard"}:
        max_len = spec.get("max_len")
        min_len = 2 if kind in {"bounded_append", "formatted_bounds_guard"} else 1
        if type(max_len) is not int or not min_len <= max_len <= 65536:
            raise RepairError("model_output_invalid", f"primitive.max_len must be {min_len}..65536")
        out["max_len"] = max_len
    if kind == "formatted_bounds_guard":
        prefix_bytes = spec.get("prefix_bytes", 0)
        if type(prefix_bytes) is not int or not 0 <= prefix_bytes <= 4096:
            raise RepairError("model_output_invalid", "primitive.prefix_bytes must be 0..4096")
        out["prefix_bytes"] = prefix_bytes
        raw_indices = spec.get("arg_indices", [2])
        if (not isinstance(raw_indices, list) or not 1 <= len(raw_indices) <= 4
                or any(type(idx) is not int or not 0 <= idx <= 5 for idx in raw_indices)):
            raise RepairError("model_output_invalid", "primitive.arg_indices must be 1..4 ints in 0..5")
        out["arg_indices"] = list(raw_indices)
    if kind == "allowlist_charset_guard":
        max_len = spec.get("max_len", 256)
        if type(max_len) is not int or not 1 <= max_len <= 4096:
            raise RepairError("model_output_invalid", "primitive.max_len must be 1..4096")
        out["max_len"] = max_len
        allowed_chars = spec.get(
            "allowed_chars",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-",
        )
        if (not isinstance(allowed_chars, str) or not 1 <= len(allowed_chars) <= 96
                or not allowed_chars.isascii()):
            raise RepairError("model_output_invalid", "primitive.allowed_chars must be 1..96 ASCII chars")
        out["allowed_chars"] = allowed_chars
    if kind == "charset_guard":
        blocked = spec.get("blocked_chars", ";|`$><&\n\r'\"\\")
        if not isinstance(blocked, str) or not 1 <= len(blocked) <= 64:
            raise RepairError("model_output_invalid", "primitive.blocked_chars must be 1..64 chars")
        out["blocked_chars"] = blocked
    if kind in {"auth_gate", "path_traversal_guard"}:
        max_scan = spec.get("max_scan", 1024)
        if type(max_scan) is not int or not 16 <= max_scan <= 4096:
            raise RepairError("model_output_invalid", "primitive.max_scan must be 16..4096")
        out["max_scan"] = max_scan
    if kind == "auth_gate":
        raw_tokens = spec.get("forbidden_tokens")
        if raw_tokens is not None:
            if (not isinstance(raw_tokens, list) or not 1 <= len(raw_tokens) <= 4
                    or any(not isinstance(t, str) or not 1 <= len(t) <= 48 or not t.isascii() for t in raw_tokens)):
                raise RepairError("model_output_invalid", "primitive.forbidden_tokens must be 1..4 ASCII strings (1..48 chars)")
            out["forbidden_tokens"] = list(raw_tokens)
            out["require_nonempty"] = bool(spec.get("require_nonempty", False))
        else:
            out["require_nonempty"] = bool(spec.get("require_nonempty", True))
    if kind == "path_traversal_guard":
        out["allow_leading_slash"] = bool(spec.get("allow_leading_slash", True))
        req_prefix = spec.get("required_prefix")
        if req_prefix is not None:
            if not isinstance(req_prefix, str) or not 1 <= len(req_prefix) <= 64 or not req_prefix.isascii():
                raise RepairError("model_output_invalid", "primitive.required_prefix must be 1..64 ASCII chars")
            out["required_prefix"] = req_prefix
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

    arg_expr = f"((const char *)a{norm['arg_index']})" if "arg_index" in norm else "((const char *)a0)"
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

    if kind == "bounded_append":
        max_len = norm["max_len"]
        source = (
            f"{sig} {{\n"
            "  char *dst = (char *)a0;\n"
            f"  const char *src = {arg_expr};\n"
            "  unsigned int used = 0, n = 0;\n"
            "  (void)a1;(void)a2;(void)a3;(void)a4;(void)a5;\n"
            "  if (!dst || !src) return 1;\n"
            f"  while (used < {max_len} && dst[used]) {{ used++; }}\n"
            f"  while (used + 1 < {max_len} && src[n]) {{ dst[used++] = src[n++]; }}\n"
            f"  if (used < {max_len}) dst[used] = 0;\n"
            "  return 1;\n"
            "}\n"
        )
        return {
            "source": source,
            "contract": {
                "abi": f"Checked-C bounded append into a0 (dst) from arg {norm['arg_index']} within {max_len} bytes",
                "bounds": f"preserves existing dst prefix and caps total length <= {max_len} including NUL",
                "preserve": "appends normal strings verbatim when remaining capacity suffices",
                "invalid": "truncates oversized appends safely without overwriting past destination end",
            },
        }

    if kind == "formatted_bounds_guard":
        max_len = norm["max_len"]
        prefix_bytes = norm["prefix_bytes"]
        indices = norm["arg_indices"]
        loops = []
        for idx in indices:
            loops.append(
                f"  {{ const char *s = (const char *)a{idx}; if (s) {{\n"
                f"      unsigned int k = 0; while (total + k < {max_len} && s[k]) k++;\n"
                f"      total += k; if (total >= {max_len}) return 1;\n"
                "  } }\n"
            )
        source = (
            f"{sig} {{\n"
            f"  unsigned int total = {prefix_bytes}U;\n"
            "  (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;\n"
            f"  if (total + 1U > {max_len}U) return 1;\n"
            + "".join(loops)
            + f"  if (total + 1U > {max_len}U) return 1;\n"
            "  return 0;\n"
            "}\n"
        )
        return {
            "source": source,
            "contract": {
                "abi": f"formatted bounds gate over args {indices} with {prefix_bytes}B static prefix",
                "bounds": f"verifies prefix + sum(len(arg_i)) + 1 <= {max_len} bytes",
                "preserve": "safe formatted outputs execute the original sink unmodified",
                "invalid": f"inputs expanding past {max_len} bytes return nonzero to skip overflow",
            },
        }

    if kind == "allowlist_charset_guard":
        max_len = norm["max_len"]
        allowed_chars = norm["allowed_chars"]
        conds = " || ".join(f"c == '{_c_char_escape(ch)}'" for ch in allowed_chars)
        source = (
            f"{sig} {{\n"
            f"  const char *s = {arg_expr};\n"
            "  unsigned int n = 0;\n"
            "  (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;\n"
            f"  if (!s) return {null_ret};\n"
            f"  while (n < {max_len}) {{\n"
            "    char c = s[n];\n"
            "    if (c == 0) return 0;\n"
            f"    if (!({conds})) return 1;\n"
            "    n++;\n"
            "  }\n"
            "  return 1;\n"
            "}\n"
        )
        return {
            "source": source,
            "contract": {
                "abi": f"allowlist charset guard inspecting arg {norm['arg_index']} up to {max_len} bytes",
                "bounds": f"read-only bounded scan up to {max_len} bytes; no writes",
                "preserve": "inputs composed exclusively of allowlisted characters pass",
                "invalid": "disallowed bytes or oversized inputs return nonzero to skip sink",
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

    if kind == "path_traversal_guard":
        max_scan = norm["max_scan"]
        prefix_checks = ""
        if "required_prefix" in norm:
            pbytes = norm["required_prefix"].encode("ascii")
            conds = " || ".join(f"(unsigned char)s[{idx}] != 0x{b:02x}" for idx, b in enumerate(pbytes))
            prefix_checks = (
                f"  for (unsigned int p = 0; p < {len(pbytes)}; p++) {{ if (s[p] == 0) return 1; }}\n"
                f"  if ({conds}) return 1;\n"
            )
        leading_check = (
            "  if ((unsigned char)s[0] == 0x2f || (unsigned char)s[0] == 0x5c) return 1;\n"
            if not norm["allow_leading_slash"] else ""
        )
        source = (
            f"{sig} {{\n"
            f"  const unsigned char *s = (const unsigned char *)a{norm['arg_index']};\n"
            "  unsigned int n = 0;\n"
            "  (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;\n"
            f"  if (!s) return {null_ret};\n"
            f"{leading_check}"
            f"{prefix_checks}"
            f"  while (n < {max_scan}) {{\n"
            "    unsigned char c = s[n];\n"
            "    if (c == 0) return 0;\n"
            "    if (c == 0x2e && s[n + 1] == 0x2e) {\n"
            "      unsigned char prev = (n == 0) ? 0x2f : s[n - 1];\n"
            "      unsigned char next = s[n + 2];\n"
            "      if ((prev == 0x2f || prev == 0x5c) && (next == 0 || next == 0x2f || next == 0x5c || next == 0x3f || next == 0x23)) return 1;\n"
            "    }\n"
            "    if (c == 0x25) {\n"
            "      unsigned char h1 = s[n + 1], h2 = s[n + 2];\n"
            "      if (h1 == 0x30 && h2 == 0x30) return 1;\n"
            "      if (h1 == 0x32 && (h2 == 0x65 || h2 == 0x45 || h2 == 0x66 || h2 == 0x46)) return 1;\n"
            "      if (h1 == 0x35 && (h2 == 0x63 || h2 == 0x43)) return 1;\n"
            "    }\n"
            "    n++;\n"
            "  }\n"
            "  return 1;\n"
            "}\n"
        )
        return {
            "source": source,
            "contract": {
                "abi": f"read-only path-traversal guard inspecting arg {norm['arg_index']} before original call",
                "bounds": f"read-only scan up to {max_scan} bytes; no writes",
                "preserve": "clean normalized paths free of '..' or encoded traversal segments proceed to original call",
                "invalid": "path traversal segments ('..', %2e, %2f, %5c, %00) return nonzero to block sink",
            },
        }

    # kind == "auth_gate": reject missing/empty token and/or forbidden backdoor tokens
    forbidden_tokens = norm.get("forbidden_tokens") or []
    require_nonempty = norm.get("require_nonempty", True)
    max_scan = norm.get("max_scan", 1024)
    nonempty_check = "  if (!s || s[0] == 0) return 1;\n" if require_nonempty else f"  if (!s) return {null_ret};\n"
    token_checks = _emit_token_match_checks(forbidden_tokens, max_scan) if forbidden_tokens else ""
    source = (
        f"{sig} {{\n"
        f"  const unsigned char *s = (const unsigned char *)a{norm['arg_index']};\n"
        "  (void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;\n"
        f"{nonempty_check}"
        f"{token_checks}\n"
        "  return 0;\n"
        "}\n"
    )
    return {
        "source": source,
        "contract": {
            "abi": f"auth gate inspecting credential/session/header token arg {norm['arg_index']}",
            "bounds": f"read-only scan up to {max_scan} bytes; no writes",
            "preserve": "authorized requests without forbidden backdoor tokens pass to original handler",
            "invalid": "missing/empty token or forbidden backdoor/unauthorized token returns nonzero to deny access",
        },
    }
