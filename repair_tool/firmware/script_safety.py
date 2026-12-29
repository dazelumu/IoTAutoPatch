"""Compare script diagnostics across an original artifact and a proposed edit."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from tree_sitter import Language, Node, Parser

from .verification_records import VerificationRecord

_STRING_CALLS = {b"preg_match", b"strcmp", b"strncmp", b"strpos", b"stripos"}
_REQUESTS = {b"$_GET", b"$_POST", b"$_REQUEST", b"$_COOKIE"}
_SCOPES = {"function_definition", "method_declaration", "anonymous_function", "arrow_function"}
_SHELL_WARNINGS = {2086, 2046, 2091, 2039, 3043}


@dataclass(frozen=True, slots=True)
class ScriptSafetyResult(VerificationRecord):
    """New Check 3 violations and non-blocking review suggestions."""

    violations: tuple[str, ...]
    warnings: tuple[str, ...]

    def __post_init__(self) -> None:
        self._strings("violations")
        self._strings("warnings")


def _php_parser() -> Parser:
    import tree_sitter_php

    return Parser(Language(tree_sitter_php.language_php()))


def check_php_ast_syntax(data: bytes) -> tuple[bool, str]:
    """Check tagged PHP, including short tags, without executing the file."""
    parser = _php_parser()
    if b"<?" not in data:
        return False, "Missing PHP opening tag"
    root = parser.parse(data).root_node
    if root.has_error:
        return False, "PHP syntax check failed (tree-sitter-php)"
    return True, ""


def _unwrap(node: Node) -> Node:
    while node.type == "parenthesized_expression":
        child = next((n for n in node.named_children if n.type != "comment"), None)
        if child is None:
            break
        node = child
    return node


def _arguments(call: Node) -> list[Node]:
    args = call.child_by_field_name("arguments")
    values = []
    if args:
        for arg in args.named_children:
            if arg.type == "argument":
                value = next((c for c in reversed(arg.named_children) if c.type != "comment"), None)
                if value:
                    values.append(_unwrap(value))
    return values


_CONDITION_PARENTS = frozenset({
    "if_statement", "else_if_clause", "while_statement", "do_statement", "conditional_expression",
})
_HEREDOC = re.compile(r"<<(-?)\s*(?:'([^']+)'|\"([^\"]+)\"|\\?([A-Za-z0-9_.-]+))")


def _loose_search(call: Node) -> str:
    child = call
    parent = call.parent
    while parent and parent.type == "parenthesized_expression":
        child = parent
        parent = parent.parent
    if parent:
        op = parent.child_by_field_name("operator")
        if parent.type == "binary_expression" and op and op.text in (b"==", b"!="):
            return "Loose array_search comparison"
        if parent.type == "unary_op_expression" and op and op.text == b"!":
            return "Direct !array_search negation"
        if parent.type in _CONDITION_PARENTS and child == parent.child_by_field_name("condition"):
            return "Boolean array_search condition"
    return ""


def _request_value(node: Node) -> bytes | None:
    if node.type != "subscript_expression":
        return None
    base = node
    while base.type == "subscript_expression" and base.named_children:
        base = base.named_children[0]
    return node.text if base.text in _REQUESTS else None


def _php_findings(parser: Parser, text: str) -> tuple[Counter[str], Counter[str]]:
    root = parser.parse(text.encode(errors="surrogateescape")).root_node
    violations: Counter[str] = Counter()
    warnings: Counter[str] = Counter()
    # Visit calls in source order. Nested functions get their own guard set.
    pending: list[tuple[Node, set[bytes]]] = [(root, set())]
    while pending:
        node, guarded = pending.pop()
        if node.type in _SCOPES:
            guarded = set()
        pending.extend((child, guarded) for child in reversed(node.named_children))
        if node.type != "function_call_expression":
            continue
        fn = node.child_by_field_name("function")
        if not fn or fn.type not in {"name", "qualified_name"}:
            continue
        name = fn.text.lower().removeprefix(b"\\")
        if name in (b"ereg", b"eregi"):
            violations[f"{name.decode()} is binary-unsafe. Use is_string and preg_match."] += 1
        elif name in (b"in_array", b"array_search"):
            args = _arguments(node)
            if len(args) < 3 or args[2].type != "boolean" or args[2].text.lower() != b"true":
                violations[f"{name.decode()} requires literal true as the third argument for strict comparison"] += 1
            if name == b"array_search" and (problem := _loose_search(node)):
                violations[f"{problem} loses index 0. Use === false or !== false."] += 1
        elif name == b"is_string":
            args = _arguments(node)
            if args and (value := _request_value(args[0])):
                guarded.add(value)
        elif name in _STRING_CALLS:
            if any((value := _request_value(arg)) and value not in guarded for arg in _arguments(node)):
                warnings[f"Guard request input with is_string before calling {name.decode()}"] += 1
    return violations, warnings


def analyze_php_safety(baseline_text: str, candidate_text: str) -> ScriptSafetyResult:
    """Report increased counts of unsafe PHP call and comparison patterns."""
    try:
        parser = _php_parser()
    except ImportError:
        return ScriptSafetyResult((), ())
    old_errors, old_warnings = _php_findings(parser, baseline_text)
    errors, warnings = _php_findings(parser, candidate_text)
    return ScriptSafetyResult(tuple((errors - old_errors).elements()),
                              tuple((warnings - old_warnings).elements()))


def _shell_tokens(line: str) -> Iterator[str]:
    """Split one shell line preserving quotes and keeping adjacent quoted segments joined."""
    buf: list[str] = []
    in_single = in_double = escaped = False
    for ch in line:
        if escaped:
            buf.append(ch)
            escaped = False
        elif in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
        elif in_double:
            buf.append(ch)
            if ch == '"':
                in_double = False
            elif ch == "\\":
                escaped = True
        elif ch == "#":
            if not buf:
                break
            buf.append(ch)
        elif ch.isspace():
            if buf:
                yield "".join(buf)
                buf.clear()
        elif ch in ";&|()":
            if buf:
                yield "".join(buf)
                buf.clear()
            yield ch
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "\\":
                escaped = True
            buf.append(ch)
    if buf:
        yield "".join(buf)


def _shell_commands(line: str) -> Iterator[list[str]]:
    # Keep quotes so a literal '$file' can be distinguished from an expansion.
    command: list[str] = []
    for word in _shell_tokens(line):
        if word[0] in ";&|()":
            if command:
                yield command
                command = []
        elif not command and (word in {"if", "then", "elif", "else", "while", "until",
                                       "do", "{", "!", "command", "builtin"} or
                              re.match(r"^[a-zA-Z_]\w*=", word)):
            continue
        else:
            command.append(word)
    if command:
        yield command


def _shell_lines(text: str) -> Counter[str]:
    counts: Counter[str] = Counter()
    pending_heredocs: list[tuple[str, bool]] = []
    for raw in text.splitlines():
        if pending_heredocs:
            delim, strip_tabs = pending_heredocs[0]
            candidate = raw.lstrip("\t") if strip_tabs else raw
            if candidate == delim:
                pending_heredocs.pop(0)
            continue
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        counts[stripped] += 1
        for match in _HEREDOC.finditer(stripped):
            strip_tabs = match.group(1) == "-"
            delim = match.group(2) or match.group(3) or match.group(4)
            if delim:
                pending_heredocs.append((delim, strip_tabs))
    return counts


def _unquote_shell_word(word: str) -> str:
    out: list[str] = []
    in_single = in_double = escaped = False
    for ch in word:
        if escaped:
            out.append(ch)
            escaped = False
        elif in_single:
            if ch == "'":
                in_single = False
            else:
                out.append(ch)
        elif in_double:
            if ch == '"':
                in_double = False
            elif ch == "\\":
                escaped = True
            else:
                out.append(ch)
        elif ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "\\":
            escaped = True
        else:
            out.append(ch)
    return "".join(out)


def _has_unquoted_expansion(word: str) -> bool:
    in_single = in_double = escaped = False
    for ch in word:
        if escaped:
            escaped = False
        elif in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == '"':
                in_double = False
            elif ch == "\\":
                escaped = True
            elif ch in ("$", "`"):
                return True
        elif ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "\\":
            escaped = True
        elif ch in ("$", "`"):
            return True
    return False


def _dynamic_commands(lines: Counter[str]) -> Iterator[str]:
    for line in lines.elements():
        for command in _shell_commands(line):
            head = _unquote_shell_word(command[0])
            if head == "eval":
                yield "Dynamic command evaluation with eval"
            elif head in (".", "source") and len(command) > 1:
                if _has_unquoted_expansion(command[1]):
                    yield "Dynamic dot/source inclusion"


def _shellcheck(executable: str, text: str) -> list[tuple[int, str, str, str]]:
    result = subprocess.run([executable, "-s", "sh", "-f", "json", "-"], input=text,
                            text=True, errors="surrogateescape", capture_output=True,
                            timeout=10, check=False)
    if result.returncode not in (0, 1):
        raise ValueError("ShellCheck failed")
    lines = text.splitlines()
    diagnostics = []
    for row in json.loads(result.stdout):
        number = row["line"]
        line = lines[number - 1] if 1 <= number <= len(lines) else ""
        code = int(row["code"])
        # SC1017 describes the line ending itself. Editing a word on an existing
        # CRLF line does not introduce another carriage return.
        normalized = "\r" if code == 1017 else " ".join(line.split())
        diagnostics.append((code, normalized, row["level"], row["message"]))
    return diagnostics


def analyze_shell_safety(
    baseline_text: str, candidate_text: str, *, shellcheck_bin: str | None = None,
) -> ScriptSafetyResult:
    """Check new dynamic shell commands and subtract matching ShellCheck diagnostics."""
    added = _shell_lines(candidate_text) - _shell_lines(baseline_text)
    violations = list(_dynamic_commands(added))
    warnings = []
    executable = shellcheck_bin or shutil.which("shellcheck")
    if executable:
        try:
            before = _shellcheck(executable, baseline_text)
            after = _shellcheck(executable, candidate_text)
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            warnings.append("ShellCheck unavailable or returned invalid diagnostics")
        else:
            existing = Counter((code, line) for code, line, _, _ in before)
            for code, line, level, message in after:
                if existing[code, line]:
                    existing[code, line] -= 1
                elif level == "error":
                    violations.append(f"SC{code}: {message}")
                elif level == "warning" or code in _SHELL_WARNINGS:
                    warnings.append(f"SC{code}: {message}")
    return ScriptSafetyResult(tuple(violations), tuple(warnings))
