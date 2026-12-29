"""Compare script diagnostics across an original artifact and a proposed edit."""
from __future__ import annotations

import difflib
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


def _argument_items(call: Node) -> Iterator[tuple[bytes | None, Node]]:
    args = call.child_by_field_name("arguments")
    if args:
        for arg in args.named_children:
            if arg.type == "argument":
                name = arg.child_by_field_name("name")
                value = next((c for c in reversed(arg.named_children) if c.type != "comment"), None)
                if value:
                    yield name.text if name else None, _unwrap(value)


def _arguments(call: Node) -> list[Node]:
    return [value for _, value in _argument_items(call)]


def _preg_arguments(call: Node) -> tuple[Node | None, Node | None]:
    named = {}
    positional = []
    for name, value in _argument_items(call):
        if name:
            named[name] = value
        else:
            positional.append(value)
    return (named.get(b"pattern", positional[0] if positional else None),
            named.get(b"subject", positional[1] if len(positional) > 1 else None))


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


def _finding_span(node: Node) -> tuple[int, int]:
    """Cover an edited control condition when a finding participates in it."""
    current = node.parent
    span = node
    while current and current.type not in _SCOPES:
        if current.type == "binary_expression" and span == node:
            span = current
        if current.type in _CONDITION_PARENTS:
            condition = current.child_by_field_name("condition")
            if condition and condition.start_byte <= node.start_byte < condition.end_byte:
                return condition.start_byte, condition.end_byte
        current = current.parent
    return span.start_byte, span.end_byte


def _conjunction(node: Node) -> bool:
    op = node.child_by_field_name("operator")
    return node.type == "binary_expression" and op is not None and op.text.lower() in (b"&&", b"and")


def _positive_guards(condition: Node) -> set[bytes]:
    """A true conjunction establishes both operands. Negations and alternatives establish neither."""
    pending = [condition]
    values = set()
    while pending:
        node = _unwrap(pending.pop())
        if _conjunction(node):
            pending.extend(node.named_children)
        elif node.type == "function_call_expression":
            fn = node.child_by_field_name("function")
            if fn and fn.text.lower().removeprefix(b"\\") == b"is_string":
                args = _arguments(node)
                if len(args) == 1 and (value := _request_value(args[0])):
                    values.add(value)
    return values


def _php_findings(parser: Parser, text: str) -> tuple[list[tuple[str, int, int]], list[tuple[str, int, int]]]:
    root = parser.parse(text.encode(errors="surrogateescape")).root_node
    violations: list[tuple[str, int, int]] = []
    warnings: list[tuple[str, int, int]] = []
    # Propagate a proven type only into the branch where it holds.
    pending: list[tuple[Node, set[bytes]]] = [(root, set())]
    while pending:
        node, guarded = pending.pop()
        if node.type in _SCOPES:
            guarded = set()
        branch = condition = None
        if _conjunction(node):
            branch = node.child_by_field_name("right")
            condition = node.child_by_field_name("left")
        elif node.type in {"if_statement", "else_if_clause", "while_statement", "conditional_expression"}:
            branch = node.child_by_field_name("body")
            condition = node.child_by_field_name("condition")
        for child in reversed(node.named_children):
            guards = guarded | _positive_guards(condition) if child == branch and condition else guarded
            pending.append((child, guards))
        if node.type != "function_call_expression":
            continue
        fn = node.child_by_field_name("function")
        if not fn or fn.type not in {"name", "qualified_name"}:
            continue
        name = fn.text.lower().removeprefix(b"\\")
        if name in (b"ereg", b"eregi"):
            start, end = _finding_span(node)
            violations.append((f"{name.decode()} is binary-unsafe. Use is_string and preg_match.", start, end))
        elif name in (b"in_array", b"array_search"):
            args = _arguments(node)
            if len(args) < 3 or args[2].type != "boolean" or args[2].text.lower() != b"true":
                start, end = _finding_span(node)
                violations.append((f"{name.decode()} requires literal true as the third argument for strict comparison",
                                   start, end))
            if name == b"array_search" and (problem := _loose_search(node)):
                start, end = _finding_span(node)
                violations.append((f"{problem} loses index 0. Use === false or !== false.",
                                   start, end))
        elif name in _STRING_CALLS and name != b"preg_match":
            if any((value := _request_value(arg)) and value not in guarded for arg in _arguments(node)):
                start, end = _finding_span(node)
                warnings.append((f"Guard request input with is_string before calling {name.decode()}", start, end))
        elif name == b"preg_match":
            pattern, subject = _preg_arguments(node)
            if subject and (value := _request_value(subject)) and value not in guarded:
                start, end = _finding_span(node)
                warnings.append(("Guard request input with is_string before calling preg_match", start, end))
            if pattern:
                decoded = _php_string_literal(pattern)
                if decoded is None:
                    start, end = _finding_span(node)
                    warnings.append(("Dynamic preg_match pattern requires trailing-newline review", start, end))
                else:
                    pcre_problem = _pcre_trailing_newline_problem(decoded)
                    if pcre_problem:
                        start, end = _finding_span(node)
                        violations.append((pcre_problem, start, end))
    violations.sort(key=lambda item: item[1])
    warnings.sort(key=lambda item: item[1])
    return violations, warnings


def _matching_source_spans(old: bytes, new: bytes) -> list[tuple[int, int, int]]:
    """Map unchanged candidate byte ranges to baseline starts, refining edited lines by token."""
    spans: list[tuple[int, int, int]] = []

    def add_span(start: int, end: int, base: int) -> None:
        # A multiline node can cross from an equal line into an unchanged part
        # of a replaced line. Never bridge an insertion or deletion in either file.
        if spans:
            left, right, original = spans[-1]
            if right == start and original + (right - left) == base:
                spans[-1] = left, end, original
                return
        spans.append((start, end, base))

    old_lines, new_lines = old.splitlines(keepends=True), new.splitlines(keepends=True)
    old_base = new_base = 0
    token = re.compile(rb"[\w$\x80-\xff]+|\s+|.", re.S)
    for tag, i, j, k, l in difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False).get_opcodes():
        before, after = b"".join(old_lines[i:j]), b"".join(new_lines[k:l])
        if tag == "equal":
            add_span(new_base, new_base + len(after), old_base)
        elif tag == "replace":
            a, b = list(token.finditer(before)), list(token.finditer(after))
            # A trailing newline should not pull ");" onto an appended sibling call.
            matcher = difflib.SequenceMatcher(bytes.isspace, [x[0] for x in a], [x[0] for x in b], autojunk=False)
            for x, y, size in matcher.get_matching_blocks():
                if size:
                    add_span(new_base + b[y].start(), new_base + b[y + size - 1].end(), old_base + a[x].start())
        old_base += len(before)
        new_base += len(after)
    return spans


def _php_string_literal(node: Node) -> str | None:
    """Decode static PHP single- and double-quoted string literals."""
    node = _unwrap(node)
    if node.type not in ("string", "encapsed_string"):
        return None
    if node.type == "encapsed_string" and any(
            child.type not in {"string_content", "escape_sequence"} for child in node.named_children):
        return None
    raw = node.text
    if len(raw) < 2 or raw[:1] not in (b"'", b'"') or raw[-1:] != raw[:1]:
        return None
    quote = raw[:1]
    body = raw[1:-1].decode("utf-8", "surrogateescape")
    result: list[str] = []
    index = 0
    if quote == b"'":
        while index < len(body):
            if body[index] == "\\" and index + 1 < len(body) and body[index + 1] in ("\\", "'"):
                result.append(body[index + 1])
                index += 2
            else:
                result.append(body[index])
                index += 1
        return "".join(result)
    simple = {"n": "\n", "r": "\r", "t": "\t", "v": "\v", "e": "\x1b", "f": "\f",
              "\\": "\\", '"': '"', "$": "$"}
    while index < len(body):
        if body[index] != "\\" or index + 1 >= len(body):
            result.append(body[index])
            index += 1
            continue
        marker = body[index + 1]
        if marker in simple:
            result.append(simple[marker])
            index += 2
        elif marker in "xX":
            match = re.match(r"[0-9a-fA-F]{1,2}", body[index + 2:])
            if match:
                result.append(chr(int(match.group(), 16)))
                index += 2 + len(match.group())
            else:
                result.append("\\x")
                index += 2
        elif marker in "01234567":
            match = re.match(r"[0-7]{1,3}", body[index + 1:])
            assert match
            result.append(chr(int(match.group(), 8) & 0xff))
            index += 1 + len(match.group())
        elif marker == "u" and index + 2 < len(body) and body[index + 2] == "{":
            end = body.find("}", index + 3)
            if end < 0 or not re.fullmatch(r"[0-9a-fA-F]+", body[index + 3:end]):
                return None
            try:
                result.append(chr(int(body[index + 3:end], 16)))
            except (ValueError, OverflowError):
                return None
            index = end + 1
        else:
            result.append("\\" + marker)
            index += 2
    return "".join(result)


def _class_end(body: str, index: int) -> int:
    """Skip a PCRE character class, including literal leading ] and POSIX atoms."""
    index += 1
    if body.startswith("^", index):
        index += 1
    if body.startswith("]", index):
        index += 1
    while index < len(body):
        if body[index] == "\\":
            index += 2
            continue
        if body[index] == "]":
            return index + 1
        if body.startswith(("[:", "[.", "[="), index):
            end = body.find(body[index + 1] + "]", index + 2)
            if end >= 0:
                index = end + 2
                continue
        index += 1
    return index


_INLINE_MODIFIERS = re.compile(r"\(\?([imsxUJnr]*)(?:-([imsxUJnr]+))?([:)])")


def _pcre_trailing_newline_problem(pattern: str) -> str:
    if not pattern:
        return "preg_match pattern has no delimiter"
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}
    opener, closer = pattern[0], pairs.get(pattern[0], pattern[0])
    if opener.isalnum() or opener.isspace() or opener == "\\":
        return "preg_match pattern has an invalid delimiter"
    depth, escaped, end = 1, False, -1
    for index in range(1, len(pattern)):
        char = pattern[index]
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif opener != closer and char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                end = index
                break
    if end < 0:
        return "preg_match pattern has an unterminated delimiter"
    body, modifiers = pattern[1:end], pattern[end + 1:]
    if not re.fullmatch(r"[imsxADSUXJunr]*", modifiers):
        return "preg_match pattern has invalid modifiers"
    flags = set(modifiers)
    stack: list[set[str]] = []
    quoted = False
    index = 0
    while index < len(body):
        if quoted:
            if body.startswith(r"\E", index):
                quoted = False
                index += 2
            else:
                index += 1
            continue
        if body.startswith(r"\Q", index):
            quoted = True
            index += 2
            continue
        char = body[index]
        if char == "\\":
            if index + 1 < len(body):
                if body[index + 1] == "Z":
                    return "preg_match uses newline-permissive \\Z; use \\z or a strict end check"
                index += 2
            else:
                index += 1
            continue
        if char == "[":
            index = _class_end(body, index)
            continue
        if body.startswith("(?#", index):
            end_comment = body.find(")", index + 3)
            index = len(body) if end_comment < 0 else end_comment + 1
            continue
        if char == "(":
            match = _INLINE_MODIFIERS.match(body, index)
            if match:
                enabled, disabled, terminator = match.groups()
                if terminator == ":":
                    stack.append(flags)
                flags = (flags | set(enabled)) - set(disabled or "")
                index = match.end()
                continue
            stack.append(flags)
        elif char == ")" and stack:
            flags = stack.pop()
        if "x" in flags and char == "#":
            newline = body.find("\n", index + 1)
            index = len(body) if newline < 0 else newline + 1
            continue
        if char == "$" and ("D" not in flags or "m" in flags):
            return "preg_match uses newline-permissive $ without effective /D; use \\z or /D"
        index += 1
    return ""


def analyze_php_safety(baseline_text: str, candidate_text: str) -> ScriptSafetyResult:
    """Report new or source-edited PHP safety findings in stable source order."""
    try:
        parser = _php_parser()
    except ImportError:
        return ScriptSafetyResult((), ())
    old_errors, old_warnings = _php_findings(parser, baseline_text)
    errors, warnings = _php_findings(parser, candidate_text)
    baseline = baseline_text.encode(errors="surrogateescape")
    candidate = candidate_text.encode(errors="surrogateescape")
    spans = _matching_source_spans(baseline, candidate)

    def report(old: list[tuple[str, int, int]], current: list[tuple[str, int, int]]) -> tuple[str, ...]:
        remaining = Counter(old)
        result = []
        index = 0
        for message, start, end in current:
            while index < len(spans) and spans[index][1] <= start:
                index += 1
            if index < len(spans):
                left, right, base = spans[index]
                original_start, original_end = base + start - left, base + end - left
                key = message, original_start, original_end
                # The line diff can match a closing ");" to a later sibling.
                # Keep the mapped start and verify the entire AST span in that case.
                if (left <= start and remaining[key]
                        and (end <= right or baseline[original_start:original_end] == candidate[start:end])):
                    remaining[key] -= 1
                    continue
            result.append(message)
        return tuple(result)

    return ScriptSafetyResult(report(old_errors, errors), report(old_warnings, warnings))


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
