"""Recognize local C side-effect patterns independently of the primitive catalog."""
from __future__ import annotations

import re

# Preserve zero character constants while hiding comments and literal contents.
_LITERAL = re.compile(r'''//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*' ''', re.S | re.X)
_ZERO = r"(?:0[xX]0+|0+)[uUlL]*\b"
_STORE = re.compile(
    r"(?:\b(?P<array>\w+)\s*\[[^\];]+\]|\*\s*\(?\s*\w+(?:\s*\+\+)?\s*\)?)"
    rf"\s*=\s*{_ZERO}\s*;")
# Start at a statement boundary so array parameters never qualify. Track
# pointer declarations too, since an inner alias can shadow a scratch buffer.
_SCOPE = re.compile(
    r"[{}]|(?<=[;{}])\s*(?!(?:static|extern|typedef|return)\b)"
    r"(?:(?:auto|register|volatile|const|signed|unsigned|short|long)\s+)*"
    r"[A-Za-z_]\w*\s+(?P<array>[A-Za-z_]\w*)\s*"
    r"\[\s*(?:0[xX][\da-fA-F]+|\d+)[uUlL]*\s*\]\s*(?=[;=])"
    r"|\*\s*(?:(?:const|volatile|restrict)\s+)*(?P<pointer>[A-Za-z_]\w*)\s*(?=[;=,])")
_LOOP = re.compile(r"\b(?:for|while)\s*\(|\bdo\b")
_CAST = re.compile(r"\(\s*(?:(?:signed|unsigned)\s*)?(?:int|long|short|char|size_t|unsigned)\s*\)")
_COMPARE = re.compile(r"\b([A-Za-z_]\w*)\s*(>=|<)\s*(\w+)\b")


def _end_group(text, start):
    opening = text[start]
    closing = {"(": ")", "{": "}"}[opening]
    depth = 0
    for pos in range(start, len(text)):
        if text[pos] == opening:
            depth += 1
        elif text[pos] == closing:
            depth -= 1
            if not depth:
                return pos + 1
    return len(text)


def _local_array_store(text, store):
    """Resolve a direct indexed store in its enclosing block scopes."""
    name = store["array"]
    if not name or text[:store.start()].rstrip().endswith((".", "->", "*")):
        return False
    scopes = []
    for token in _SCOPE.finditer(text, 0, store.start()):
        if token[0] == "{":
            scopes.append(scopes[-1] if scopes else False)
        elif token[0] == "}":
            if scopes:
                scopes.pop()
        elif scopes and name in token.groups():
            scopes[-1] = token["array"] == name
    return bool(scopes and scopes[-1])


def _pads_tail(text):
    text = _CAST.sub("", text)
    for match in _LOOP.finditer(text):
        start = match.end()
        if text[start-1] == "(":
            start = _end_group(text, start-1)
        while start < len(text) and text[start].isspace():
            start += 1
        if text.startswith("{", start):
            end = _end_group(text, start)
        else:
            end = text.find(";", start) + 1
        if not re.search(r"\b(?:break|return)\b", text[start:end]):
            for store in _STORE.finditer(text, start, end):
                if not _local_array_store(text, store):
                    return True
    return False


def _clamps_result(text):
    # Normalize casts and redundant parentheses on operands. Match the same
    # result and bound on both sides so unrelated index bounds remain legal.
    text = _CAST.sub("", text)
    text = re.sub(r"\(\s*(\w+(?:\s*-\s*1[uUlL]*)?)\s*\)", r"\1", text)
    results = set(re.findall(r"\b(\w+)\s*=\s*(?:v?snprintf|__builtin_snprintf)\s*\(", text))
    for match in _COMPARE.finditer(text):
        ret, comparison, cap = match.groups()
        prefix = text[:match.start()]
        returns_value = re.search(r"\breturn\s*\(*\s*$", prefix)
        if not (returns_value or ret in results or re.fullmatch(
                r"r|rc|rv|ret(?:val)?|result|written|would_write|len|length|out_len|n", ret, re.I)):
            continue
        rest = text[match.end():]
        bound = rf"{cap}\s*-\s*1[uUlL]*\b"
        arms = rf"{bound}\s*:\s*{ret}\b" if comparison == ">=" else rf"{ret}\s*:\s*{bound}"
        if re.match(rf"\s*\)*\s*\?\s*{arms}", rest):
            return True
        if (comparison == ">=" and re.search(r"\bif\s*\(+\s*$", prefix)
                and re.match(rf"\s*\)+\s*\{{?\s*(?:{ret}\s*=|return\b)\s*{bound}", rest)):
            return True
    return False


def source_violations(source: str) -> tuple[str, ...]:
    """Report padded copies and loss of the would-have-written length in repair C."""
    if type(source) is not str or not source.strip():
        raise ValueError("Missing C source")
    text = _LITERAL.sub(lambda m: "0" if m[0] in (r"'\0'", r"'\x00'") else " ", source)
    problems = []
    if re.search(r"\b(?:__builtin_)?strncpy\s*\(", text) or _pads_tail(text):
        problems.append("strncpy or trailing zero-padding changes bytes after the terminator")
    if _clamps_result(text):
        problems.append("snprintf result clamp destroys the truncation signal")
    return tuple(problems)
