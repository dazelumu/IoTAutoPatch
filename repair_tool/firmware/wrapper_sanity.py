"""Parse repair entry points and offer advisory pre-boot C diagnostics."""
from __future__ import annotations

from collections.abc import Iterator

import tree_sitter_c
from tree_sitter import Language, Node, Parser


def declarator_identifier(node: Node | None) -> Node | None:
    """Find the name nested inside a pointer, array or function declarator."""
    while node is not None and node.type != "identifier":
        node = (node.named_children[0] if node.type == "parenthesized_declarator"
                else node.child_by_field_name("declarator"))
    return node


def parse_repair_entry(data: bytes) -> tuple[Node, Node, Node]:
    """Return the unique entry definition, function declarator and name."""
    root = Parser(Language(tree_sitter_c.language())).parse(data).root_node
    entries = []
    for fn in root.named_children:
        if fn.type != "function_definition" or fn.has_error:
            continue
        decl = fn.child_by_field_name("declarator")
        while decl and decl.type == "pointer_declarator":
            decl = decl.child_by_field_name("declarator")
        if decl and decl.type == "function_declarator":
            name = decl.child_by_field_name("declarator")
            if name and name.text == b"repair_entry":
                entries.append((fn, decl, name))
    if len(entries) != 1:
        raise ValueError("Expected one repair_entry definition")
    return entries[0]


def _walk(root: Node) -> Iterator[Node]:
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type not in {"comment", "sizeof_expression", "alignof_expression"}:
            yield node
            pending.extend(reversed(node.named_children))


def _op(node: Node) -> bytes:
    operator = node.child_by_field_name("operator")
    return operator.text if operator else b""


def _unwrap(node: Node | None) -> Node | None:
    while node and node.type == "parenthesized_expression":
        node = next((c for c in node.named_children if c.type != "comment"), None)
    return node


def _null_test(node: Node) -> bool:
    """Recognize a pointer in a boolean test at the point it is evaluated."""
    while parent := node.parent:
        if parent.type in {"if_statement", "conditional_expression", "while_statement", "for_statement"}:
            return node == parent.child_by_field_name("condition")
        if parent.type == "binary_expression":
            if _op(parent) in (b"&&", b"||"):
                return True
            if _op(parent) not in (b"==", b"!="):
                return False
            left = parent.child_by_field_name("left")
            other = _unwrap(parent.child_by_field_name("right") if node == left else left)
            if not other or other.text not in (b"NULL", b"0", b"nullptr"):
                return False
        elif parent.type != "parenthesized_expression" and _op(parent) != b"!":
            return False
        node = parent
    return False


def _dereference(node: Node) -> bytes | None:
    if (node.type == "subscript_expression"
            or (node.type == "pointer_expression" and _op(node) == b"*")
            or (node.type == "field_expression" and _op(node) == b"->")):
        arg = _unwrap(node.child_by_field_name("argument"))
        if arg and arg.type == "update_expression":
            arg = _unwrap(arg.child_by_field_name("argument"))
        if arg and arg.type == "identifier":
            return arg.text
    return None


def _delimiter_test(node: Node) -> tuple[bytes, bytes, bytes] | None:
    """Identify the base, advancing variable and punctuation in a cursor comparison."""
    if node.type != "binary_expression" or _op(node) not in (b"==", b"!="):
        return None
    cursor = _unwrap(node.child_by_field_name("left"))
    literal = _unwrap(node.child_by_field_name("right"))
    if cursor and cursor.type == "char_literal":
        cursor, literal = literal, cursor
    if not cursor or not literal or literal.type != "char_literal":
        return None
    if len(literal.text) != 3 or literal.text[1:2].isalnum():
        return None
    base = _dereference(cursor)
    if not base:
        return None
    if cursor.type == "pointer_expression":
        return base, base, literal.text
    index = _unwrap(cursor.child_by_field_name("index"))
    if index and index.type == "identifier":
        return base, index.text, literal.text
    return None


def _accepted_delimiters(condition: Node) -> Iterator[tuple[bytes, bytes, bytes]]:
    pending = [condition]
    while pending:
        node = _unwrap(pending.pop())
        if node and node.type == "binary_expression":
            if _op(node) in (b"||", b"&&"):
                pending.extend(node.named_children)
            elif _op(node) == b"==" and (test := _delimiter_test(node)):
                yield test


def _greedy_loop(loop: Node) -> str:
    condition = loop.child_by_field_name("condition")
    if not condition:
        return ""
    allowed = set(_accepted_delimiters(condition))
    if not allowed:
        return ""
    advances = set()
    for field in ("body", "update"):
        part = loop.child_by_field_name(field)
        if not part:
            continue
        for node in _walk(part):
            if node.type == "break_statement":
                return ""
            if node.type == "update_expression" and _op(node) == b"++":
                advances.add(node.child_by_field_name("argument").text)
            elif node.type == "assignment_expression" and _op(node) == b"+=":
                advances.add(node.child_by_field_name("left").text)
    allowed = {test for test in allowed if test[1] in advances}
    following = loop.next_named_sibling
    while following and allowed:
        for node in _walk(following.child_by_field_name("condition") or following):
            match = _delimiter_test(node)
            if match and match in allowed:
                return f"Greedy loop may consume suffix delimiter {match[2].decode()} before its check"
            if node.type in {"assignment_expression", "update_expression"}:
                field = "left" if node.type == "assignment_expression" else "argument"
                changed = node.child_by_field_name(field).text
                allowed = {test for test in allowed if changed not in test[:2]}
        if following.type in {"return_statement", "goto_statement", "for_statement", "while_statement"}:
            break
        following = following.next_named_sibling
    return ""


def _reads_identifier(node: Node) -> bool:
    parent = node.parent
    if parent.type == "assignment_expression" and _op(parent) == b"=":
        return node != parent.child_by_field_name("left")
    return parent.type != "cast_expression" or parent.child_by_field_name("type").text != b"void"


def _diagnostics(fn: Node, decl: Node, mode: str) -> tuple[str, ...]:
    names = []
    pointers = set()
    for param in decl.child_by_field_name("parameters").named_children:
        arg = param.child_by_field_name("declarator")
        ident = declarator_identifier(arg)
        if ident:
            names.append(ident.text)
            if arg.type in {"pointer_declarator", "array_declarator"}:
                pointers.add(ident.text)

    warnings = []
    inspected = False
    reads = set()
    for node in _walk(fn.child_by_field_name("body")):
        if node.type == "char_literal" and node.text == b"'%'":
            inspected = True
        if node.type == "identifier":
            if node.text in pointers and _null_test(node):
                pointers.remove(node.text)
            if _reads_identifier(node):
                reads.add(node.text)
        if node.type in {"while_statement", "for_statement"} and (message := _greedy_loop(node)):
            warnings.append(message)
        if pointers:
            pointer = _dereference(node)
            if pointer in pointers:
                warnings.append(f"Unguarded pointer dereference of {pointer.decode()} before a NULL check")
                pointers.remove(pointer)
    if mode == "wrapper" and not inspected:
        for name in names[4:]:
            if name in reads:
                warnings.append(f"Variadic stack argument {name.decode()} read without checking format specifiers (%)")
    return tuple(warnings)


def analyze_wrapper_c_source(source: str, *, mode: str = "wrapper") -> tuple[str, ...]:
    """Return review suggestions only, leaving malformed input to the compiler."""
    try:
        fn, decl, _ = parse_repair_entry(source.encode())
        if fn.parent.has_error:
            return ()
        return _diagnostics(fn, decl, mode)
    except (ValueError, TypeError, AttributeError, LookupError, OverflowError,
            OSError, SyntaxError, RecursionError, RuntimeError):
        return ()
