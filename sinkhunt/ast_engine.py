"""Optional Rust syntax filtering for the standard SinkHunt rules."""
from bisect import bisect_right
import re

from . import engine

COMMENTS = {"line_comment", "block_comment"}
IGNORED = COMMENTS | {"string_literal", "raw_string_literal", "char_literal"}
SCOPES = {"function_item", "function_signature_item", "impl_item"}


def _parser():
    from tree_sitter import Language, Parser
    import tree_sitter_rust

    return Parser(Language(tree_sitter_rust.language()))


def _item_start(node):
    # Rust outer attributes are siblings of the item they annotate.
    start = node.start_byte
    prev = node.prev_named_sibling
    while prev and (prev.type == "attribute_item" or prev.type in COMMENTS):
        if prev.type == "attribute_item":
            start = prev.start_byte
        prev = prev.prev_named_sibling
    return start


def _index(root, data):
    masked = bytearray(data)
    # Each boundary switches to a new scope or resumes the enclosing one.
    starts, scopes = [0], [None]
    stack = [(root, None)]
    while stack:
        node, scope = stack.pop()
        if isinstance(node, int):
            starts.append(node)
            scopes.append(scope)
            continue
        if node.type in IGNORED:
            # Preserve the ABI in the existing extern "C" rule. Masking also
            # handles anchored patterns whose prefix starts outside a literal.
            a, b = node.start_byte, node.end_byte
            if data[a:b] != b'"C"':
                masked[a:b] = re.sub(rb'[^\n]', b'~', data[a:b])
            continue
        if node.type in SCOPES:
            stack.append((node.end_byte, scope))
            scope = []
            starts.append(_item_start(node))
            scopes.append(scope)
        stack.extend((child, scope) for child in reversed(node.named_children))

    # Keep original context for rules referring to SAFETY comments and paths.
    # Omit nested functions from the surrounding item's context.
    for start, end, scope in zip(starts, starts[1:], scopes):
        if scope is not None:
            scope.extend(data[start:end].decode().splitlines())
    return masked.decode(), starts, scopes


def scan(root, notes):
    try:
        parser = _parser()
    except (ImportError, OSError, AttributeError, TypeError, ValueError) as error:
        notes.append(f"AST engine unavailable ({error}). Install tree-sitter and "
                     "tree-sitter-rust. Falling back to regex.")
        return engine.scan(root, notes)

    checks = list(engine.rules())
    leads = []
    for file, source in engine.sources(root, notes):
        data = source.encode()
        tree = parser.parse(data)
        masked, starts, scopes = _index(tree.root_node, data)
        offset = 0
        for number, (line, code) in enumerate(zip(source.split("\n"), masked.split("\n")), 1):
            if code.lstrip().startswith("use "):
                continue
            for info, level, _, hits, ok, bad in checks:
                # Masking must never introduce a match absent from the source.
                match = next((m for rx in hits if (m := rx.search(code))
                              and (code == line or rx.search(line))), None)
                if match is None:
                    continue
                # The last matched byte locates the token even for ^.*? patterns.
                pos = offset + len(code[:match.end()].encode()) - 1
                scope = scopes[bisect_right(starts, pos) - 1]
                span = scope if scope is not None else [line]
                leads.append(engine.make_lead(info, level, file, number, line, span, ok, bad))
            offset += len(line.encode()) + 1
    return leads
