"""Normalize source code for duplicate detection.

Tree-sitter is used when the grammar for that language imports successfully.
A whitespace-and-comment normalizer is always available and is recorded when
the grammar cannot be loaded. The fallback is never reported as an AST result.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

IDENTIFIER_TYPES = {
    "identifier",
    "name",
    "property_identifier",
    "shorthand_property_identifier",
    "type_identifier",
    "field_identifier",
}
LITERAL_TYPES = {
    "string",
    "string_literal",
    "concatenated_string",
    "encapsed_string",
    "integer",
    "float",
    "number",
    "true",
    "false",
    "null",
    "none",
}


def normalize_code(source: str, language: str) -> dict[str, Any]:
    stripped = _strip_comments_and_space(source, language)
    skeleton, method = _structural_skeleton(source, language)
    tokens = tuple(token for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]*|\d+|==|!=|<=|>=|&&|\|\||[{}()\[\];,.]", stripped))
    return {
        "normalized": stripped,
        "skeleton": skeleton,
        "tokens": tokens,
        "method": method,
    }


def _strip_comments_and_space(source: str, language: str) -> str:
    if language in {"java", "javascript", "php"}:
        text = re.sub(r"/\*.*?\*/", " ", source, flags=re.S)
        text = re.sub(r"//.*?$", " ", text, flags=re.M)
        if language == "php":
            text = re.sub(r"(?m)#.*?$", " ", text)
    elif language == "python":
        text = re.sub(r"(?m)#.*?$", " ", source)
        text = re.sub(r"'''.*?'''", " ", text, flags=re.S)
        text = re.sub(r'""".*?"""', " ", text, flags=re.S)
    else:
        text = source
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n+", "\n", text)
    return text.strip().lower()


def _structural_skeleton(source: str, language: str) -> tuple[str, str]:
    if len(source) > 200_000:
        return _strip_comments_and_space(source, language), "whitespace_comment"
    parser = _parser_for(language)
    if parser is None:
        return _strip_comments_and_space(source, language), "whitespace_comment"
    try:
        tree = parser.parse(source.encode("utf-8"))
    except Exception:
        return _strip_comments_and_space(source, language), "whitespace_comment"
    pieces: list[str] = []
    encoded = source.encode("utf-8")
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in IDENTIFIER_TYPES and node.child_count == 0:
            pieces.append("ID")
            continue
        if node.type in LITERAL_TYPES and node.child_count == 0:
            pieces.append("LIT")
            continue
        if node.child_count == 0:
            text = encoded[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")
            if text.strip() and node.type not in {"comment", "line_comment", "block_comment"}:
                pieces.append(node.type)
            continue
        children = node.children
        for index in range(len(children) - 1, -1, -1):
            stack.append(children[index])
    return " ".join(pieces), "tree_sitter"


@lru_cache(maxsize=8)
def _parser_for(language: str) -> Any | None:
    try:
        from tree_sitter import Language, Parser
    except ImportError:
        return None
    try:
        if language == "python":
            import tree_sitter_python as grammar

            language_fn = grammar.language
        elif language == "java":
            import tree_sitter_java as grammar

            language_fn = grammar.language
        elif language == "javascript":
            import tree_sitter_javascript as grammar

            language_fn = grammar.language
        elif language == "php":
            import tree_sitter_php as grammar

            language_fn = getattr(grammar, "language_php", None) or grammar.language
        else:
            return None
        return Parser(Language(language_fn()))
    except Exception:
        return None
