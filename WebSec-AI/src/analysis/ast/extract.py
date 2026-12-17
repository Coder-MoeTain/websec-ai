"""Language-aware parsing for PHP, Python, JavaScript, and Java.

A successful result names the parser. A failed grammar import is reported as
a whitespace fallback and is not described as an AST.
"""

from __future__ import annotations

from typing import Any

from src.dataset.code_norm import _parser_for

FUNCTION_NODES = {
    "python": {"function_definition", "async_function_definition"},
    "javascript": {"function_declaration", "method_definition", "arrow_function"},
    "java": {"method_declaration", "constructor_declaration"},
    "php": {"function_definition", "method_declaration"},
}
CLASS_NODES = {
    "python": {"class_definition"},
    "javascript": {"class_declaration"},
    "java": {"class_declaration"},
    "php": {"class_declaration"},
}
IMPORT_NODES = {
    "python": {"import_statement", "import_from_statement"},
    "javascript": {"import_statement"},
    "java": {"import_declaration"},
    "php": {"namespace_use_declaration"},
}


def analyze_source(source: str, language: str) -> dict[str, Any]:
    parser = _parser_for(language)
    if parser is None:
        return {
            "language": language,
            "parser": "unavailable",
            "syntax_errors": None,
            "functions": [],
            "classes": [],
            "imports": [],
            "framework_hints": _framework_hints(source, language),
            "context": _javascript_context(source) if language == "javascript" else None,
        }
    encoded = source.encode("utf-8")
    tree = parser.parse(encoded)
    functions: list[str] = []
    classes: list[str] = []
    imports: list[str] = []
    errors = 0

    def text(node: Any) -> str:
        return encoded[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def walk(node: Any) -> None:
        nonlocal errors
        if node.type == "ERROR" or node.is_missing:
            errors += 1
        if node.type in FUNCTION_NODES.get(language, set()):
            functions.append(_node_name(node, text))
        elif node.type in CLASS_NODES.get(language, set()):
            classes.append(_node_name(node, text))
        elif node.type in IMPORT_NODES.get(language, set()) or (language == "javascript" and node.type == "call_expression" and "require" in text(node)):
            imports.append(text(node).strip())
        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return {
        "language": language,
        "parser": "tree-sitter",
        "syntax_errors": errors,
        "functions": functions,
        "classes": classes,
        "imports": imports,
        "framework_hints": _framework_hints(source, language),
        "context": _javascript_context(source) if language == "javascript" else None,
    }


def _node_name(node: Any, text) -> str:
    for child in node.children:
        if child.type in {"identifier", "name", "property_identifier", "type_identifier"}:
            return text(child)
    snippet = text(node)
    return snippet.splitlines()[0][:80]


def _framework_hints(source: str, language: str) -> list[str]:
    hints = []
    lowered = source.lower()
    if language == "python" and "django" in lowered:
        hints.append("django")
    if language == "python" and "flask" in lowered:
        hints.append("flask")
    if language == "php" and "illuminate\\" in lowered:
        hints.append("laravel")
    if language == "java" and "httpservlet" in lowered:
        hints.append("servlet")
    if language == "javascript" and ("express" in lowered or "require(\"http\")" in lowered):
        hints.append("node")
    return hints


def _javascript_context(source: str) -> str:
    lowered = source.lower()
    backend = any(token in lowered for token in ("require(", "module.exports", "express", "from \"http\"", "from 'http'"))
    frontend = any(token in lowered for token in ("document.", "window.", "jsx", "react"))
    if backend and frontend:
        return "mixed"
    if backend:
        return "backend"
    if frontend:
        return "frontend"
    return "unidentified"
