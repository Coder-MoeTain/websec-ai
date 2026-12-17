"""A limited intra-function assignment record.

This is not a whole-program data-flow analysis. When the parser is unavailable
the result says so and does not invent a path.
"""

from __future__ import annotations

from typing import Any

from src.analysis.ast.extract import analyze_source

SINK_TOKENS = {
    "CWE-89": ("execute", "query", "raw"),
    "CWE-79": ("echo", "print", "innerhtml", "render"),
    "CWE-78": ("system", "exec", "popen", "runtime"),
    "CWE-22": ("open", "fopen", "readfile", "sendfile"),
    "CWE-502": ("pickle", "unserialize", "readobject", "deserialize"),
    "CWE-918": ("urlopen", "requests", "httpclient", "curl"),
    "CWE-287": ("authenticate", "login", "password"),
    "CWE-862": ("authorize", "permission"),
    "CWE-798": ("password", "secret", "apikey", "api_key"),
    "CWE-327": ("md5", "sha1", "des", "ecb"),
}


def assignment_flow(source: str, language: str, cwe_id: str | None = None) -> dict[str, Any]:
    parsed = analyze_source(source, language)
    if parsed["parser"] != "tree-sitter":
        return {"available": False, "reason": "parser_unavailable", "assignments": [], "sink_lines": []}
    assignments = []
    for index, line in enumerate(source.splitlines(), start=1):
        if "=" in line and "==" not in line.split("=")[0]:
            assignments.append({"line": index, "text": line.strip()[:160]})
    sink_lines = []
    tokens = SINK_TOKENS.get(cwe_id or "", ())
    for index, line in enumerate(source.splitlines(), start=1):
        lowered = line.lower()
        if any(token in lowered for token in tokens):
            sink_lines.append({"line": index, "text": line.strip()[:160]})
    return {
        "available": True,
        "reason": "line_assignment_heuristic",
        "assignments": assignments[:30],
        "sink_lines": sink_lines[:30],
        "complete": False,
    }
