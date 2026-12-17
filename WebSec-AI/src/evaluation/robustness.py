"""Source transformations for a robustness track.

These functions change text. They do not score a model, and a transformed
snippet is not added to the dataset.
"""

from __future__ import annotations

from typing import Any


def robustness_variants(source: str, language: str) -> dict[str, Any]:
    comment = "# robustness note\n" if language == "python" else "// robustness note\n"
    return {
        "formatting": "\n".join(line.strip() for line in source.splitlines()) + "\n",
        "variable_renaming": source.replace("user_input", "visitor_text") if "user_input" in source else None,
        "comment_insertion": comment + source,
        "function_restructuring": _wrap(source, language),
        "benign_edit": source + ("\nvalue = value\n" if language == "python" else "\n;\n"),
        "scored": False,
        "reason": "No frozen model was applied to these variants.",
    }


def _wrap(source: str, language: str) -> str | None:
    if language != "python":
        return None
    indented = "\n".join(("    " + line) if line.strip() else line for line in source.splitlines())
    return "def robustness_wrapper():\n" + indented + "\n"
