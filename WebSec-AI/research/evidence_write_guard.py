"""Refuse to overwrite research evidence that software cannot regenerate.

Two kinds of file qualify: judgments typed by a human reviewer, and completions
captured from an authorized GPU run. Package builders and evaluators rewrite their
output directories in place, so a routine rebuild (or a test run) can replace either
with an empty template. Callers check here before the first write.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_TEMPLATE_VALUES = {"completed": (False, None), "assignment_status": ("UNASSIGNED", None), "outcome": ("PENDING", None)}
_IDENTITY_FIELDS = {"schema_version", "case_id", "reviewer_slot_id", "note"}


class EvidenceOverwriteError(RuntimeError):
    """Raised instead of replacing evidence that cannot be regenerated."""


def _rows(path: Path) -> list[dict[str, Any]]:
    try:
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise EvidenceOverwriteError(f"{path} is not readable JSONL; refusing to replace it: {exc}") from exc


def _has_human_input(row: dict[str, Any]) -> bool:
    for key, value in row.items():
        if key in _IDENTITY_FIELDS:
            continue
        if key in _TEMPLATE_VALUES:
            if value not in _TEMPLATE_VALUES[key]:
                return True
        elif value not in (None, ""):
            return True
    return False


def assert_no_human_work(data_dir: Path) -> None:
    """Raise if any reviewer slot or adjudication file differs from its empty template."""
    files = sorted(data_dir.glob("reviewer_slots/*/responses.jsonl"))
    files.append(data_dir / "adjudication" / "adjudication.jsonl")
    for path in files:
        if not path.is_file():
            continue
        touched = [str(row.get("case_id")) for row in _rows(path) if _has_human_input(row)]
        if touched:
            raise EvidenceOverwriteError(
                f"{path} holds human review work for {len(touched)} case(s), first {touched[0]}. "
                "Rebuilding would erase it and could change what reviewers were shown. "
                "Archive the package under a new version before rebuilding."
            )


def assert_completions_not_lost(per_case_path: Path, new_captures: list[dict[str, Any]]) -> None:
    """Raise if a run with fewer recorded completions would replace one with more."""
    if not per_case_path.is_file():
        return
    existing = sum(bool(row.get("raw_model_completion_recorded")) for row in _rows(per_case_path))
    incoming = sum(bool(row.get("raw_model_completion_recorded")) for row in new_captures)
    if incoming < existing:
        raise EvidenceOverwriteError(
            f"{per_case_path} records {existing} model completion(s); this run has {incoming}. "
            "Write the new run to a different directory."
        )
