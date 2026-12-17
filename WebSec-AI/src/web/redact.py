"""Remove absolute filesystem paths from values returned by the public API."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from src.paths import ROOT

_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_POSIX_ROOT = re.compile(r"^/(app|tmp|home|var|usr|opt|data|models|reports)(/|$)")


def redact_absolute_paths(value: Any) -> Any:
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, list):
        return [redact_absolute_paths(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_absolute_paths(item) for key, item in value.items()}
    return value


def redact_string(value: str) -> str:
    if not value or len(value) < 3:
        return value
    normalized = value.replace("\\", "/")
    updated = normalized
    replaced = False
    for form in _root_forms():
        prefix = form.replace("\\", "/")
        if not prefix:
            continue
        pattern = re.compile(re.escape(prefix), re.IGNORECASE)
        updated, count = pattern.subn("", updated)
        replaced = replaced or count > 0
    if replaced:
        cleaned = updated.strip()
        if cleaned in {"", "/"}:
            return "."
        return cleaned.lstrip("/") if _is_entire_filesystem_path(value) else cleaned
    if _is_entire_filesystem_path(value):
        return "[redacted]"
    return value


def _root_forms() -> list[str]:
    root = ROOT.resolve()
    forms = [str(root), root.as_posix(), str(ROOT), ROOT.as_posix()]
    unique: list[str] = []
    seen: set[str] = set()
    for form in forms:
        key = form.replace("\\", "/").lower()
        if form and key not in seen:
            seen.add(key)
            unique.append(form)
    return unique


def _strip_known_root(value: str) -> str:
    normalized = value.replace("\\", "/")
    for form in _root_forms():
        prefix = form.replace("\\", "/")
        lower_value = normalized.lower()
        lower_prefix = prefix.lower()
        if lower_value == lower_prefix or lower_value.startswith(lower_prefix + "/"):
            relative = normalized[len(prefix) :].lstrip("/")
            return relative or "."
    return value


def _is_entire_filesystem_path(value: str) -> bool:
    if _DRIVE.match(value) or value.startswith("\\\\"):
        return True
    if _POSIX_ROOT.match(value.replace("\\", "/")):
        return True
    try:
        return Path(value).is_absolute() and (":" in value[:3] or value.startswith("/"))
    except (OSError, ValueError):
        return False


def to_public_path(path: Path | str | None) -> str | None:
    if path is None:
        return None
    return redact_string(str(path))
