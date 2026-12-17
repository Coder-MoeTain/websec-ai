"""Shared source-collection helpers."""

from __future__ import annotations

import subprocess
from pathlib import Path

from src.logging_utils import get_logger

LOGGER = get_logger("websec.sources")


def git_clone(url: str, destination: Path, sparse_paths: list[str] | None = None) -> str:
    """Clone or reuse a repository and return the checked-out commit."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not (destination / ".git").is_dir():
        command = ["git", "clone", "--depth", "1"]
        if sparse_paths:
            command.extend(["--filter=blob:none", "--sparse"])
        command.extend([url, str(destination)])
        LOGGER.info("Cloning %s", url)
        _run(command)
        if sparse_paths:
            _run(["git", "-C", str(destination), "sparse-checkout", "set", "--no-cone", *sparse_paths])
    else:
        LOGGER.info("Reusing existing clone at %s", destination)
    return git_head(destination)


def git_head(destination: Path) -> str:
    completed = _run(["git", "-C", str(destination), "rev-parse", "HEAD"])
    return completed.stdout.strip()


def read_license_excerpt(destination: Path, limit: int = 40) -> str | None:
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"):
        path = destination / name
        if path.is_file():
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            return "\n".join(lines[:limit])
    return None


def _run(command: list[str]) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise RuntimeError(f"Command failed ({completed.returncode}): {' '.join(command)}\n{detail}")
    return completed
