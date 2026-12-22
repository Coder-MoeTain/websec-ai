"""Specs for external offensive tools the harness can orchestrate.

Each spec says how to build a tool's argv for a *lab* target. The spec contains
no exploit logic and no payloads -- only the invocation shape of an
operator-installed, third-party tool. The harness adds scope/authorization
checks and audit around these.

``impact`` is informational for the audit trail. ``lab_argv`` returns the argv
for the designated lab only; the harness is responsible for confirming the
target is the lab before calling it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True)
class ToolSpec:
    name: str
    binary: str
    impact: str  # "recon" | "scan" | "fuzz" | "injection" | "exploit"
    lab_argv: Callable[[str, dict], list[str]]
    description: str = ""


def _sqlmap_argv(target: str, opts: dict) -> list[str]:
    # Batch, lab target only; depth/risk kept conservative. No tamper scripts.
    return ["sqlmap", "-u", target, "--batch", "--risk", "1", "--level", "1"]


def _nuclei_argv(target: str, opts: dict) -> list[str]:
    return ["nuclei", "-u", target, "-silent"]


def _ffuf_argv(target: str, opts: dict) -> list[str]:
    wordlist = str(opts.get("wordlist") or "wordlist.txt")
    base = target.rstrip("/")
    return ["ffuf", "-u", f"{base}/FUZZ", "-w", wordlist]


def _nikto_argv(target: str, opts: dict) -> list[str]:
    return ["nikto", "-h", target]


def _dalfox_argv(target: str, opts: dict) -> list[str]:
    return ["dalfox", "url", target]


def _katana_argv(target: str, opts: dict) -> list[str]:
    return ["katana", "-u", target, "-silent"]


OFFENSIVE_TOOL_SPECS: dict[str, ToolSpec] = {
    "sqlmap": ToolSpec("sqlmap", "sqlmap", "injection", _sqlmap_argv, "SQL injection probe"),
    "nuclei": ToolSpec("nuclei", "nuclei", "scan", _nuclei_argv, "Template vulnerability scan"),
    "ffuf": ToolSpec("ffuf", "ffuf", "fuzz", _ffuf_argv, "Content/endpoint fuzzing"),
    "nikto": ToolSpec("nikto", "nikto", "scan", _nikto_argv, "Web server scan"),
    "dalfox": ToolSpec("dalfox", "dalfox", "injection", _dalfox_argv, "XSS probe"),
    "katana": ToolSpec("katana", "katana", "recon", _katana_argv, "Crawler"),
}
