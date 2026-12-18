"""Executable discovery and version probes (no target contact)."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from research.tool_registry_v1.subprocess_runner import run_captured


@dataclass
class InstallInfo:
    installed: bool
    path: str | None
    version: str | None
    error: str | None = None


_KNOWN_WINDOWS = {
    "nmap": [
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
    ],
    "nuclei": [
        r"D:\CKKO\tools\nuclei\nuclei.exe",
    ],
    "zap": [
        r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
    ],
    "zap.sh": [
        r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
    ],
    "zap-cli": [
        r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
    ],
}


def which_executable(names: list[str]) -> str | None:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
        for candidate in _KNOWN_WINDOWS.get(name.lower(), []):
            if Path(candidate).is_file():
                return candidate
    return None


def detect_install(names: list[str], version_args: list[str] | None = None, *, timeout: float = 10.0) -> InstallInfo:
    path = which_executable(names)
    if not path:
        return InstallInfo(installed=False, path=None, version=None, error="NOT_INSTALLED")
    args = version_args or ["--version"]
    try:
        cap = run_captured([path, *args], timeout=timeout)
        blob = (cap.stdout or b"") + b"\n" + (cap.stderr or b"")
        text = blob.decode("utf-8", errors="replace").strip()
        version_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), None)
        return InstallInfo(
            installed=True,
            path=path,
            version=(version_line or "unknown")[:500],
            error=cap.error,
        )
    except Exception as exc:  # noqa: BLE001
        return InstallInfo(installed=True, path=path, version=None, error=f"{type(exc).__name__}:{exc}")


def env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}
