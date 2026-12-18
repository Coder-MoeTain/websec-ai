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
    "sqlmap": [
        r"D:\CKKO\tools\sqlmap\sqlmap.py",
    ],
    "ffuf": [
        r"D:\CKKO\tools\ffuf\ffuf.exe",
    ],
    "httpx": [
        r"D:\CKKO\tools\httpx\httpx.exe",
    ],
    "katana": [
        r"D:\CKKO\tools\katana\katana.exe",
    ],
    "dalfox": [
        r"D:\CKKO\tools\dalfox\dalfox.exe",
    ],
    "gitleaks": [
        r"D:\CKKO\tools\gitleaks\gitleaks.exe",
    ],
    "semgrep": [],
    "whatweb": [],
    "wafw00f": [],
    "testssl.sh": [],
    "testssl": [],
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


def _reject_false_positive(name: str, path: str, version_text: str) -> str | None:
    """Return error code when a PATH hit is not the intended security tool."""
    pl = path.lower().replace("/", "\\")
    vt = version_text.lower()
    # Python package `httpx` CLI ≠ ProjectDiscovery httpx
    if name.lower() == "httpx":
        if "\\scripts\\httpx" in pl or "encode/httpx" in vt or "usage: httpx" in vt:
            if "projectdiscovery" not in vt and "pd httpx" not in vt:
                return "FALSE_POSITIVE_PYTHON_HTTPX"
    return None


def detect_install(names: list[str], version_args: list[str] | None = None, *, timeout: float = 10.0) -> InstallInfo:
    path = which_executable(names)
    if not path:
        return InstallInfo(installed=False, path=None, version=None, error="NOT_INSTALLED")
    args = version_args or ["--version"]
    primary = names[0] if names else ""
    try:
        cap = run_captured([path, *args], timeout=timeout)
        blob = (cap.stdout or b"") + b"\n" + (cap.stderr or b"")
        text = blob.decode("utf-8", errors="replace").strip()
        version_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), None)
        fp = _reject_false_positive(primary, path, text)
        if fp:
            return InstallInfo(installed=False, path=None, version=None, error=fp)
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
