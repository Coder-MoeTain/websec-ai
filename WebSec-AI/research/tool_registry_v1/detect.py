"""Executable discovery and version probes (no target contact)."""

from __future__ import annotations

import os
import shutil
import sys
import time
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
    "lynis": [
        r"D:\CKKO\tools\bin\lynis.cmd",
    ],
    "gitleaks": [
        r"D:\CKKO\tools\gitleaks\gitleaks.exe",
    ],
    "semgrep": [
        r"D:\CKKO\tools\semgrep\venv\Scripts\semgrep.exe",
    ],
    "whatweb": [],
    "wafw00f": [],
    "testssl.sh": [
        r"D:\CKKO\tools\bin\testssl.cmd",
    ],
    "testssl": [
        r"D:\CKKO\tools\bin\testssl.cmd",
    ],
}

_INSTALL_CACHE: dict[tuple[str, ...], tuple[float, InstallInfo]] = {}
_INSTALL_CACHE_TTL_S = 45.0


def clear_install_cache() -> None:
    _INSTALL_CACHE.clear()


def _candidate_paths(name: str) -> list[str]:
    found: list[str] = []
    which = shutil.which(name)
    if which:
        found.append(which)
    found.extend(_KNOWN_WINDOWS.get(name.lower(), []))
    scripts = Path(sys.executable).resolve().parent / "Scripts" / f"{name}.exe"
    found.append(str(scripts))
    deduped: list[str] = []
    seen: set[str] = set()
    for candidate in found:
        key = candidate.lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(candidate)
    return deduped


def which_executable(names: list[str]) -> str | None:
    for name in names:
        for candidate in _candidate_paths(name):
            if not Path(candidate).is_file():
                continue
            if _reject_false_positive(name, candidate, "") is not None:
                continue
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
    args = version_args or ["--version"]
    key = (tuple(names), tuple(args), str(timeout))
    now = time.monotonic()
    cached = _INSTALL_CACHE.get(key)
    if cached and now - cached[0] < _INSTALL_CACHE_TTL_S:
        return cached[1]
    info = _detect_install_uncached(names, args, timeout=timeout)
    _INSTALL_CACHE[key] = (now, info)
    return info


def _detect_install_uncached(
    names: list[str],
    args: list[str],
    *,
    timeout: float,
) -> InstallInfo:
    path = which_executable(names)
    if not path:
        return InstallInfo(installed=False, path=None, version=None, error="NOT_INSTALLED")
    primary = names[0] if names else ""
    try:
        env = None
        if primary.lower() == "semgrep":
            env = os.environ.copy()
            env.pop("PYTHONPATH", None)
        cap = run_captured([path, *args], timeout=timeout, env=env)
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
