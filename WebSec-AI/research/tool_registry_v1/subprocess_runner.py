"""Controlled subprocess capture — stdout/stderr/exit/timeout (Phase 7.3)."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

from research.tool_registry_v1.schemas import SubprocessCapture, utc_now


def run_captured(
    argv: list[str],
    *,
    timeout: float = 30.0,
    cwd: str | Path | None = None,
    env: dict[str, str] | None = None,
) -> SubprocessCapture:
    if not argv:
        raise ValueError("empty_argv")
    started = utc_now()
    t0 = time.perf_counter()
    exe = argv[0]
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            env=env,
            check=False,
            shell=False,
        )
        completed = utc_now()
        return SubprocessCapture(
            argv=list(argv),
            cwd=str(cwd) if cwd else None,
            stdout=proc.stdout or b"",
            stderr=proc.stderr or b"",
            exit_code=int(proc.returncode),
            timed_out=False,
            started_at=started,
            completed_at=completed,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            executable_path=exe,
            error=None,
        )
    except subprocess.TimeoutExpired as exc:
        completed = utc_now()
        return SubprocessCapture(
            argv=list(argv),
            cwd=str(cwd) if cwd else None,
            stdout=exc.stdout or b"",
            stderr=exc.stderr or b"",
            exit_code=None,
            timed_out=True,
            started_at=started,
            completed_at=completed,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            executable_path=exe,
            error="timeout",
        )
    except FileNotFoundError:
        completed = utc_now()
        return SubprocessCapture(
            argv=list(argv),
            cwd=str(cwd) if cwd else None,
            stdout=b"",
            stderr=b"",
            exit_code=None,
            timed_out=False,
            started_at=started,
            completed_at=completed,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            executable_path=exe,
            error="executable_not_found",
        )
    except OSError as exc:
        completed = utc_now()
        return SubprocessCapture(
            argv=list(argv),
            cwd=str(cwd) if cwd else None,
            stdout=b"",
            stderr=str(exc).encode("utf-8", errors="replace"),
            exit_code=None,
            timed_out=False,
            started_at=started,
            completed_at=completed,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            executable_path=exe,
            error=f"os_error:{exc}",
        )
