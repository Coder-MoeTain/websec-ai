"""DRY_RUN execution — simulates lifecycle without subprocesses or scanners."""

from __future__ import annotations

import hashlib
from typing import Any
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now
from research.autonomous_execution_v1.session import ExecutionRecord, Mode


def simulate_execution(
    *,
    tool_id: str,
    arguments: dict[str, Any],
    fingerprint: str,
    mode: Mode,
    authorization_id: str | None,
    proposal: dict[str, Any],
    rationale: str,
) -> ExecutionRecord:
    """Record a simulated execution. Never launches scanners or invents findings."""
    started = utc_now()
    exec_id = f"aex_dry_{uuid4().hex[:10]}"
    # Deterministic simulated stdout label — not fabricated scanner evidence
    stdout = (
        f"[DRY_RUN_SIMULATION] tool={tool_id}\n"
        f"[DRY_RUN_SIMULATION] arguments={arguments}\n"
        f"[DRY_RUN_SIMULATION] No scanner process launched.\n"
        f"[DRY_RUN_SIMULATION] No findings invented.\n"
    )
    stderr = ""
    artifact_sha = hashlib.sha256(stdout.encode()).hexdigest()
    obs_id = f"obs_dry_{uuid4().hex[:10]}"
    finished = utc_now()
    return ExecutionRecord(
        execution_id=exec_id,
        tool_id=tool_id,
        arguments=dict(arguments),
        fingerprint=fingerprint,
        mode=mode,
        status="DRY_RUN_SIMULATED",
        started_at=started,
        finished_at=finished,
        exit_code=0,
        stdout=stdout,
        stderr=stderr,
        tool_version="SIMULATED",
        observation_id=obs_id,
        artifact_sha256=artifact_sha,
        scanners_executed=False,
        is_simulation=True,
        authorization_id=authorization_id,
        proposal=proposal,
        rationale=rationale,
        error=None,
    )
