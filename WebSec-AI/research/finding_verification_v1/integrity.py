"""Offline artifact integrity checks for Phase 8 pilot outputs."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class IntegrityResult:
    ok: bool
    kind: str
    path: str | None
    expected_sha256: str | None
    actual_sha256: str | None
    detail: str


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def cas_path(obs_root: Path, sha256: str) -> Path:
    sha = sha256.lower().removeprefix("cas:sha256:")
    return obs_root / "cas" / sha[:2] / sha[2:4] / sha


def observation_path(obs_root: Path, assessment_id: str, observation_id: str) -> Path:
    return (
        obs_root
        / "assessments"
        / assessment_id
        / "observations"
        / f"{observation_id}.json"
    )


def verify_cas_blob(obs_root: Path, sha256: str) -> IntegrityResult:
    sha = sha256.lower().removeprefix("cas:sha256:")
    path = cas_path(obs_root, sha)
    if not path.exists():
        return IntegrityResult(
            False, "cas_blob", str(path), sha, None, "missing_cas_blob"
        )
    actual = sha256_file(path)
    if actual != sha:
        return IntegrityResult(
            False, "cas_blob", str(path), sha, actual, "cas_hash_mismatch"
        )
    return IntegrityResult(True, "cas_blob", str(path), sha, actual, "ok")


def verify_observation(
    obs_root: Path, assessment_id: str, observation_id: str
) -> IntegrityResult:
    path = observation_path(obs_root, assessment_id, observation_id)
    if not path.exists():
        return IntegrityResult(
            False, "observation", str(path), None, None, "missing_observation"
        )
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        return IntegrityResult(
            False, "observation", str(path), None, None, f"invalid_json:{e}"
        )
    oid = data.get("observation_id") or data.get("id")
    if oid and oid != observation_id:
        return IntegrityResult(
            False,
            "observation",
            str(path),
            None,
            None,
            f"observation_id_mismatch:{oid}",
        )
    return IntegrityResult(True, "observation", str(path), None, None, "ok")


def audit_pilot_artifacts(
    pilot_dir: Path,
    obs_root: Path,
    *,
    assessment_id: str = "asmt_phase8_real_pilot_01",
) -> dict[str, Any]:
    """Audit execution logs, raw outputs, CAS, observations, candidate provenance."""
    results: list[dict[str, Any]] = []
    manifest_path = pilot_dir / "scanner_artifact_manifest.json"
    candidates_path = pilot_dir / "candidate_findings.json"
    exec_log = pilot_dir / "real_execution_log.jsonl"

    if not manifest_path.exists():
        raise FileNotFoundError(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    by_sha: dict[str, dict[str, Any]] = {}
    by_obs: dict[str, dict[str, Any]] = {}
    for art in manifest.get("artifacts", []):
        sha = art["artifact_sha256"]
        oid = art["observation_id"]
        by_sha[sha] = art
        by_obs[oid] = art
        cas = verify_cas_blob(obs_root, sha)
        obs = verify_observation(obs_root, assessment_id, oid)
        stdout = pilot_dir / "raw" / f"{art['execution_id']}_{art['tool_id']}.stdout.bin"
        stderr = pilot_dir / "raw" / f"{art['execution_id']}_{art['tool_id']}.stderr.bin"
        meta = pilot_dir / "raw" / f"{art['execution_id']}_{art['tool_id']}.meta.json"
        stdout_ok = IntegrityResult(False, "stdout", str(stdout), art.get("stdout_sha256"), None, "missing")
        if stdout.exists():
            actual = sha256_file(stdout)
            stdout_ok = IntegrityResult(
                actual == art.get("stdout_sha256"),
                "stdout",
                str(stdout),
                art.get("stdout_sha256"),
                actual,
                "ok" if actual == art.get("stdout_sha256") else "stdout_hash_mismatch",
            )
        results.append(
            {
                "tool_id": art["tool_id"],
                "execution_id": art["execution_id"],
                "observation_id": oid,
                "artifact_sha256": sha,
                "cas": cas.__dict__,
                "observation": obs.__dict__,
                "stdout": stdout_ok.__dict__,
                "stderr_present": stderr.exists(),
                "meta_present": meta.exists(),
                "ok": cas.ok and obs.ok and stdout_ok.ok,
            }
        )

    # Parsed secondary artifacts (not CAS primary, but useful)
    secondary = {
        "zap_passive_report.json": (pilot_dir / "raw" / "zap_passive_report.json").exists(),
        "nuclei_findings.jsonl": (pilot_dir / "raw" / "nuclei_findings.jsonl").exists(),
        "real_execution_log.jsonl": exec_log.exists(),
        "candidate_findings.json": candidates_path.exists(),
    }

    candidates = json.loads(candidates_path.read_text(encoding="utf-8"))["candidates"]
    cand_audit = []
    intact = 0
    for i, c in enumerate(candidates):
        sha = c.get("artifact_sha256")
        oid = c.get("observation_id")
        reasons = []
        if not sha or sha not in by_sha:
            reasons.append("artifact_sha256_not_in_manifest")
        if not oid or oid not in by_obs:
            reasons.append("observation_id_not_in_manifest")
        if sha and oid and sha in by_sha and oid in by_obs:
            if by_sha[sha]["observation_id"] != oid:
                reasons.append("observation_artifact_mismatch")
        if sha:
            cas = verify_cas_blob(obs_root, sha)
            if not cas.ok:
                reasons.append(cas.detail)
        if oid:
            obs = verify_observation(obs_root, assessment_id, oid)
            if not obs.ok:
                reasons.append(obs.detail)
        ok = not reasons
        if ok:
            intact += 1
        cand_audit.append(
            {
                "index": i,
                "finding_id": c.get("finding_id"),
                "scanner_source": c.get("scanner_source"),
                "artifact_sha256": sha,
                "observation_id": oid,
                "provenance_ok": ok,
                "reasons": reasons,
                "status_if_fail": None if ok else "EVIDENCE_UNAVAILABLE",
            }
        )

    return {
        "pilot_dir": str(pilot_dir),
        "obs_root": str(obs_root),
        "assessment_id": assessment_id,
        "n_executions": len(manifest.get("artifacts", [])),
        "execution_integrity": results,
        "secondary_artifacts": secondary,
        "n_candidates": len(candidates),
        "n_candidates_intact_provenance": intact,
        "n_candidates_evidence_unavailable": len(candidates) - intact,
        "candidate_provenance": cand_audit,
        "all_executions_ok": all(r["ok"] for r in results),
        "all_candidates_intact": intact == len(candidates),
    }
