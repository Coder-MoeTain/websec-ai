"""Phase 8.26 — Finding Verification Engine.

Scanner alerts ≠ confirmed vulnerabilities. Model text is not independent evidence.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from research.autonomous_execution_v1.events import utc_now


def verify_findings(normalized: dict[str, Any]) -> dict[str, Any]:
    findings = list(normalized.get("findings") or [])
    verified: list[dict[str, Any]] = []
    rejected_claims: list[dict[str, Any]] = []
    human_queue: list[dict[str, Any]] = []
    duplicates: list[dict[str, Any]] = []

    # Dedup key: tool + detection_type + target/endpoint
    seen: dict[str, str] = {}
    by_key: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for f in findings:
        # Prefer exact scanner alert identity when present (Phase 9.4);
        # otherwise fall back to type/target/endpoint/title.
        if f.get("scanner_alert_id"):
            key = f"sid|{f.get('tool_id')}|{f.get('scanner_alert_id')}"
        else:
            key = "|".join(
                [
                    str(f.get("detection_type") or ""),
                    str(f.get("target") or ""),
                    str(f.get("endpoint") or ""),
                    str(f.get("title") or ""),
                ]
            )
        by_key[key].append(f)
        if key in seen:
            f2 = dict(f)
            f2["verification_status"] = "DUPLICATE"
            f2["duplicate_of"] = seen[key]
            duplicates.append(f2)
            continue
        seen[key] = f["finding_id"]

        row = dict(f)
        has_obs = bool(f.get("observation_reference"))
        has_art = bool(f.get("raw_evidence_reference"))
        evidence_ok = has_obs and has_art

        if not evidence_ok:
            row["verification_status"] = "UNSUPPORTED_CLAIM"
            rejected_claims.append(row)
            continue

        if f.get("is_simulation"):
            row["verification_status"] = "CANDIDATE"
            row["note"] = "simulation_output_is_not_confirmation"
            human_queue.append(
                {
                    "finding_id": row["finding_id"],
                    "reason": "simulation_requires_human_or_live_corroboration",
                }
            )
        elif f.get("source_kind") == "AI_CODE_REVIEW":
            # Model text is not independent evidence, whatever its severity.
            row["verification_status"] = "HUMAN_REVIEW_REQUIRED"
            human_queue.append({"finding_id": row["finding_id"], "reason": "ai_code_review"})
        elif str(f.get("severity") or "").lower() in {"high", "critical"}:
            row["verification_status"] = "HUMAN_REVIEW_REQUIRED"
            human_queue.append({"finding_id": row["finding_id"], "reason": "high_severity"})
        else:
            row["verification_status"] = "EVIDENCE_SUPPORTED"

        # Never auto HUMAN_CONFIRMED
        if row.get("verification_status") == "HUMAN_CONFIRMED":
            row["verification_status"] = "HUMAN_REVIEW_REQUIRED"
        verified.append(row)

    # Cross-scanner corroboration: same detection_type across ≥2 tools
    type_tools: dict[str, set[str]] = defaultdict(set)
    for f in verified:
        type_tools[str(f.get("detection_type"))].add(str(f.get("tool_id")))
    corroborated = []
    for f in verified:
        tools = type_tools.get(str(f.get("detection_type")) or "", set())
        if len(tools) >= 2:
            f = dict(f)
            f["corroborated"] = True
            f["corroborating_tools"] = sorted(tools)
            if f["verification_status"] == "EVIDENCE_SUPPORTED":
                f["verification_status"] = "CORROBORATED"
            corroborated.append(f["finding_id"])

    return {
        "schema_version": "websec_phase8_26_verification_v1.0.0",
        "created_at": utc_now(),
        "n_input": len(findings),
        "n_verified_rows": len(verified),
        "n_duplicates": len(duplicates),
        "n_rejected_unsupported": len(rejected_claims),
        "n_human_queue": len(human_queue),
        "n_corroborated": len(set(corroborated)),
        "findings": verified,
        "duplicates": duplicates,
        "rejected_unsupported_claims": rejected_claims,
        "human_review_queue": human_queue,
        "model_claim_is_not_confirmation": True,
        "auto_human_confirmed": False,
    }
