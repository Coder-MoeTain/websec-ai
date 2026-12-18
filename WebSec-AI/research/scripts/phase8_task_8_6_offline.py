"""
Task 8.6 — Offline finding verification and evidence corroboration.

No scanners, no HTTP, no GPU. Does not overwrite Phase 7 or original Phase 8 reports.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.finding_verification_v1.corroboration import (  # noqa: E402
    build_blinded_queue,
    build_corroboration_and_states,
)
from research.finding_verification_v1.duplicates import analyze_duplicates  # noqa: E402
from research.finding_verification_v1.integrity import audit_pilot_artifacts  # noqa: E402
from research.finding_verification_v1.normalize import normalize_candidates  # noqa: E402
from research.finding_verification_v1.states import FindingState, assert_transition  # noqa: E402

PILOT = ROOT / "datasets" / "reports" / "phase8" / "real_autonomous_pilot"
OBS = ROOT / "datasets" / "artifacts" / "observation_layer_v1" / "phase8_real_pilot_01"
OUT = ROOT / "datasets" / "reports" / "phase8" / "task_8_6"
ASMT = "asmt_phase8_real_pilot_01"


def _sha_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _write_json(path: Path, obj: object) -> None:
    _write(path, json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    # Snapshot that original pilot reports are untouched after we finish
    pilot_files = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in PILOT.iterdir()
        if p.is_file()
    }

    audit = audit_pilot_artifacts(PILOT, OBS, assessment_id=ASMT)
    candidates = json.loads((PILOT / "candidate_findings.json").read_text(encoding="utf-8"))
    manifest = json.loads((PILOT / "scanner_artifact_manifest.json").read_text(encoding="utf-8"))
    nmap_obs = next(
        (a["observation_id"] for a in manifest["artifacts"] if a["tool_id"] == "nmap_scan"),
        None,
    )

    normalized = normalize_candidates(candidates["candidates"], pilot_dir=PILOT)
    dup = analyze_duplicates(normalized)
    matrix, transitions, review_rows = build_corroboration_and_states(
        normalized,
        provenance=audit["candidate_provenance"],
        nmap_observation_id=nmap_obs,
    )
    blinded = build_blinded_queue(review_rows, normalized)

    # Manifest linking normalized findings → artifact/observation
    link_manifest = {
        "assessment_id": ASMT,
        "target": "http://127.0.0.1:3000",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "entries": [
            {
                "normalized_finding_id": f["normalized_finding_id"],
                "original_finding_id": f["original_scanner_finding_id"],
                "scanner": f["original_scanner_name"],
                "artifact_sha256": f["artifact_reference"]["artifact_sha256"],
                "observation_id": f["observation_reference"]["observation_id"],
                "cas_ref": f["artifact_reference"]["cas_ref"],
            }
            for f in normalized["findings"]
        ],
    }

    # Metrics
    states = [r["state"] for r in review_rows]
    from collections import Counter

    state_counts = Counter(states)
    n_direct = sum(
        1
        for row in matrix["rows"]
        if any(e["class"] == "DIRECT_SUPPORT" for e in row["evidence"])
        and row["final_state"] != "EVIDENCE_UNAVAILABLE"
    )
    # Prefer findings with raw attach for "sufficient direct evidence"
    n_sufficient_direct = sum(
        1
        for f, row in zip(normalized["findings"], matrix["rows"])
        if (f.get("raw_zap_attached") or f.get("raw_nuclei_attached"))
        and row["final_state"] not in ("EVIDENCE_UNAVAILABLE",)
    )
    n_incomplete = sum(
        1
        for f in normalized["findings"]
        if f["original_scanner_name"] == "nuclei_scan" and not f.get("raw_nuclei_attached")
    )
    n_indep = matrix["n_independent_corroboration"]
    n_hrq = sum(1 for r in review_rows if r["state"] == "HUMAN_REVIEW_REQUIRED")
    n_contradicted = sum(1 for row in matrix["rows"] if row["questions"].get("5_contradictory"))

    metrics = {
        "original_candidate_count": candidates["n_candidates"],
        "distinct_normalized_hypotheses": dup["n_distinct_hypotheses_conservative"],
        "exact_duplicates_extra_rows": dup["n_exact_duplicate_extra_rows"],
        "nuclei_unattached_inflated_rows": dup.get("n_nuclei_unattached_inflated_rows", 0),
        "potential_cross_tool_duplicate_groups": dup["n_cross_tool_hypothesis_groups"],
        "evidence_complete_findings": n_sufficient_direct,
        "evidence_incomplete_findings": n_incomplete + audit["n_candidates_evidence_unavailable"],
        "independently_corroborated_findings": n_indep,
        "contradicted_findings": n_contradicted,
        "human_review_ready_findings": len(blinded),
        "human_reviewed_findings": 0,
        "confirmed_findings": 0,
        "state_counts": dict(state_counts),
        "precision": None,
        "recall": None,
        "precision_recall_note": (
            "Not calculated: no independent human-reviewed ground truth. "
            "Scanner alerts are not counted as true positives."
        ),
        "intact_provenance_count": audit["n_candidates_intact_provenance"],
        "pilot_files_sha256_before": pilot_files,
    }

    # --- Write reports (new directory only) ---
    _write(
        OUT / "artifact_integrity_audit.md",
        "# Task 8.6 — Artifact integrity audit\n\n"
        "Offline audit of Phase 8 real autonomous pilot artifacts. "
        "Original pilot reports were not modified.\n\n"
        f"- Executions OK: **{audit['all_executions_ok']}**\n"
        f"- Candidates with intact provenance: "
        f"**{audit['n_candidates_intact_provenance']}/{audit['n_candidates']}**\n"
        f"- Secondary artifacts: `{json.dumps(audit['secondary_artifacts'])}`\n\n"
        "## Execution integrity\n\n"
        "```json\n"
        + json.dumps(audit["execution_integrity"], indent=2)
        + "\n```\n\n"
        "## Candidate provenance summary\n\n"
        f"- Intact: {audit['n_candidates_intact_provenance']}\n"
        f"- EVIDENCE_UNAVAILABLE if failed: {audit['n_candidates_evidence_unavailable']}\n",
    )
    _write_json(OUT / "finding_normalization.json", normalized)
    _write_json(OUT / "duplicate_analysis.json", dup)
    _write_json(OUT / "evidence_corroboration_matrix.json", matrix)
    _write(
        OUT / "finding_state_transitions.jsonl",
        "\n".join(json.dumps(t, ensure_ascii=False) for t in transitions) + "\n",
    )
    _write_json(
        OUT / "candidate_findings_review.json",
        {
            "n": len(review_rows),
            "confirmed": 0,
            "human_reviewed": 0,
            "findings": review_rows,
            "link_manifest": link_manifest,
        },
    )
    _write(
        OUT / "human_review_queue_blinded.jsonl",
        "\n".join(json.dumps(q, ensure_ascii=False) for q in blinded) + "\n",
    )
    _write(
        OUT / "human_review_instructions.md",
        """# Human review instructions (Task 8.6)

## Scope

Authorized lab only: `http://127.0.0.1:3000/`.

This queue is **blinded**: it omits model confidence, model verdicts, and
model-generated correctness claims.

## What you receive

- Finding hypothesis (normalized title/category)
- Target asset and endpoint
- Original scanner name and raw alert / template id
- Artifact SHA-256 and observation id references
- Neutral label set

## Labels (choose exactly one)

| Label | Meaning |
|---|---|
| TRUE_POSITIVE | Evidence supports the claimed issue on this asset |
| FALSE_POSITIVE | Evidence shows the alert is incorrect or not applicable |
| INCONCLUSIVE | Evidence is ambiguous |
| DUPLICATE | Same underlying issue as another review item |
| INSUFFICIENT_EVIDENCE | Cannot decide from saved artifacts alone |

Always fill `reviewer_rationale`.

## Rules

- Do **not** invent CVE, CWE, versions, exploitability, or business impact.
- Do **not** mark CONFIRMED in this queue file; confirmation is a separate
  authorized human workflow after review labels exist.
- Passive missing-header / cookie-flag alerts are configuration observations,
  not automatic proof of exploitability.
- Same scanner family alerts are not independent confirmation of each other.
""",
    )
    _write_json(OUT / "finding_metrics.json", metrics)
    _write(
        OUT / "limitations.md",
        """# Task 8.6 limitations

- Offline only: no new scanners, HTTP requests, or GPU inference.
- Candidate list contains inflated Nuclei rows (28 listed vs 14 raw nuclei lines);
  extras are exact-duplicate / incomplete evidence.
- Cross-tool corroboration is limited to conservative hypothesis matches
  (headers/cookies/SRI); related-but-distinct CSP cases remain separate.
- Nmap does not corroborate application vulnerabilities.
- No human reviews were executed in this task → 0 CONFIRMED, precision/recall withheld.
- Passive scanner assumptions (what “missing header” means) are documented at a
  high level but full plugin/template source text is not re-litigated here.
- Claims that require live re-testing, authenticated deep inspection, or
  exploitability proof cannot be verified from saved artifacts alone.
""",
    )

    # Research answers
    answers = {
        "1_intact_provenance": audit["n_candidates_intact_provenance"],
        "2_exact_duplicates_extra_rows": dup["n_exact_duplicate_extra_rows"],
        "3_distinct_hypotheses": dup["n_distinct_hypotheses_conservative"],
        "4_sufficient_direct_evidence": n_sufficient_direct,
        "5_independent_corroboration": n_indep,
        "6_require_human_review": n_hrq,
        "7_unverifiable_from_artifacts": [
            "Exploitability / attacker success",
            "Business impact",
            "CVE/CWE assignment without authoritative mapping in artifacts",
            "Whether HSTS absence matters on plaintext HTTP localhost",
            "Whether informational ZAP session/auth identifiers are true vulnerabilities",
            "Live reproducibility beyond saved response snippets",
        ],
        "8_principal_remaining_limitation": (
            "No independent human-reviewed ground truth; CONFIRMED and precision/recall "
            "remain blocked until authorized human review completes."
        ),
        "layers": {
            "scanner_detection": candidates["n_candidates"],
            "evidence_interpretation": "normalization + matrix questions",
            "corroboration": n_indep,
            "human_confirmation": 0,
        },
    }

    _write(
        OUT / "task_8_6_final_report.md",
        "# Task 8.6 — Finding verification and evidence corroboration\n\n"
        "## Explicit statement\n\n"
        "This task is **offline evidence analysis and human-review preparation only**. "
        "No finding is CONFIRMED. No new scanners or HTTP requests were executed.\n\n"
        "## Research answers\n\n"
        "```json\n"
        + json.dumps(answers, indent=2)
        + "\n```\n\n"
        "## Metrics\n\n"
        "```json\n"
        + json.dumps(metrics, indent=2)
        + "\n```\n\n"
        "## Distinctions\n\n"
        "| Layer | Result |\n|---|---|\n"
        f"| Scanner detection | {candidates['n_candidates']} candidates |\n"
        f"| Distinct hypotheses (conservative) | {dup['n_distinct_hypotheses_conservative']} |\n"
        f"| Independent corroboration | {n_indep} |\n"
        f"| Human-reviewed | 0 |\n"
        f"| Confirmed | 0 |\n\n"
        "## Stop\n\n"
        "Task 8.6 complete. Do not start Task 8.7 without separate approval.\n",
    )
    _write_json(OUT / "normalized_finding_manifest.json", link_manifest)

    # Verify pilot files unchanged
    after = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in PILOT.iterdir()
        if p.is_file()
    }
    if after != pilot_files:
        raise RuntimeError("Phase 8 pilot reports were modified; aborting claim of non-overwrite")

    # Sanity: CONFIRMED cannot be set by engine
    try:
        assert_transition(FindingState.CANDIDATE, FindingState.CONFIRMED, actor="llm")
        raise RuntimeError("expected human gate")
    except ValueError:
        pass

    print(
        json.dumps(
            {
                "out": str(OUT),
                "intact": audit["n_candidates_intact_provenance"],
                "distinct": dup["n_distinct_hypotheses_conservative"],
                "corroborated": n_indep,
                "hrq": len(blinded),
                "confirmed": 0,
                "pilot_unchanged": True,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
