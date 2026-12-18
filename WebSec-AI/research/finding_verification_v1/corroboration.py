"""Evidence corroboration matrix and state transitions (offline)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from research.finding_verification_v1.duplicates import CROSS_TOOL_HYPOTHESES
from research.finding_verification_v1.evidence import EvidenceClass
from research.finding_verification_v1.states import FindingState, assert_transition


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _cross_partners(
    f: dict[str, Any], all_findings: list[dict[str, Any]]
) -> tuple[str | None, list[str]]:
    o = f["original"]
    for hyp, spec in CROSS_TOOL_HYPOTHESES.items():
        partners: list[str] = []
        if o.get("scanner_source") == "zap_passive_or_active":
            if o.get("alert") not in spec.get("zap_titles", set()):
                continue
            for other in all_findings:
                if other["normalized_finding_id"] == f["normalized_finding_id"]:
                    continue
                if other["original"].get("scanner_source") != "nuclei_scan":
                    continue
                if not other.get("raw_nuclei_attached"):
                    continue
                tid = other["original"].get("template_id")
                if tid not in spec.get("nuclei_templates", set()):
                    continue
                wanted = spec.get("nuclei_matchers") or set()
                m = other.get("matcher_or_evidence_type")
                if wanted and m not in wanted:
                    continue
                partners.append(other["normalized_finding_id"])
        elif o.get("scanner_source") == "nuclei_scan":
            if not f.get("raw_nuclei_attached"):
                continue
            tid = o.get("template_id")
            if tid not in spec.get("nuclei_templates", set()):
                continue
            wanted = spec.get("nuclei_matchers") or set()
            m = f.get("matcher_or_evidence_type")
            if wanted and m not in wanted:
                continue
            for other in all_findings:
                if other["original"].get("scanner_source") != "zap_passive_or_active":
                    continue
                if other["original"].get("alert") in spec.get("zap_titles", set()):
                    partners.append(other["normalized_finding_id"])
        if partners:
            return hyp, partners
    return None, []


def build_corroboration_and_states(
    normalized: dict[str, Any],
    *,
    provenance: list[dict[str, Any]],
    nmap_observation_id: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    findings = normalized["findings"]
    prov_by_idx = {p["index"]: p for p in provenance}

    matrix_rows: list[dict[str, Any]] = []
    transitions: list[dict[str, Any]] = []
    review_rows: list[dict[str, Any]] = []

    def record_transition(
        fid: str,
        src: FindingState,
        dst: FindingState,
        *,
        actor: str,
        reason: str,
        evidence_refs: list[str],
    ) -> FindingState:
        assert_transition(src, dst, actor=actor)
        transitions.append(
            {
                "timestamp": _utc(),
                "normalized_finding_id": fid,
                "from_state": src.value,
                "to_state": dst.value,
                "actor": actor,
                "reason": reason,
                "evidence_refs": evidence_refs,
            }
        )
        return dst

    for idx, f in enumerate(findings):
        fid = f["normalized_finding_id"]
        o = f["original"]
        p = prov_by_idx.get(idx, {})
        provenance_ok = bool(p.get("provenance_ok", False))
        art = f["artifact_reference"].get("artifact_sha256")
        obs = f["observation_reference"].get("observation_id")

        state = FindingState.OBSERVED
        state = record_transition(
            fid,
            FindingState.OBSERVED,
            FindingState.CANDIDATE,
            actor="scanner_import",
            reason="imported_from_phase8_candidate_findings",
            evidence_refs=[art or "", obs or ""],
        )

        questions = {
            "1_artifact_supports_finding": None,
            "2_target_endpoint_consistent": None,
            "3_evidence_specific": None,
            "4_independent_supporting": None,
            "5_contradictory": None,
            "6_reproducible_from_saved": None,
            "7_scanner_assumptions_documented": None,
            "8_conclusion_stronger_than_evidence": None,
        }
        evidence_classes: list[dict[str, Any]] = []

        if not provenance_ok:
            state = record_transition(
                fid,
                state,
                FindingState.EVIDENCE_UNAVAILABLE,
                actor="integrity_audit",
                reason=";".join(p.get("reasons") or ["provenance_failed"]),
                evidence_refs=[art or "", obs or ""],
            )
            evidence_classes.append(
                {
                    "class": EvidenceClass.UNAVAILABLE.value,
                    "ref": art,
                    "note": "missing_or_corrupt_provenance",
                }
            )
            questions["1_artifact_supports_finding"] = False
            questions["6_reproducible_from_saved"] = False
        else:
            # Same scanner alert + raw output = one evidence chain
            if f.get("raw_zap_attached") or f.get("raw_nuclei_attached"):
                evidence_classes.append(
                    {
                        "class": EvidenceClass.DIRECT_SUPPORT.value,
                        "ref": art,
                        "note": "raw_scanner_output_attached_to_candidate",
                    }
                )
                questions["1_artifact_supports_finding"] = True
                questions["3_evidence_specific"] = True
                questions["6_reproducible_from_saved"] = True
            elif o.get("scanner_source") == "nuclei_scan" and not f.get("raw_nuclei_attached"):
                evidence_classes.append(
                    {
                        "class": EvidenceClass.INSUFFICIENT.value,
                        "ref": art,
                        "note": "inflated_candidate_without_distinct_raw_row",
                    }
                )
                questions["1_artifact_supports_finding"] = False
                questions["3_evidence_specific"] = False
                questions["6_reproducible_from_saved"] = False
            else:
                evidence_classes.append(
                    {
                        "class": EvidenceClass.INDIRECT_SUPPORT.value,
                        "ref": art,
                        "note": "artifact_present_but_alert_not_rehydrated_from_parsed_report",
                    }
                )
                questions["1_artifact_supports_finding"] = True
                questions["6_reproducible_from_saved"] = True

            asset_ok = (f.get("normalized_asset") or "").startswith("http://127.0.0.1:3000")
            questions["2_target_endpoint_consistent"] = asset_ok

            # Nmap supports asset ID only — never independent app-vuln corroboration
            if nmap_observation_id:
                evidence_classes.append(
                    {
                        "class": EvidenceClass.INDIRECT_SUPPORT.value,
                        "ref": nmap_observation_id,
                        "note": "nmap_supports_asset_identification_only_not_app_vuln",
                    }
                )

            hyp, partners = _cross_partners(f, findings)
            questions["4_independent_supporting"] = bool(partners)
            questions["5_contradictory"] = False
            questions["7_scanner_assumptions_documented"] = True  # passive/safe known
            # Passive header absence != confirmed exploitable vuln
            questions["8_conclusion_stronger_than_evidence"] = False

            if partners:
                for partner in partners:
                    evidence_classes.append(
                        {
                            "class": EvidenceClass.DIRECT_SUPPORT.value,
                            "ref": partner,
                            "note": f"independent_cross_scanner_hypothesis:{hyp}",
                        }
                    )
                # cookie_samesite is related, not full corroboration
                if hyp == "cookie_samesite_related":
                    state = record_transition(
                        fid,
                        state,
                        FindingState.HUMAN_REVIEW_REQUIRED,
                        actor="corroboration_engine",
                        reason="related_samesite_claims_need_human_judgment",
                        evidence_refs=partners + [art or ""],
                    )
                else:
                    state = record_transition(
                        fid,
                        state,
                        FindingState.CORROBORATED,
                        actor="corroboration_engine",
                        reason=f"independent_scanner_agreement:{hyp}",
                        evidence_refs=partners + [art or ""],
                    )
                    state = record_transition(
                        fid,
                        state,
                        FindingState.HUMAN_REVIEW_REQUIRED,
                        actor="corroboration_engine",
                        reason="corroborated_still_requires_human_before_confirmed",
                        evidence_refs=partners + [art or ""],
                    )
            elif o.get("scanner_source") == "nuclei_scan" and not f.get("raw_nuclei_attached"):
                state = record_transition(
                    fid,
                    state,
                    FindingState.INCONCLUSIVE,
                    actor="corroboration_engine",
                    reason="duplicate_inflated_row_without_distinct_raw_evidence",
                    evidence_refs=[art or ""],
                )
            else:
                # Single-scanner direct evidence → human review, not corroborated
                if any(e["class"] == EvidenceClass.DIRECT_SUPPORT.value for e in evidence_classes):
                    # HSTS on plaintext HTTP is a special inconclusive impact case
                    if f.get("matcher_or_evidence_type") == "strict-transport-security":
                        state = record_transition(
                            fid,
                            state,
                            FindingState.INCONCLUSIVE,
                            actor="corroboration_engine",
                            reason="hsts_claim_on_plaintext_http_localhost_impact_unclear_from_artifacts",
                            evidence_refs=[art or ""],
                        )
                    else:
                        state = record_transition(
                            fid,
                            state,
                            FindingState.HUMAN_REVIEW_REQUIRED,
                            actor="corroboration_engine",
                            reason="single_scanner_direct_evidence_needs_human_review",
                            evidence_refs=[art or ""],
                        )
                else:
                    state = record_transition(
                        fid,
                        state,
                        FindingState.INCONCLUSIVE,
                        actor="corroboration_engine",
                        reason="insufficient_specific_evidence",
                        evidence_refs=[art or ""],
                    )

        independent = [
            e for e in evidence_classes if "independent_cross_scanner" in (e.get("note") or "")
        ]
        matrix_rows.append(
            {
                "normalized_finding_id": fid,
                "original_finding_id": o.get("finding_id"),
                "scanner": o.get("scanner_source"),
                "final_state": state.value,
                "questions": questions,
                "evidence": evidence_classes,
                "independent_corroboration": bool(independent),
                "same_chain_not_independent": True,
                "nmap_not_app_vuln_corroboration": True,
                "confirmed": False,
            }
        )

        review_rows.append(
            {
                "normalized_finding_id": fid,
                "original_finding_id": o.get("finding_id"),
                "state": state.value,
                "normalized_category": f.get("normalized_category"),
                "normalized_title": f.get("normalized_title"),
                "scanner": o.get("scanner_source"),
                "artifact_sha256": art,
                "observation_id": obs,
                "endpoint": f.get("normalized_endpoint"),
                "human_reviewed": False,
                "confirmed": False,
                "note": "CONFIRMED remains human-review-only",
            }
        )

    matrix = {
        "n_findings": len(matrix_rows),
        "n_corroborated_state_reached": sum(
            1 for r in matrix_rows if r["final_state"] in ("CORROBORATED", "HUMAN_REVIEW_REQUIRED")
            and r["independent_corroboration"]
        ),
        "n_independent_corroboration": sum(1 for r in matrix_rows if r["independent_corroboration"]),
        "n_confirmed": 0,
        "rows": matrix_rows,
        "rules": [
            "Same scanner alert + raw output is one evidence chain.",
            "Multi-alert same scanner/template family is not automatic independent corroboration.",
            "Nmap supports asset identification only.",
            "Model cannot set CONFIRMED.",
        ],
    }
    return matrix, transitions, review_rows


def build_blinded_queue(review_rows: list[dict[str, Any]], normalized: dict[str, Any]) -> list[dict[str, Any]]:
    by_id = {f["normalized_finding_id"]: f for f in normalized["findings"]}
    queue = []
    for r in review_rows:
        if r["state"] not in (
            FindingState.HUMAN_REVIEW_REQUIRED.value,
            FindingState.CORROBORATED.value,
            FindingState.INCONCLUSIVE.value,
        ):
            # still queue evidence-available non-inflated for completeness? Spec says human-review queue
            if r["state"] == FindingState.EVIDENCE_UNAVAILABLE.value:
                continue
            if r["state"] == FindingState.INCONCLUSIVE.value and by_id[r["normalized_finding_id"]].get(
                "raw_nuclei_attached"
            ) is False and by_id[r["normalized_finding_id"]]["original_scanner_name"] == "nuclei_scan":
                continue  # skip inflated dups from blinded queue noise
        f = by_id[r["normalized_finding_id"]]
        if f["original_scanner_name"] == "nuclei_scan" and not f.get("raw_nuclei_attached"):
            continue
        queue.append(
            {
                "review_item_id": f"hrq_{r['normalized_finding_id']}",
                "hypothesis": f.get("normalized_title"),
                "normalized_category": f.get("normalized_category"),
                "target_asset": f.get("normalized_asset"),
                "endpoint": f.get("normalized_endpoint"),
                "scanner_name": f.get("original_scanner_name"),
                "original_raw_alert": f.get("original_raw_alert"),
                "scanner_rule_or_template": f.get("scanner_template_or_rule_id"),
                "matcher_or_evidence_type": f.get("matcher_or_evidence_type"),
                "artifact_reference": f.get("artifact_reference"),
                "observation_reference": f.get("observation_reference"),
                "original_severity": f.get("original_severity"),
                "instructions": (
                    "Review only the provided scanner evidence and artifact references. "
                    "Choose one label: TRUE_POSITIVE, FALSE_POSITIVE, INCONCLUSIVE, "
                    "DUPLICATE, INSUFFICIENT_EVIDENCE. Provide reviewer_rationale. "
                    "Do not invent CVE/CWE/versions."
                ),
                "allowed_labels": [
                    "TRUE_POSITIVE",
                    "FALSE_POSITIVE",
                    "INCONCLUSIVE",
                    "DUPLICATE",
                    "INSUFFICIENT_EVIDENCE",
                ],
                "reviewer_label": None,
                "reviewer_rationale": None,
                # Explicitly omit model confidence/verdict
            }
        )
    return queue
