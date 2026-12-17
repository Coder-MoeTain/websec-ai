"""Audit blinded holdout manifests without loading source, labels, or predictions."""

from __future__ import annotations

import argparse
from datetime import date
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from src.paths import REPORTS_DIR, ROOT

PROTOCOL = ROOT / "config" / "research" / "independent_holdout_v1.json"
IDENTITIES = {"record_id", "repository_id", "project_family", "content_sha256", "clone_group"}
NAMESPACE = "websec-custodian-identities-v1"


def _read(path: Path) -> tuple[dict[str, Any], str]:
    raw = path.read_bytes()
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError(f"{path.name}: expected a JSON object.")
    return obj, hashlib.sha256(raw).hexdigest()


def _manifest(path: Path, protocol_sha: str, role: str) -> tuple[list[dict[str, Any]], str]:
    obj, digest = _read(path)
    keys = {"schema_version", "role", "protocol_sha256", "identity_namespace", "attestation_id", "records"}
    if (set(obj) != keys or obj["schema_version"] != 1 or obj["role"] != role
            or obj["protocol_sha256"] != protocol_sha or obj["identity_namespace"] != NAMESPACE
            or not isinstance(obj["attestation_id"], str) or not obj["attestation_id"].strip()
            or not isinstance(obj["records"], list) or not obj["records"]):
        raise ValueError(f"{role}: invalid or unbound manifest envelope.")
    expected = IDENTITIES | {"observed_on"} | ({"uses"} if role == "reference" else {"spdx_license"})
    records = obj["records"]
    seen = set()
    repo_families: dict[str, str] = {}
    for i, row in enumerate(records, 1):
        if not isinstance(row, dict) or set(row) != expected:
            raise ValueError(f"{role} row {i}: expected blinded provenance fields only.")
        if any(not isinstance(row[key], str) or not re.fullmatch(r"[a-f0-9]{64}", row[key])
               for key in IDENTITIES):
            raise ValueError(f"{role} row {i}: missing canonical identity SHA-256.")
        if not isinstance(row["observed_on"], str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", row["observed_on"]):
            raise ValueError(f"{role} row {i}: missing ISO observation date.")
        date.fromisoformat(row["observed_on"])
        if row["record_id"] in seen:
            raise ValueError(f"{role} row {i}: duplicate record ID.")
        seen.add(row["record_id"])
        if repo_families.setdefault(row["repository_id"], row["project_family"]) != row["project_family"]:
            raise ValueError(f"{role} row {i}: a repository maps to multiple project families.")
        if role == "reference":
            uses = row["uses"]
            if not isinstance(uses, list) or not uses or any(not isinstance(use, str) for use in uses):
                raise ValueError(f"{role} row {i}: missing reference uses.")
        elif not isinstance(row["spdx_license"], str) or not row["spdx_license"].strip():
            raise ValueError(f"{role} row {i}: missing license expression.")
    return records, digest


def audit(protocol: Path, reference: Path | None, candidate: Path | None) -> dict[str, Any]:
    policy, protocol_sha = _read(protocol)
    if policy.get("protocol_id") != "websec-independent-holdout-v1" or set(policy["overlap_keys"]) != IDENTITIES:
        raise ValueError("Unsupported holdout protocol.")
    result: dict[str, Any] = {
        "protocol_id": policy["protocol_id"],
        "protocol_sha256": protocol_sha,
        "status": "BLOCKED",
        "unblinding_authorized": False,
    }
    inputs = {"reference": reference, "candidate": candidate}
    missing = [role for role, path in inputs.items() if path is None or not path.is_file()]
    if missing:
        return {**result, "missing_manifests": missing}
    assert reference is not None and candidate is not None
    known, reference_sha = _manifest(reference, protocol_sha, "reference")
    proposed, candidate_sha = _manifest(candidate, protocol_sha, "candidate")
    uses = {use for row in known for use in row["uses"]}
    required_uses = set(policy["reference_uses"])
    cutoff = max(row["observed_on"] for row in known)
    reference_ids = {key: {row[key] for row in known} for key in IDENTITIES}
    overlaps = {
        key: len(reference_ids[key] & {row[key] for row in proposed})
        for key in sorted(IDENTITIES)
    }
    families = {row["project_family"] for row in proposed}
    candidate_groups: dict[tuple[str, str], set[str]] = {}
    for row in proposed:
        for key in ("content_sha256", "clone_group"):
            candidate_groups.setdefault((key, row[key]), set()).add(row["project_family"])
    violations = {
        "missing_reference_uses": sorted(required_uses - uses),
        "unknown_reference_uses": sorted(uses - required_uses),
        "rows_not_strictly_later": sum(row["observed_on"] <= cutoff for row in proposed),
        "reference_overlap": overlaps,
        "candidate_groups_crossing_families": sum(len(values) > 1 for values in candidate_groups.values()),
        "project_family_shortfall": max(0, policy["candidate_min_project_families"] - len(families)),
    }
    if not any(value for key, value in violations.items() if key != "reference_overlap") and not any(overlaps.values()):
        result["status"] = "ELIGIBLE_FOR_CUSTODIAN_REVIEW"
    return {
        **result,
        "reference_sha256": reference_sha,
        "candidate_sha256": candidate_sha,
        "reference_cutoff": cutoff,
        "reference_records": len(known),
        "candidate_records": len(proposed),
        "candidate_project_families": len(families),
        "violations": violations,
        "scope": "Manifest checks only; identity, completeness, licenses, and label review require independent attestation.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", type=Path, default=PROTOCOL)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--output", type=Path, default=REPORTS_DIR / "research" / "holdout_gate.json")
    args = parser.parse_args()
    try:
        report = audit(args.protocol, args.reference, args.candidate)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(report, indent=2) + "\n")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"Holdout gate failed: {exc}\n")
    print(f"{report['status']}: {args.output}")
    if report["status"] == "BLOCKED":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
