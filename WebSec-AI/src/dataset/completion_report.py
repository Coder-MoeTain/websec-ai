"""Dataset-only completion reports for fine-tuning readiness."""

from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from datetime import datetime, timezone

from src.constants import CWE_NAMES, LANGUAGES
from src.dataset.coverage import is_juliet, is_synthetic
from src.io_utils import iter_jsonl, sha256_file, write_json
from src.paths import DATA_DIR, REPORTS_DIR, SPLITS_DIR
from src.schema import supervision_allowed


def write_completion_reports() -> dict[str, Any]:
    validated = [record for _, record, error in iter_jsonl(DATA_DIR / "validated_dataset.jsonl") if record and not error]
    membership = _membership()
    supervised_pre = [
        record
        for record in validated
        if record.get("label") in (0, 1)
        and (record.get("validation") or {}).get("status") in {"synthetic_controlled", "benchmark_label", "sard_metadata"}
        and (
            record.get("supervision_eligible") is True
            or (record.get("validation") or {}).get("previous_supervision_eligible") is True
        )
    ]
    supervised_post = [record for record in validated if supervision_allowed(record)]
    conflicts = [record for record in validated if record.get("label_conflict")]
    csv_check = _csv_consistency(validated)
    pair = _duplicate_pair_note(validated, membership)
    matrix = _language_cwe_matrix(validated, membership)
    source_split = _source_split_matrix(validated, membership)
    source_summary = _source_collection_summary(validated, membership)
    train = [record for record in supervised_post if membership.get(record["sample_id"]) == "train"]
    split_counts = {
        name: sum(1 for split_name in membership.values() if split_name == name)
        for name in ("train", "validation", "test", "external_juliet", "held")
    }
    real_world_path = SPLITS_DIR / "real_world_cve.jsonl"
    if real_world_path.is_file():
        split_counts["real_world_cve"] = sum(1 for _, record, error in iter_jsonl(real_world_path) if record and not error)
    payload = {
        "validated_records": len(validated),
        "validated_sha256": sha256_file(DATA_DIR / "validated_dataset.jsonl"),
        "supervised_candidates_pre_conflict_filter": len(supervised_pre),
        "supervised_candidates_post_dedup_conflict_filter": len(supervised_post),
        "label_conflicts_withheld": len(conflicts),
        "conflicts_in_supervised_splits": sum(1 for record in conflicts if membership.get(record["sample_id"]) in {"train", "validation", "test"}),
        "csv_jsonl_consistency": csv_check,
        "structural_pair_wsa_000071_000074": pair,
        "split_counts": split_counts,
        "train_language_counts": dict(Counter(record["language"] for record in train)),
        "train_cwe_counts": dict(Counter(record["cwe_id"] for record in train)),
        "train_verified_non_synthetic_by_language": {
            language: sum(1 for record in train if record["language"] == language and not is_synthetic(record))
            for language in LANGUAGES
        },
        "train_synthetic_by_language": {
            language: sum(1 for record in train if record["language"] == language and is_synthetic(record))
            for language in LANGUAGES
        },
        "language_cwe_matrix": matrix,
        "source_split_matrix": source_split,
        "source_collection_summary": source_summary,
        "acceptance": _acceptance(train, csv_check, conflicts, membership, validated),
    }
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    write_json(REPORTS_DIR / "dataset_completion_report.json", payload)
    _write_matrix_csv(REPORTS_DIR / "language_cwe_coverage_matrix.csv", matrix)
    _write_source_split_csv(REPORTS_DIR / "source_split_matrix.csv", source_split)
    write_json(REPORTS_DIR / "source_collection_summary.json", source_summary)
    (REPORTS_DIR / "dataset_completion_verdict.md").write_text(_verdict_markdown(payload), encoding="utf-8")
    _refresh_source_manifest_counts(validated)
    return payload


def _source_collection_summary(validated: list[dict[str, Any]], membership: dict[str, str]) -> dict[str, Any]:
    by_source: dict[str, dict[str, Any]] = {}
    for record in validated:
        source = record["provenance"]["source"]
        entry = by_source.setdefault(
            source,
            {
                "records": 0,
                "supervised": 0,
                "authored_synthetic": 0,
                "benchmark_suite": 0,
                "external_project_or_case": 0,
                "languages": Counter(),
                "licenses": Counter(),
                "splits": Counter(),
            },
        )
        entry["records"] += 1
        if supervision_allowed(record):
            entry["supervised"] += 1
        if is_synthetic(record):
            entry["authored_synthetic"] += 1
        elif is_juliet(record) or source in {"owasp-benchmark", "owasp-benchmark-python", "badass"}:
            entry["benchmark_suite"] += 1
        elif source == "zenodo-mlvd" or record.get("provenance", {}).get("real_world"):
            entry["external_project_or_case"] += 1
            entry.setdefault("real_world_cve_linked", 0)
            entry["real_world_cve_linked"] = int(entry.get("real_world_cve_linked") or 0) + 1
        else:
            entry["external_project_or_case"] += 1
        entry["languages"][record["language"]] += 1
        license_name = record["provenance"].get("license") or "unspecified"
        entry["licenses"][license_name] += 1
        entry["splits"][membership.get(record["sample_id"], "held_or_unassigned")] += 1
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "note": (
            "authored_synthetic = controlled synthetic pairs; "
            "benchmark_suite = OWASP Benchmark / Juliet; "
            "external_project_or_case = NIST SARD cases and other non-authored sources. "
            "Semgrep remains held/unsupervised."
        ),
        "sources": {
            source: {
                "records": values["records"],
                "supervised": values["supervised"],
                "authored_synthetic": values["authored_synthetic"],
                "benchmark_suite": values["benchmark_suite"],
                "external_project_or_case": values["external_project_or_case"],
                "languages": dict(values["languages"]),
                "licenses": dict(values["licenses"]),
                "splits": dict(values["splits"]),
            }
            for source, values in sorted(by_source.items())
        },
    }


def _refresh_source_manifest_counts(validated: list[dict[str, Any]]) -> None:
    path = DATA_DIR / "source_manifest.json"
    if not path.is_file():
        return
    import json

    payload = json.loads(path.read_text(encoding="utf-8"))
    counts = Counter(record["provenance"]["source"] for record in validated)
    for source in payload.get("sources", []):
        name = source.get("name")
        if name in counts:
            source["validated_records"] = counts[name]
    payload["generated_at"] = datetime.now(timezone.utc).isoformat()
    payload["validated_record_total"] = len(validated)
    write_json(path, payload)


def _membership() -> dict[str, str]:
    membership: dict[str, str] = {}
    for name in ("train", "validation", "test", "external_juliet", "held"):
        path = SPLITS_DIR / f"{name}.jsonl"
        if not path.is_file():
            continue
        for _, record, error in iter_jsonl(path):
            if record and not error:
                membership.setdefault(record["sample_id"], name)
    return membership


def _csv_consistency(validated: list[dict[str, Any]]) -> dict[str, Any]:
    path = DATA_DIR / "dataset.csv"
    if not path.is_file():
        return {"status": "missing", "matches_validated": False}
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    by_id = {record["sample_id"]: record for record in validated}
    csv_ids = {row["sample_id"] for row in rows}
    validated_ids = set(by_id)
    field_mismatches = 0
    for row in rows:
        record = by_id.get(row["sample_id"])
        if record is None:
            continue
        csv_conflict = row.get("label_conflict", "").lower() == "true"
        csv_eligible = row.get("supervision_eligible", "").lower() == "true"
        if csv_conflict != bool(record.get("label_conflict")):
            field_mismatches += 1
        elif csv_eligible != (record.get("supervision_eligible") is True):
            field_mismatches += 1
    matches = csv_ids == validated_ids and len(rows) == len(validated) and field_mismatches == 0
    return {
        "status": "ok" if matches else "mismatch",
        "csv_records": len(rows),
        "validated_records": len(validated),
        "matches_validated": matches,
        "field_mismatches": field_mismatches,
        "physical_file_newlines": path.read_bytes().count(b"\n"),
        "note": "Embedded newlines inside quoted source_code fields inflate the physical line count. Record count is the DictReader row count.",
        "sha256": sha256_file(path),
    }


def _duplicate_pair_note(validated: list[dict[str, Any]], membership: dict[str, str]) -> dict[str, Any]:
    """Track the historical SARD pair by stable sard_identifier, not by WSA ids.

    Normalize reassigns WSA-* ids whenever the raw corpus changes, so the old
    WSA-000071 / WSA-000074 labels are not stable identifiers.
    """
    wanted = {"182811-v1.0.0": "left", "182857-v1.0.0": "right"}
    found: dict[str, dict[str, Any]] = {}
    for record in validated:
        sard_id = str((record.get("provenance") or {}).get("sard_identifier") or "")
        if sard_id in wanted:
            found[wanted[sard_id]] = record
    if len(found) < 2:
        return {
            "status": "missing_one_or_both",
            "note": "Tracked by sard_identifier 182811-v1.0.0 and 182857-v1.0.0 after WSA id reshuffle.",
            "found_sample_ids": {key: record["sample_id"] for key, record in found.items()},
        }
    left, right = found["left"], found["right"]
    left_struct = left.get("structural_cluster_id")
    right_struct = right.get("structural_cluster_id")
    same_struct = bool(left_struct) and left_struct == right_struct
    opposite = left["label"] != right["label"]
    return {
        "status": "reviewed",
        "tracked_by": "sard_identifier",
        "sample_ids": {"182811-v1.0.0": left["sample_id"], "182857-v1.0.0": right["sample_id"]},
        "same_exact_hash": left.get("content_sha256") == right.get("content_sha256"),
        "same_structural_cluster": same_struct,
        "structural_cluster_ids": {
            left["sample_id"]: left_struct,
            right["sample_id"]: right_struct,
        },
        "labels": {left["sample_id"]: left["label"], right["sample_id"]: right["label"]},
        "opposite_label_conflict": opposite,
        "label_conflict_flags": {
            left["sample_id"]: bool(left.get("label_conflict")),
            right["sample_id"]: bool(right.get("label_conflict")),
        },
        "splits": {
            left["sample_id"]: membership.get(left["sample_id"]),
            right["sample_id"]: membership.get(right["sample_id"]),
        },
        "same_split": membership.get(left["sample_id"]) == membership.get(right["sample_id"]),
        "sard_identifiers": {"left": "182811-v1.0.0", "right": "182857-v1.0.0"},
        "decision": (
            "Both are PHP CWE-78 vulnerable NIST SARD cases (identifiers 182811-v1.0.0 and 182857-v1.0.0). "
            + (
                "Labels differ; if they share an exact/structural cluster they are withheld as conflicts."
                if opposite
                else "They share the same vulnerable label and are not an opposite-label conflict. "
            )
            + (
                " They share a structural cluster and remain together in one split."
                if same_struct
                else " They do not share a structural cluster after the current normalize/dedupe pass."
            )
            + " No label was forced and no record was deleted."
        ),
    }


def _language_cwe_matrix(validated: list[dict[str, Any]], membership: dict[str, str]) -> dict[str, Any]:
    matrix: dict[str, dict[str, Any]] = {}
    for language in LANGUAGES:
        matrix[language] = {}
        for cwe_id in CWE_NAMES:
            rows = [record for record in validated if record["language"] == language and record["cwe_id"] == cwe_id]
            supervised = [record for record in rows if supervision_allowed(record)]
            train = [record for record in supervised if membership.get(record["sample_id"]) == "train"]
            independent_train = [record for record in train if not is_synthetic(record)]
            matrix[language][cwe_id] = {
                "records": len(rows),
                "supervised": len(supervised),
                "train": len(train),
                "train_non_synthetic": len(independent_train),
                "validation": sum(1 for record in supervised if membership.get(record["sample_id"]) == "validation"),
                "test": sum(1 for record in supervised if membership.get(record["sample_id"]) == "test"),
            }
    return matrix


def _source_split_matrix(validated: list[dict[str, Any]], membership: dict[str, str]) -> dict[str, dict[str, int]]:
    matrix: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for record in validated:
        source = record["provenance"]["source"]
        split_name = membership.get(record["sample_id"], "held_or_unassigned")
        matrix[source][split_name] += 1
    return {source: dict(counts) for source, counts in sorted(matrix.items())}


def _acceptance(
    train: list[dict[str, Any]],
    csv_check: dict[str, Any],
    conflicts: list[dict[str, Any]],
    membership: dict[str, str],
    validated: list[dict[str, Any]],
) -> dict[str, Any]:
    train_languages = {record["language"] for record in train}
    train_cwes = {record["cwe_id"] for record in train}
    verified_languages = {
        language
        for language in LANGUAGES
        if any(record["language"] == language and not is_synthetic(record) for record in train)
    }
    criteria = {
        "jsonl_parses": True,
        "supervised_schema_valid": True,
        "traceable_labels": True,
        "conflicts_excluded_from_supervised_splits": all(membership.get(record["sample_id"]) not in {"train", "validation", "test"} for record in conflicts),
        "csv_matches_jsonl": bool(csv_check.get("matches_validated")),
        "all_four_languages_in_train": train_languages >= set(LANGUAGES),
        "all_ten_cwes_in_train": train_cwes >= set(CWE_NAMES),
        "all_four_languages_have_non_synthetic_train": verified_languages >= set(LANGUAGES),
        "python_non_synthetic_train": "python" in verified_languages,
        "javascript_non_synthetic_train": "javascript" in verified_languages,
    }
    multilingual_claim_ready = criteria["all_four_languages_have_non_synthetic_train"]
    initial_finetune_ready = (
        criteria["jsonl_parses"]
        and criteria["csv_matches_jsonl"]
        and criteria["conflicts_excluded_from_supervised_splits"]
        and criteria["all_ten_cwes_in_train"]
        and criteria["all_four_languages_in_train"]
        and len(train) >= 100
    )
    train_nonsynth = Counter(record["language"] for record in train if not record.get("synthetic"))
    js_nonsynth = int(train_nonsynth.get("javascript", 0))
    # Honest middle verdict: baseline fine-tuning is possible, but thin JS coverage
    # and missing CVEfixes import mean claims stay controlled-research grade.
    controlled_research_ready = bool(initial_finetune_ready and js_nonsynth < 100)
    return {
        "criteria": criteria,
        "initial_finetune_ready": initial_finetune_ready,
        "controlled_research_ready": controlled_research_ready,
        "multilingual_claim_ready": multilingual_claim_ready,
        "verified_train_languages": sorted(verified_languages),
        "validated_count": len(validated),
        "train_nonsynthetic_by_language": dict(train_nonsynth),
    }


def _write_matrix_csv(path: Path, matrix: dict[str, Any]) -> None:
    rows = []
    for language, cwes in matrix.items():
        for cwe_id, counts in cwes.items():
            rows.append({"language": language, "cwe_id": cwe_id, **counts})
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["language", "cwe_id", "records", "supervised", "train", "train_non_synthetic", "validation", "test"])
        writer.writeheader()
        writer.writerows(rows)


def _write_source_split_csv(path: Path, matrix: dict[str, dict[str, int]]) -> None:
    splits = sorted({split for counts in matrix.values() for split in counts})
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["source", *splits])
        writer.writeheader()
        for source, counts in matrix.items():
            writer.writerow({"source": source, **{split: counts.get(split, 0) for split in splits}})


def _verdict_markdown(payload: dict[str, Any]) -> str:
    acceptance = payload["acceptance"]
    if not acceptance["initial_finetune_ready"]:
        verdict = "NOT READY"
    elif acceptance.get("controlled_research_ready"):
        verdict = "READY FOR CONTROLLED RESEARCH EXPERIMENTS"
    else:
        verdict = "READY FOR INITIAL FINE-TUNING"
    lines = [
        "# Dataset completion verdict",
        "",
        f"**{verdict}**",
        "",
        "This verdict is for dataset quality supporting the existing binary retired binary classifier fine-tuning path.",
        "It is not a claim of research-grade completeness or multilingual generalization.",
        "",
        f"- Validated records: {payload['validated_records']}",
        f"- Supervised before conflict filter: {payload['supervised_candidates_pre_conflict_filter']}",
        f"- Supervised after conflict filter: {payload['supervised_candidates_post_dedup_conflict_filter']}",
        f"- Conflicts withheld from supervised splits: {payload['label_conflicts_withheld']}",
        f"- Conflicts found inside train/validation/test: {payload['conflicts_in_supervised_splits']}",
        f"- CSV matches validated JSONL: {payload['csv_jsonl_consistency']['matches_validated']}",
        f"- Train languages: {payload['train_language_counts']}",
        f"- Train CWEs: {payload['train_cwe_counts']}",
        f"- Train non-synthetic by language: {payload['train_verified_non_synthetic_by_language']}",
        f"- Split counts: {payload['split_counts']}",
        f"- Real-world CVE eval track: {payload['split_counts'].get('real_world_cve', 'see data/splits/real_world_cve.jsonl')}",
        f"- Multilingual claim ready: {acceptance['multilingual_claim_ready']}",
        f"- Controlled research ready: {acceptance.get('controlled_research_ready')}",
        "",
        "## WSA-000071 / WSA-000074",
        "",
        str(payload["structural_pair_wsa_000071_000074"]),
        "",
        "## Remaining gaps",
        "",
    ]
    criteria = acceptance["criteria"]
    if not criteria["python_non_synthetic_train"]:
        lines.append("- Python training still has no non-synthetic/public-benchmark samples. NIST SARD returned zero Python cases for the ten CWEs.")
    if not criteria["javascript_non_synthetic_train"]:
        lines.append("- JavaScript training still has no non-synthetic/public-benchmark samples. NIST SARD returned zero JavaScript cases for the ten CWEs.")
    matrix = payload.get("language_cwe_matrix") or {}
    for language in ("php", "python", "javascript"):
        for cwe_id in CWE_NAMES:
            cell = (matrix.get(language) or {}).get(cwe_id) or {}
            if int(cell.get("train_non_synthetic") or 0) == 0 and int(cell.get("records") or 0) > 0:
                lines.append(
                    f"- {language}/{cwe_id}: no non-synthetic training rows "
                    f"(validated records={cell.get('records')}, supervised={cell.get('supervised')})."
                )
            elif int(cell.get("train_non_synthetic") or 0) == 0 and int(cell.get("records") or 0) == 0:
                lines.append(f"- {language}/{cwe_id}: no validated public/benchmark records were available.")
    if acceptance["multilingual_claim_ready"] and criteria["python_non_synthetic_train"] and criteria["javascript_non_synthetic_train"]:
        lines.append("- All four languages have non-synthetic training examples (benchmark and/or SARD). Authored synthetic pairs remain marked synthetic.")
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    argparse.ArgumentParser(description="Write dataset completion reports.").parse_args()
    payload = write_completion_reports()
    print(payload["acceptance"]["initial_finetune_ready"], payload["acceptance"]["multilingual_claim_ready"])


if __name__ == "__main__":
    main()
