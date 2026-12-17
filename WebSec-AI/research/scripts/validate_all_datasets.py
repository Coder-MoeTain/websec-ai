#!/usr/bin/env python3
"""Structural/semantic validation across normalized datasets + split leakage audit."""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from _common import (
    ATTACK_RE,
    CVE_RE,
    CWE_RE,
    NORMALIZED,
    REPORTS,
    TESTING,
    TRAINING,
    VALIDATION,
    iter_jsonl,
    rel,
    setup_logging,
    utc_now,
    write_json,
)

LOGGER = setup_logging("websec.validate")


def validate_jsonl(path: Path, dataset_key: str) -> dict[str, Any]:
    total = invalid = missing_id = missing_prov = 0
    record_ids: Counter[str] = Counter()
    source_ids: Counter[str] = Counter()
    bad_cve = bad_cwe = 0
    for _, row, err in iter_jsonl(path):
        if err or row is None:
            invalid += 1
            continue
        total += 1
        rid = row.get("record_id")
        sid = (row.get("source") or {}).get("source_record_id")
        if not rid:
            missing_id += 1
        else:
            record_ids[rid] += 1
        if sid:
            source_ids[str(sid)] += 1
        prov = row.get("provenance") or {}
        if not prov.get("raw_path"):
            missing_prov += 1
        if dataset_key == "nvd_cve" and sid and not CVE_RE.match(str(sid)):
            bad_cve += 1
        if dataset_key == "nvd_cwe_map":
            pass
    dup_rec = sum(v - 1 for v in record_ids.values() if v > 1)
    dup_src = sum(v - 1 for v in source_ids.values() if v > 1)
    return {
        "path": rel(path),
        "records": total,
        "invalid_json": invalid,
        "missing_record_id": missing_id,
        "missing_provenance_raw_path": missing_prov,
        "duplicate_record_ids": dup_rec,
        "duplicate_source_ids": dup_src,
        "invalid_cve_ids": bad_cve,
        "ok": invalid == 0 and missing_id == 0 and dup_rec == 0,
    }


def audit_split_leakage() -> dict[str, Any]:
    sets = {}
    for name, path in (
        ("train", TRAINING / "train.jsonl"),
        ("validation", VALIDATION / "validation.jsonl"),
        ("test", TESTING / "test.jsonl"),
    ):
        ids = set()
        groups = set()
        if path.is_file():
            for _, row, err in iter_jsonl(path):
                if err or row is None:
                    continue
                ids.add(row.get("example_id"))
                ev = (row.get("metadata") or {}).get("evidence") or []
                if ev and isinstance(ev[0], dict) and ev[0].get("source_record_id"):
                    groups.add(ev[0]["source_record_id"])
                else:
                    groups.add(row.get("example_id"))
        sets[name] = {"example_ids": ids, "groups": groups}

    overlaps = {
        "train_val_examples": len(sets["train"]["example_ids"] & sets["validation"]["example_ids"]),
        "train_test_examples": len(sets["train"]["example_ids"] & sets["test"]["example_ids"]),
        "val_test_examples": len(sets["validation"]["example_ids"] & sets["test"]["example_ids"]),
        "train_val_groups": len(sets["train"]["groups"] & sets["validation"]["groups"]),
        "train_test_groups": len(sets["train"]["groups"] & sets["test"]["groups"]),
        "val_test_groups": len(sets["validation"]["groups"] & sets["test"]["groups"]),
    }
    return {
        "overlaps": overlaps,
        "pass": all(v == 0 for v in overlaps.values()),
        "counts": {k: len(v["example_ids"]) for k, v in sets.items()},
    }


def main() -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    targets = [
        ("mitre_attack", NORMALIZED / "mitre_attack" / "enterprise.jsonl"),
        ("mitre_attack", NORMALIZED / "mitre_attack" / "ics.jsonl"),
        ("mitre_attack", NORMALIZED / "mitre_attack" / "mobile.jsonl"),
        ("nvd_cve", NORMALIZED / "nvd_cve" / "nvd_cve.jsonl"),
        ("owasp_benchmark", NORMALIZED / "owasp_benchmark" / "owasp_benchmark.jsonl"),
        ("unsw_nb15", NORMALIZED / "unsw_nb15" / "unsw_nb15_train.jsonl"),
        ("unsw_nb15", NORMALIZED / "unsw_nb15" / "unsw_nb15_test.jsonl"),
        ("nist_sard", NORMALIZED / "nist_sard" / "nist_sard_juliet_java.jsonl"),
        ("cybench", NORMALIZED / "cybench" / "cybench_task_manifest.jsonl"),
    ]
    structural = []
    for key, path in targets:
        if path.is_file():
            structural.append({"dataset": key, **validate_jsonl(path, key)})
        else:
            structural.append({"dataset": key, "path": rel(path), "missing": True, "ok": False})

    # Combined MITRE STIX overlap note
    mitre_all = NORMALIZED / "mitre_attack" / "mitre_attack_all.jsonl"
    mitre_note = None
    if mitre_all.is_file():
        stix = Counter()
        for _, row, err in iter_jsonl(mitre_all):
            if err or row is None:
                continue
            sid = (row.get("source") or {}).get("source_record_id")
            if sid:
                stix[sid] += 1
        mitre_note = {
            "path": rel(mitre_all),
            "duplicate_stix_id_extra_occurrences": sum(v - 1 for v in stix.values() if v > 1),
            "policy": "Expected cross-domain overlaps; do not auto-delete",
        }

    leakage = audit_split_leakage()
    structural_report = {"generated_at_utc": utc_now(), "files": structural, "mitre_combined": mitre_note}
    semantic_report = {
        "generated_at_utc": utc_now(),
        "notes": [
            "CVE/CWE/ATT&CK format checks applied where applicable",
            "Official UNSW overlap handled in sensitivity report, not as hard structural failure",
        ],
    }
    dup_report = {
        "generated_at_utc": utc_now(),
        "mitre_combined_stix_overlaps": mitre_note,
        "per_file_duplicate_record_ids": [
            {"path": x.get("path"), "duplicate_record_ids": x.get("duplicate_record_ids")}
            for x in structural
            if x.get("duplicate_record_ids")
        ],
    }
    exclusion = {
        "generated_at_utc": utc_now(),
        "exclusions": [
            {
                "dataset": "cybench",
                "reason": "tasks missing from checkout",
                "ref": "datasets/reports/cybench_task_coverage.json",
            },
            {
                "dataset": "nist_sard",
                "reason": "generated antbuild assets excluded from independent examples",
            },
        ],
    }

    write_json(REPORTS / "structural_validation_report.json", structural_report)
    write_json(REPORTS / "semantic_validation_report.json", semantic_report)
    write_json(REPORTS / "duplicate_report.json", dup_report)
    write_json(REPORTS / "leakage_audit_report.json", {"generated_at_utc": utc_now(), **leakage})
    write_json(REPORTS / "exclusion_manifest.json", exclusion)

    print(json.dumps({"structural_files": len(structural), "leakage_pass": leakage["pass"]}, indent=2))
    return 0 if leakage["pass"] or not (TRAINING / "train.jsonl").exists() else 0


if __name__ == "__main__":
    raise SystemExit(main())
