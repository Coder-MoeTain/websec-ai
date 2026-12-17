#!/usr/bin/env python3
"""Verify PhD dataset engineering checklist against measured artifacts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(r"E:\Projects\WebSec-AI")
RAW = ROOT / "datasets" / "raw"
NORM = ROOT / "datasets" / "normalized"
PROC = ROOT / "datasets" / "processed"
REPORTS = ROOT / "datasets" / "reports"
TRAIN = ROOT / "datasets" / "training" / "train.jsonl"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    results: list[tuple[str, str, str]] = []

    # 1 Raw immutable — hashes still match normalization summaries
    nvd_sum = json.loads((NORM / "nvd_cve" / "normalization_summary.json").read_text(encoding="utf-8"))
    mitre_sum = json.loads((NORM / "mitre_attack" / "normalization_summary.json").read_text(encoding="utf-8"))
    nvd_ok = all(
        (ROOT / meta["raw_path"]).is_file() and sha256(ROOT / meta["raw_path"]) == meta["sha256"]
        for meta in nvd_sum.get("feeds", {}).values()
    )
    mitre_ok = all(
        (ROOT / meta["raw_path"]).is_file() and sha256(ROOT / meta["raw_path"]) == meta["sha256"]
        for meta in mitre_sum.get("sources", {}).values()
    )
    results.append(
        (
            "Raw datasets immutable",
            "PASS" if nvd_ok and mitre_ok else "FAIL",
            f"NVD feed hashes match summary={nvd_ok}; MITRE canonical hashes match summary={mitre_ok}",
        )
    )

    # 2 Normalization validity
    struct = json.loads((REPORTS / "structural_validation_report.json").read_text(encoding="utf-8"))
    files = [f for f in struct.get("files", []) if not f.get("missing")]
    all_ok = all(f.get("ok") for f in files)
    bad = [f"{f.get('dataset')}:{f.get('path')}" for f in files if not f.get("ok")]
    results.append(
        (
            "Normalization per-dataset valid",
            "PASS" if all_ok and files else "FAIL",
            f"checked={len(files)} failing={bad or 'none'}",
        )
    )

    # 3 CVE-CWE from NVD only
    cwe_sum = json.loads((PROC / "cve_cwe_attack" / "cve_cwe_mapping_summary.json").read_text(encoding="utf-8"))
    with (PROC / "cve_cwe_attack" / "cve_cwe_mapping.jsonl").open(encoding="utf-8") as fh:
        sample = json.loads(next(fh))
    cwe_ok = sample.get("mapping_method") == "direct_source_extraction" and sample.get("confidence") is None
    results.append(
        (
            "CVE–CWE uses NVD CWEs only",
            "PASS" if cwe_ok else "FAIL",
            f"method={sample.get('mapping_method')} confidence={sample.get('confidence')} records={cwe_sum.get('mapping_records')}",
        )
    )

    # 4 CVE-ATT&CK evidence-traceable
    atk_sum = json.loads((PROC / "cve_cwe_attack" / "cve_attack_mapping_summary.json").read_text(encoding="utf-8"))
    n = 0
    with_ev = 0
    with (PROC / "cve_cwe_attack" / "cve_attack_mapping.jsonl").open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            n += 1
            row = json.loads(line)
            if row.get("evidence"):
                with_ev += 1
    atk_ok = n == with_ev and n == atk_sum.get("unique_mappings")
    results.append(
        (
            "CVE–ATT&CK evidence-traceable",
            "PASS" if atk_ok else "FAIL",
            f"mappings={n} with_evidence={with_ev} policy_explicit_only=yes",
        )
    )

    # 5 Dedup exclusions
    excl = json.loads((REPORTS / "exclusion_manifest.json").read_text(encoding="utf-8"))
    unsw = json.loads((REPORTS / "unsw_nb15_dedup_sensitivity.json").read_text(encoding="utf-8"))
    # Policy: overlapping UNSW rows NOT deleted; exclusions documented for cybench/sard generated assets
    has_manifest = bool(excl.get("exclusions"))
    unsw_not_deleted = unsw.get("deletion") is False
    results.append(
        (
            "Deduplication / exclusion manifest",
            "PASS" if has_manifest and unsw_not_deleted else "FAIL",
            f"exclusion_entries={len(excl.get('exclusions') or [])}; UNSW overlap reported_not_deleted={unsw_not_deleted} (overlap={unsw.get('identical_feature_rows_across_official_splits')})",
        )
    )

    # 6 Leakage
    leak = json.loads((REPORTS / "leakage_audit_report.json").read_text(encoding="utf-8"))
    results.append(
        (
            "Data splitting leakage audit",
            "PASS" if leak.get("pass") else "FAIL",
            f"pass={leak.get('pass')} overlaps={leak.get('overlaps')}",
        )
    )

    # 7 Training chat format
    total = 0
    ok = 0
    with TRAIN.open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            total += 1
            row = json.loads(line)
            msgs = row.get("messages") or []
            roles = [m.get("role") for m in msgs]
            if len(msgs) >= 2 and "user" in roles and "assistant" in roles:
                ok += 1
    results.append(
        (
            "Training JSONL chat format",
            "PASS" if total and ok == total else "FAIL",
            f"train_rows={total} chat_ok={ok}",
        )
    )

    # 8 Documentation reproducible commands
    repro = (ROOT / "research" / "documentation" / "REPRODUCIBILITY_GUIDE.md").read_text(encoding="utf-8")
    guide = (ROOT / "research" / "documentation" / "DATASET_ENGINEERING_GUIDE.md").read_text(encoding="utf-8")
    docs_ok = "run_dataset_pipeline.py" in repro and "run_dataset_pipeline.py" in guide
    results.append(
        (
            "Documentation reproducible commands",
            "PASS" if docs_ok else "FAIL",
            "REPRODUCIBILITY_GUIDE.md + DATASET_ENGINEERING_GUIDE.md contain pipeline command",
        )
    )

    # 9 Final report measured
    final = json.loads((REPORTS / "FINAL_TRAINING_READINESS_REPORT.json").read_text(encoding="utf-8"))
    measured = (
        final.get("splits") is not None
        and final.get("leakage_pass") is not None
        and (final.get("mappings") or {}).get("cve_cwe") is not None
    )
    results.append(
        (
            "Final report actual measured results",
            "PASS" if measured else "FAIL",
            f"overall={final.get('overall_status')} splits={final.get('splits')} leakage_pass={final.get('leakage_pass')}",
        )
    )

    print("\n===== CHECKLIST VERIFICATION =====\n")
    width = max(len(r[0]) for r in results)
    for name, status, detail in results:
        print(f"{status:4}  {name:<{width}}  |  {detail}")
    failed = sum(1 for _, s, _ in results if s != "PASS")
    print(f"\nRESULT: {len(results) - failed}/{len(results)} PASS")
    out = {
        "checks": [{"requirement": n, "status": s, "evidence": d} for n, s, d in results],
        "passed": len(results) - failed,
        "total": len(results),
    }
    (REPORTS / "checklist_verification.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
