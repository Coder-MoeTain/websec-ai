"""Phase 1 authoritative dataset audit from actual files."""
from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"


def count_jsonl(path: Path) -> dict:
    if not path.exists():
        return {"exists": False, "path": str(path.relative_to(ROOT))}
    physical = nonempty = parsed = malformed = 0
    ids: list[str] = []
    hashes: list[str] = []
    structs: list[str] = []
    by_lang: Counter = Counter()
    by_cwe: Counter = Counter()
    by_label: Counter = Counter()
    by_synth: Counter = Counter()
    by_bench: Counter = Counter()
    by_verify: Counter = Counter()
    by_source: Counter = Counter()
    by_supervision: Counter = Counter()
    conflict = 0
    cve_linked = 0
    real_world = 0
    eligible = 0
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            physical += 1
            line = line.strip()
            if not line:
                continue
            nonempty += 1
            try:
                r = json.loads(line)
                parsed += 1
            except Exception:
                malformed += 1
                continue
            sid = r.get("sample_id") or r.get("id")
            if sid:
                ids.append(str(sid))
            code = r.get("code") or r.get("source_code") or ""
            hashes.append(hashlib.sha256(code.encode("utf-8", errors="replace")).hexdigest())
            norm = re.sub(r"\s+", " ", code.strip())
            structs.append(hashlib.sha256(norm.encode()).hexdigest())
            lang = (r.get("language") or "unknown").lower()
            by_lang[lang] += 1
            cwe = r.get("cwe_id") or r.get("original_cwe_id") or "unknown"
            if isinstance(cwe, list):
                cwe = ",".join(map(str, cwe)) if cwe else "unknown"
            by_cwe[str(cwe)] += 1
            lab = r.get("binary_label")
            if lab is None:
                lab = r.get("label")
            by_label[str(lab)] += 1
            by_synth[bool(r.get("synthetic"))] += 1
            by_bench[bool(r.get("benchmark"))] += 1
            by_verify[str(r.get("verification_status") or r.get("label_status") or "n/a")] += 1
            by_source[str(r.get("source_name") or r.get("source") or "unknown")] += 1
            if r.get("label_conflict") or r.get("verification_status") == "conflicting":
                conflict += 1
            if r.get("supervision_allowed") is True:
                eligible += 1
            by_supervision[str(r.get("supervision_allowed"))] += 1
            ref = str(r.get("source_reference") or "")
            if r.get("cve_id") or r.get("cve") or "CVE-" in ref:
                cve_linked += 1
            if r.get("real_world"):
                real_world += 1
    id_counts = Counter(ids)
    hash_counts = Counter(hashes)
    struct_counts = Counter(structs)
    return {
        "exists": True,
        "path": str(path.relative_to(ROOT)).replace("\\", "/"),
        "physical_lines": physical,
        "nonempty_lines": nonempty,
        "parsed": parsed,
        "malformed": malformed,
        "unique_ids": len(set(ids)),
        "duplicate_id_values": sum(1 for c in id_counts.values() if c > 1),
        "exact_dup_groups": sum(1 for c in hash_counts.values() if c > 1),
        "exact_dup_extra_recs": sum(c - 1 for c in hash_counts.values() if c > 1),
        "struct_dup_groups": sum(1 for c in struct_counts.values() if c > 1),
        "struct_dup_extra_recs": sum(c - 1 for c in struct_counts.values() if c > 1),
        "by_lang": dict(by_lang.most_common()),
        "by_cwe": dict(by_cwe.most_common()),
        "by_label": dict(by_label),
        "synthetic": {str(k): v for k, v in by_synth.items()},
        "benchmark": {str(k): v for k, v in by_bench.items()},
        "verification": dict(by_verify.most_common()),
        "by_source": dict(by_source.most_common(25)),
        "supervision_allowed": dict(by_supervision),
        "eligible_supervised": eligible,
        "conflicting_flagged": conflict,
        "cve_linked": cve_linked,
        "real_world": real_world,
    }


def count_csv(path: Path) -> dict:
    if not path.exists():
        return {"exists": False, "path": str(path.relative_to(ROOT))}
    with path.open(encoding="utf-8", errors="replace", newline="") as fh:
        rows = list(csv.DictReader(fh))
    return {
        "exists": True,
        "path": str(path.relative_to(ROOT)).replace("\\", "/"),
        "rows": len(rows),
        "cols": list(rows[0].keys()) if rows else [],
    }


def dir_listing(path: Path) -> dict:
    if not path.exists():
        return {"exists": False}
    files = sorted(p.relative_to(path).as_posix() for p in path.rglob("*") if p.is_file())
    return {"exists": True, "file_count": len(files), "files_sample": files[:40]}


def main() -> None:
    files = [
        DATA / "raw_dataset.jsonl",
        DATA / "normalized_dataset.jsonl",
        DATA / "validated_dataset.jsonl",
        DATA / "excluded.jsonl",
        DATA / "unverified.jsonl",
        DATA / "validation_failures.jsonl",
        DATA / "malformed.jsonl",
        DATA / "splits" / "train.jsonl",
        DATA / "splits" / "validation.jsonl",
        DATA / "splits" / "test.jsonl",
        DATA / "splits" / "held.jsonl",
        DATA / "splits" / "external_juliet.jsonl",
        DATA / "splits" / "cross_project_train.jsonl",
        DATA / "splits" / "cross_project_validation.jsonl",
        DATA / "splits" / "cross_project_test.jsonl",
        DATA / "v1" / "data" / "validated_dataset.jsonl",
        DATA / "v1" / "data" / "raw_dataset.jsonl",
        DATA / "v2" / "records.jsonl",
    ]
    out: dict = {"jsonl": {}, "csv": {}, "dirs": {}, "manifests": {}}
    for f in files:
        out["jsonl"][str(f.relative_to(ROOT)).replace("\\", "/")] = count_jsonl(f)
    for f in [DATA / "dataset.csv", DATA / "dataset_index.csv"]:
        out["csv"][str(f.relative_to(ROOT)).replace("\\", "/")] = count_csv(f)
    for d in [
        DATA / "v1",
        DATA / "v2",
        DATA / "external",
        DATA / "raw",
        DATA / "splits" / "cross_language",
        ROOT / "reports",
    ]:
        out["dirs"][str(d.relative_to(ROOT)).replace("\\", "/")] = dir_listing(d)

    for m in [
        DATA / "source_manifest.json",
        DATA / "collect_summary.json",
        DATA / "splits" / "split_manifest.json",
        ROOT / "reports" / "coverage_collection.json",
        ROOT / "reports" / "dataset_quality_report.json",
        ROOT / "reports" / "dataset_statistics.json",
    ]:
        if m.exists():
            try:
                data = json.loads(m.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    summary = {k: data[k] for k in list(data)[:30]}
                else:
                    summary = {"type": type(data).__name__, "len": len(data)}
                out["manifests"][str(m.relative_to(ROOT)).replace("\\", "/")] = {
                    "exists": True,
                    "summary": summary,
                }
            except Exception as exc:
                out["manifests"][str(m.relative_to(ROOT)).replace("\\", "/")] = {
                    "exists": True,
                    "error": str(exc),
                }
        else:
            out["manifests"][str(m.relative_to(ROOT)).replace("\\", "/")] = {"exists": False}

    # Consistency checks
    val = out["jsonl"].get("data/validated_dataset.jsonl", {})
    csv_rows = out["csv"].get("data/dataset.csv", {}).get("rows")
    out["consistency"] = {
        "validated_parsed": val.get("parsed"),
        "dataset_csv_rows": csv_rows,
        "csv_matches_validated": csv_rows == val.get("parsed"),
        "train_val_test_sum": sum(
            out["jsonl"][f"data/splits/{s}.jsonl"].get("parsed", 0)
            for s in ("train", "validation", "test")
        ),
        "v1_validated": out["jsonl"].get("data/v1/data/validated_dataset.jsonl", {}).get("parsed"),
        "v2_records": out["jsonl"].get("data/v2/records.jsonl", {}).get("parsed"),
    }

    out_path = ROOT / "reports" / "phase1_authoritative_audit.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out["consistency"], indent=2))
    print("Wrote", out_path)
    # compact table
    print("\nFILE COUNTS:")
    for k, v in out["jsonl"].items():
        if v.get("exists"):
            print(f"  {k}: parsed={v['parsed']} unique_ids={v['unique_ids']} exact_extra={v['exact_dup_extra_recs']}")


if __name__ == "__main__":
    main()
