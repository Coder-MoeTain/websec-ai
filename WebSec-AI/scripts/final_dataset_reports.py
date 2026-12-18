"""Regenerate dataset reports from actual final files (portable paths)."""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from src.constants import CWE_NAMES, LANGUAGES
from src.io_utils import write_json
from src.paths import DATA_DIR, REPORTS_DIR, ROOT, SPLITS_DIR
from src.schema import supervision_allowed

TEN = list(CWE_NAMES)


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    if not path.is_file():
        return rows
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except Exception:
        return str(path).replace("\\", "/")


def matrix(records: list[dict], *, supervised_only: bool = False) -> dict[str, dict[str, int]]:
    out = {lang: {cwe: 0 for cwe in TEN} for lang in LANGUAGES}
    for record in records:
        if supervised_only and not supervision_allowed(record):
            continue
        lang = record.get("language")
        cwe = record.get("cwe_id")
        if lang in out and cwe in out[lang]:
            out[lang][cwe] += 1
    return out


def main() -> None:
    validated = load_jsonl(DATA_DIR / "validated_dataset.jsonl")
    unverified = load_jsonl(DATA_DIR / "unverified.jsonl")
    partial = load_jsonl(DATA_DIR / "partially_verified.jsonl")
    excluded = load_jsonl(DATA_DIR / "excluded.jsonl")
    raw = load_jsonl(DATA_DIR / "raw_dataset.jsonl")
    train = load_jsonl(SPLITS_DIR / "train.jsonl")
    val = load_jsonl(SPLITS_DIR / "validation.jsonl")
    test = load_jsonl(SPLITS_DIR / "test.jsonl")
    held = load_jsonl(SPLITS_DIR / "held.jsonl")
    juliet = load_jsonl(SPLITS_DIR / "external_juliet.jsonl")
    real_world = load_jsonl(SPLITS_DIR / "real_world_cve.jsonl")
    v1 = load_jsonl(DATA_DIR / "v1" / "data" / "validated_dataset.jsonl")
    v2 = load_jsonl(DATA_DIR / "v2" / "records.jsonl")

    csv_rows = 0
    csv_path = DATA_DIR / "dataset.csv"
    if csv_path.is_file():
        with csv_path.open(encoding="utf-8", newline="") as handle:
            csv_rows = sum(1 for _ in csv.DictReader(handle))

    supervised = [r for r in validated if supervision_allowed(r)]
    conflicts = [r for r in validated if r.get("label_conflict")]
    synthetic = [r for r in validated if r.get("synthetic")]
    benchmark = [
        r
        for r in validated
        if r["provenance"]["source"] in {"owasp-benchmark", "owasp-benchmark-python", "nist-sard-juliet", "badass"}
        or r["provenance"].get("benchmark_suite")
    ]
    cve_linked = [
        r
        for r in validated
        if r["provenance"].get("cve_id") or r["provenance"].get("real_world")
    ]

    quality = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "authoritative_counts": {
            "raw_dataset_jsonl": len(raw),
            "normalized_validated_jsonl": len(validated),
            "dataset_csv_rows": csv_rows,
            "csv_matches_validated": csv_rows == len(validated),
            "excluded_jsonl": len(excluded),
            "unverified_jsonl": len(unverified),
            "partially_verified_jsonl": len(partial),
            "v1_validated_immutable": len(v1),
            "v2_records_snapshot": len(v2),
            "doc_count_note": {
                "2697_or_2808_in_docs": "Those figures refer to earlier migrated/v2 snapshots, not the current validated file.",
                "current_validated": len(validated),
            },
        },
        "labels": dict(Counter(r.get("label") for r in validated)),
        "languages": dict(Counter(r["language"] for r in validated)),
        "cwes": dict(Counter(r["cwe_id"] for r in validated)),
        "sources": dict(Counter(r["provenance"]["source"] for r in validated)),
        "verification_status": dict(Counter((r.get("validation") or {}).get("status") for r in validated)),
        "synthetic_count": len(synthetic),
        "benchmark_family_count": len(benchmark),
        "real_world_or_cve_count": len(cve_linked),
        "supervised_allowed": len(supervised),
        "label_conflicts": len(conflicts),
        "conflict_sources": dict(Counter(r["provenance"]["source"] for r in conflicts)),
        "language_x_cwe_validated": matrix(validated),
        "language_x_cwe_supervised": matrix(validated, supervised_only=True),
        "language_x_cwe_train_nonsynthetic": matrix(
            [r for r in train if not r.get("synthetic")], supervised_only=False
        ),
        "splits": {
            "train": len(train),
            "validation": len(val),
            "test": len(test),
            "held": len(held),
            "external_juliet": len(juliet),
            "real_world_cve": len(real_world),
            "partially_verified_split": len(load_jsonl(SPLITS_DIR / "partially_verified.jsonl")),
        },
        "train_by_language": dict(Counter(r["language"] for r in train)),
        "train_nonsynthetic_by_language": dict(
            Counter(r["language"] for r in train if not r.get("synthetic"))
        ),
        "train_by_cwe": dict(Counter(r["cwe_id"] for r in train)),
        "vulnerable_secure": {
            "validated": {
                "vulnerable": sum(1 for r in validated if r.get("label") == 1),
                "secure": sum(1 for r in validated if r.get("label") == 0),
            },
            "supervised": {
                "vulnerable": sum(1 for r in supervised if r.get("label") == 1),
                "secure": sum(1 for r in supervised if r.get("label") == 0),
            },
            "train": {
                "vulnerable": sum(1 for r in train if r.get("label") == 1),
                "secure": sum(1 for r in train if r.get("label") == 0),
            },
        },
        "quality_milestones": _milestones(validated, supervised, train, real_world),
        "collection_failures": _load_json(REPORTS_DIR / "collection_failures.json"),
        "paths": {
            "validated": rel(DATA_DIR / "validated_dataset.jsonl"),
            "csv": rel(DATA_DIR / "dataset.csv"),
            "splits": rel(SPLITS_DIR),
            "reports": rel(REPORTS_DIR),
        },
    }
    write_json(REPORTS_DIR / "dataset_statistics.json", quality)
    write_json(REPORTS_DIR / "language_distribution.json", quality["languages"])
    write_json(REPORTS_DIR / "cwe_distribution.json", quality["cwes"])
    write_json(REPORTS_DIR / "language_cwe_matrix.json", quality["language_x_cwe_validated"])
    write_json(REPORTS_DIR / "language_cwe_matrix_supervised.json", quality["language_x_cwe_supervised"])
    write_json(REPORTS_DIR / "source_distribution.json", quality["sources"])
    write_json(
        REPORTS_DIR / "real_world_benchmark_synthetic.json",
        {
            "real_world_or_cve": len(cve_linked),
            "benchmark_family": len(benchmark),
            "synthetic": len(synthetic),
            "by_source": quality["sources"],
        },
    )
    write_json(
        REPORTS_DIR / "verification_report.json",
        {
            "by_status": quality["verification_status"],
            "partially_verified": len(partial),
            "unverified": len(unverified),
            "supervised_allowed": len(supervised),
            "label_conflicts": len(conflicts),
        },
    )
    write_json(
        REPORTS_DIR / "license_report.json",
        _licenses(validated),
    )
    write_json(
        REPORTS_DIR / "data_leakage_report.json",
        _leakage(train, val, test, held, juliet, real_world),
    )

    verdict = _verdict(quality)
    write_json(REPORTS_DIR / "final_dataset_readiness.json", {**quality, "verdict": verdict})
    (REPORTS_DIR / "dataset_completion_verdict.md").write_text(
        _verdict_md(quality, verdict), encoding="utf-8"
    )
    (REPORTS_DIR / "phase1_authoritative_audit.md").write_text(_audit_md(quality), encoding="utf-8")
    print(json.dumps({"validated": len(validated), "supervised": len(supervised), "verdict": verdict}, indent=2))


def _milestones(validated, supervised, train, real_world) -> dict:
    by_lang_sup = Counter(r["language"] for r in supervised if not r.get("synthetic"))
    by_cwe_sup = Counter(r["cwe_id"] for r in supervised)
    train_lang = Counter(r["language"] for r in train if not r.get("synthetic"))
    gaps = []
    for lang in LANGUAGES:
        if by_lang_sup[lang] < 100:
            gaps.append(f"{lang}: only {by_lang_sup[lang]} non-synthetic supervised records (<100 milestone)")
        if train_lang[lang] < 1:
            gaps.append(f"{lang}: missing from train")
    for cwe in TEN:
        if by_cwe_sup[cwe] < 50:
            gaps.append(f"{cwe}: only {by_cwe_sup[cwe]} supervised records (<50 milestone)")
        has_vuln = any(r["cwe_id"] == cwe and r["label"] == 1 for r in supervised)
        has_secure = any(r["cwe_id"] == cwe and r["label"] == 0 for r in supervised)
        if not has_vuln or not has_secure:
            gaps.append(f"{cwe}: missing vulnerable or secure supervised examples")
    return {
        "non_synthetic_supervised_per_language": dict(by_lang_sup),
        "supervised_per_cwe": dict(by_cwe_sup),
        "train_nonsynthetic_per_language": dict(train_lang),
        "real_world_eval_records": len(real_world),
        "unmet_or_notes": gaps,
    }


def _licenses(records: list[dict]) -> dict:
    counts = Counter()
    missing = 0
    for record in records:
        lic = record.get("provenance", {}).get("license")
        if not lic:
            missing += 1
        else:
            counts[str(lic)] += 1
    return {"by_license": dict(counts), "missing_license": missing}


def _leakage(train, val, test, held, juliet, real_world) -> dict:
    def ids(rows):
        return {r["sample_id"] for r in rows}

    sets = {
        "train": ids(train),
        "validation": ids(val),
        "test": ids(test),
        "external_juliet": ids(juliet),
        "held": ids(held),
        "real_world_cve": ids(real_world),
    }
    overlaps = {}
    names = list(sets)
    for i, left in enumerate(names):
        for right in names[i + 1 :]:
            inter = sets[left] & sets[right]
            if inter and not (
                (left == "held" and right in {"real_world_cve"})
                or (left == "real_world_cve" and right == "held")
            ):
                # real_world rows are also in held/validated by design; record expected overlap
                overlaps[f"{left}∩{right}"] = len(inter)
            elif inter:
                overlaps[f"{left}∩{right}"] = len(inter)
    # in-domain must be disjoint
    in_domain_ok = not (sets["train"] & sets["validation"] or sets["train"] & sets["test"] or sets["validation"] & sets["test"])
    return {
        "in_domain_pairwise_disjoint": in_domain_ok,
        "overlap_counts": overlaps,
        "note": "held and real_world_cve overlap by design (partially_verified CVE pairs are held out of supervised splits).",
    }


def _load_json(path: Path):
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return None


def _verdict(quality: dict) -> dict:
    train_langs = set(quality["train_nonsynthetic_by_language"])
    train_cwes = set(quality["train_by_cwe"])
    blockers = []
    if quality["authoritative_counts"]["csv_matches_validated"] is not True:
        blockers.append("CSV does not match validated JSONL")
    if len(train_langs) < 4:
        blockers.append(f"Train missing non-synthetic languages: {sorted(set(LANGUAGES) - train_langs)}")
    if len(train_cwes) < 10:
        blockers.append(f"Train missing CWEs: {sorted(set(TEN) - train_cwes)}")
    # javascript still thin
    js_train = quality["train_nonsynthetic_by_language"].get("javascript", 0)
    notes = list(quality["quality_milestones"]["unmet_or_notes"])
    if js_train < 50:
        notes.append(f"JavaScript non-synthetic train remains thin ({js_train}).")
    if quality["collection_failures"] and quality["collection_failures"].get("cvefixes", {}).get("status") == "blocked_size":
        notes.append("CVEfixes full dump (~12.7GB) was not imported.")
    if blockers:
        label = "NOT READY"
    elif notes:
        label = "READY FOR CONTROLLED RESEARCH EXPERIMENTS"
    else:
        label = "READY FOR INITIAL FINE-TUNING"
    # Prefer controlled research when real-world track exists but JS thin / CVEfixes missing
    if not blockers and (js_train < 50 or notes):
        label = "READY FOR CONTROLLED RESEARCH EXPERIMENTS"
    if not blockers and js_train >= 16 and len(train_cwes) == 10 and len(train_langs) == 4:
        # Still initial fine-tuning capable, but honesty about limits
        if js_train < 100 or any("milestone" in n for n in notes):
            label = "READY FOR CONTROLLED RESEARCH EXPERIMENTS"
        else:
            label = "READY FOR INITIAL FINE-TUNING"
    return {"label": label, "blockers": blockers, "notes": notes}


def _verdict_md(quality: dict, verdict: dict) -> str:
    lines = [
        "# Dataset completion verdict",
        "",
        f"**{verdict['label']}**",
        "",
        "This verdict is for dataset quality supporting the existing binary retired binary classifier fine-tuning path.",
        "It is not a claim of research-grade completeness or multilingual generalization.",
        "",
        f"- Validated records: {quality['authoritative_counts']['normalized_validated_jsonl']}",
        f"- Supervised allowed: {quality['supervised_allowed']}",
        f"- Label conflicts (supervised withholding): {quality['label_conflicts']}",
        f"- CSV matches validated JSONL: {quality['authoritative_counts']['csv_matches_validated']}",
        f"- Split counts: {quality['splits']}",
        f"- Train non-synthetic by language: {quality['train_nonsynthetic_by_language']}",
        f"- Train CWEs: {quality['train_by_cwe']}",
        f"- Real-world CVE eval track: {quality['splits']['real_world_cve']}",
        f"- v1 immutable snapshot records: {quality['authoritative_counts']['v1_validated_immutable']}",
        f"- Earlier v2 snapshot records: {quality['authoritative_counts']['v2_records_snapshot']}",
        "",
        "## Blockers",
        "",
    ]
    if verdict["blockers"]:
        lines.extend(f"- {b}" for b in verdict["blockers"])
    else:
        lines.append("- None.")
    lines.extend(["", "## Notes / unmet milestones", ""])
    if verdict["notes"]:
        lines.extend(f"- {n}" for n in verdict["notes"])
    else:
        lines.append("- None.")
    lines.append("")
    return "\n".join(lines)


def _audit_md(quality: dict) -> str:
    ac = quality["authoritative_counts"]
    return "\n".join(
        [
            "# Phase 1 — Authoritative dataset audit",
            "",
            "Counts below are from actual files, not documentation.",
            "",
            f"- `data/raw_dataset.jsonl`: {ac['raw_dataset_jsonl']}",
            f"- `data/validated_dataset.jsonl`: {ac['normalized_validated_jsonl']}",
            f"- `data/dataset.csv`: {ac['dataset_csv_rows']} (match={ac['csv_matches_validated']})",
            f"- `data/excluded.jsonl`: {ac['excluded_jsonl']}",
            f"- `data/unverified.jsonl`: {ac['unverified_jsonl']}",
            f"- `data/partially_verified.jsonl`: {ac['partially_verified_jsonl']}",
            f"- `data/v1/.../validated_dataset.jsonl` (immutable): {ac['v1_validated_immutable']}",
            f"- `data/v2/records.jsonl` (prior schema snapshot): {ac['v2_records_snapshot']}",
            "",
            "Documentation mentions of 2,697 or 2,808 refer to earlier migrated/v2 snapshots.",
            f"The current authoritative validated count is **{ac['normalized_validated_jsonl']}**.",
            "",
            f"Languages: {quality['languages']}",
            f"CWEs: {quality['cwes']}",
            f"Sources: {quality['sources']}",
            "",
        ]
    )


if __name__ == "__main__":
    main()
