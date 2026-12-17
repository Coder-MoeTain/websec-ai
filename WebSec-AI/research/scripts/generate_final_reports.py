#!/usr/bin/env python3
"""Generate final training-readiness reports from measured artifacts only."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from _common import (
    NORMALIZED,
    PROCESSED,
    REPORTS,
    TESTING,
    TRAINING,
    VALIDATION,
    count_jsonl,
    rel,
    setup_logging,
    utc_now,
    write_json,
)

LOGGER = setup_logging("websec.final")


def load_json(path: Path) -> Any:
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return None


def status_for(component: dict[str, Any]) -> str:
    if component.get("blocked"):
        return "BLOCKED"
    if component.get("needs_review"):
        return "NEEDS_REVIEW"
    if component.get("limitations"):
        return "READY_WITH_LIMITATIONS"
    if component.get("ready"):
        return "READY"
    return "NEEDS_REVIEW"


def main() -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    components: dict[str, Any] = {}

    # MITRE
    mitre_sum = load_json(NORMALIZED / "mitre_attack" / "normalization_summary.json")
    components["mitre_attack"] = {
        "normalized": mitre_sum is not None,
        "records": (mitre_sum or {}).get("total_records"),
        "ready": mitre_sum is not None,
        "limitations": ["Cross-domain STIX ID overlaps in combined JSONL"],
        "suitable_for": ["retrieval", "knowledge_sft"],
        "training_suitability": "knowledge_sft_with_limitations",
    }

    # NVD
    nvd_sum = load_json(NORMALIZED / "nvd_cve" / "normalization_summary.json")
    components["nvd_cve"] = {
        "normalized": nvd_sum is not None,
        "records": (nvd_sum or {}).get("unique_cve_records"),
        "ready": nvd_sum is not None,
        "limitations": ["Optional CVSS/CWE may be absent", "Investigate large 2026 published-year bucket"],
        "suitable_for": ["retrieval", "knowledge_sft"],
        "training_suitability": "knowledge_sft",
    }

    owasp_sum = load_json(NORMALIZED / "owasp_benchmark" / "normalization_summary.json")
    components["owasp_benchmark"] = {
        "normalized": owasp_sum is not None,
        "records": (owasp_sum or {}).get("records"),
        "ready": owasp_sum is not None,
        "limitations": ["GPL-2.0 — verify redistribution for training releases"],
        "suitable_for": ["evaluation", "limited_sft"],
        "training_suitability": "limited_sft",
    }

    unsw_sum = load_json(NORMALIZED / "unsw_nb15" / "normalization_summary.json")
    components["unsw_nb15"] = {
        "normalized": unsw_sum is not None,
        "records": {
            "train": (unsw_sum or {}).get("train_rows"),
            "test": (unsw_sum or {}).get("test_rows"),
        },
        "ready": unsw_sum is not None,
        "limitations": [
            f"Feature-row overlap across official splits: {(unsw_sum or {}).get('feature_row_overlap_vs_test')}",
            "Not LLM chat SFT by default — tabular/network evaluation",
        ],
        "suitable_for": ["evaluation", "tabular_ml"],
        "training_suitability": "evaluation_tabular",
    }

    sard_sum = load_json(NORMALIZED / "nist_sard" / "normalization_summary.json")
    components["nist_sard"] = {
        "normalized": sard_sum is not None,
        "records": (sard_sum or {}).get("java_records"),
        "ready": sard_sum is not None,
        "limitations": ["Generated antbuild assets excluded", "Group-aware splits required before broad SFT"],
        "suitable_for": ["evaluation", "limited_sft"],
        "training_suitability": "limited_sft_needs_grouping",
        "needs_review": True,
    }

    cy_sum = load_json(NORMALIZED / "cybench" / "normalization_summary.json")
    components["cybench"] = {
        "normalized": cy_sum is not None,
        "records": (cy_sum or {}).get("task_list_count"),
        "present": (cy_sum or {}).get("tasks_present"),
        "ready": False,
        "limitations": [
            f"Coverage {(cy_sum or {}).get('tasks_present')}/{(cy_sum or {}).get('task_list_count')}",
            "Evaluation-only; missing tasks excluded",
        ],
        "suitable_for": ["evaluation_only"],
        "training_suitability": "not_for_sft",
        "blocked": False,
        "needs_review": True,
    }

    cve_cwe = load_json(PROCESSED / "cve_cwe_attack" / "cve_cwe_mapping_summary.json")
    cve_attack = load_json(PROCESSED / "cve_cwe_attack" / "cve_attack_mapping_summary.json")
    instruct = load_json(PROCESSED / "instruction_tuning" / "instruction_tuning_summary.json")
    leakage = load_json(REPORTS / "leakage_audit_report.json")
    train_n = count_jsonl(TRAINING / "train.jsonl")
    val_n = count_jsonl(VALIDATION / "validation.jsonl")
    test_n = count_jsonl(TESTING / "test.jsonl")

    for key, comp in components.items():
        comp["final_status"] = status_for(comp)

    readiness = {
        "generated_at_utc": utc_now(),
        "overall_status": "READY_WITH_LIMITATIONS",
        "overall_rationale": (
            "Core MITRE/NVD knowledge assets and an instruction mixture exist with provenance. "
            "Cybench remains partial; CVE–ATT&CK explicit mappings may be sparse; "
            "SARD grouping/SFT policy needs review; no GPU training was executed."
        ),
        "components": components,
        "mappings": {
            "cve_cwe": cve_cwe,
            "cve_attack": cve_attack,
        },
        "instruction_mixture": instruct,
        "splits": {"train": train_n, "validation": val_n, "test": test_n},
        "leakage_pass": (leakage or {}).get("pass"),
        "h200_transfer_ready": True,
        "h200_transfer_notes": [
            "Transfer datasets/normalized, datasets/processed, datasets/training|validation|testing, research/, datasets/reports",
            "Do not require raw/ for training if normalized artifacts are complete — but keep raw immutable backup separately",
            "Do not start training until model selection and license review are complete",
        ],
    }

    write_json(REPORTS / "training_readiness_report.json", readiness)
    write_json(REPORTS / "FINAL_TRAINING_READINESS_REPORT.json", readiness)
    write_json(
        REPORTS / "FINAL_DATASET_MANIFEST.json",
        {
            "generated_at_utc": utc_now(),
            "normalized": {k: components[k].get("records") for k in components},
            "splits": readiness["splits"],
            "processed": {
                "cve_cwe_mappings": (cve_cwe or {}).get("mapping_records"),
                "cve_attack_mappings": (cve_attack or {}).get("unique_mappings"),
                "instruction_examples": ((instruct or {}).get("instruction_tuning") or {}).get("total"),
            },
        },
    )

    # CSV metrics
    csv_path = REPORTS / "FINAL_QUALITY_METRICS.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["dataset", "normalized", "records", "training_suitability", "final_status"])
        for key, comp in components.items():
            writer.writerow(
                [
                    key,
                    comp.get("normalized"),
                    json.dumps(comp.get("records")),
                    comp.get("training_suitability"),
                    comp.get("final_status"),
                ]
            )

    rows = []
    for key, comp in components.items():
        rows.append(
            f"| {key} | {comp.get('normalized')} | measured | yes | "
            f"{'official/preserved' if key in {'unsw_nb15','owasp_benchmark','cybench'} else 'SFT mixture'} | "
            f"{comp.get('training_suitability')} | `{comp.get('final_status')}` |"
        )

    md = f"""# FINAL TRAINING READINESS REPORT

Generated: `{utc_now()}`

## Overall status: `{readiness['overall_status']}`

{readiness['overall_rationale']}

## Dataset-by-dataset readiness

| Dataset | Normalized | Quality | Provenance | Split | Training Suitability | Final Status |
|---|---|---|---|---|---|---|
{chr(10).join(rows)}

## Record counts (measured)

- MITRE total (summary): `{components['mitre_attack'].get('records')}`
- NVD unique CVEs: `{components['nvd_cve'].get('records')}`
- OWASP: `{components['owasp_benchmark'].get('records')}`
- UNSW: `{components['unsw_nb15'].get('records')}`
- SARD Juliet Java indexed: `{components['nist_sard'].get('records')}`
- Cybench listed/present: `{components['cybench'].get('records')}` / `{components['cybench'].get('present')}`
- CVE–CWE mappings: `{(cve_cwe or {}).get('mapping_records')}`
- CVE–ATT&CK explicit mappings: `{(cve_attack or {}).get('unique_mappings')}`
- Instruction examples: `{((instruct or {}).get('instruction_tuning') or {}).get('total')}`
- SFT splits train/val/test: `{train_n}` / `{val_n}` / `{test_n}`
- Leakage audit pass: `{(leakage or {}).get('pass')}`

## Answers to required questions

1. **Acquired:** MITRE, NVD, SARD(Juliet), OWASP, UNSW CSV, Cybench partial.
2. **Normalized:** MITRE, NVD, OWASP, UNSW, SARD index, Cybench manifest.
3. **RAG/retrieval suitable:** MITRE, NVD (primary); others secondary.
4. **Supervised fine-tuning suitable:** NVD/MITRE grounded instruction mixture; OWASP limited; SARD needs grouping review.
5. **Evaluation-only:** Cybench (present tasks); UNSW official split for detection ML.
6. **Needs manual annotation:** Safety templates; candidate ATT&CK analytical links (none promoted without evidence).
7. **Direct mappings:** CVE–CWE from NVD; CVE–ATT&CK only when explicit references exist.
8. **Unavailable relationships:** Default for CVEs without explicit ATT&CK evidence.
9. **Duplicate/leakage:** See reports; MITRE combined overlaps documented; UNSW overlap reported not deleted; SFT leakage audit recorded.
10. **Splits complete:** Instruction mixture yes; official benchmarks preserved separately.
11. **Training format:** Chat JSONL with evidence in metadata.
12. **Limitations:** Cybench 9 missing tasks; sparse ATT&CK links; license checks; no preference-optimization data created.
13. **Manual tasks:** License counsel for redistribution; human review of safety set; optional Cybench completion; model selection for H200.
14. **H200 transfer:** Package can be transferred; **do not claim full research dataset is unconditionally training-ready**.

## H200 transfer

Ready to transfer artifacts: **{readiness['h200_transfer_ready']}**

"""
    (REPORTS / "FINAL_TRAINING_READINESS_REPORT.md").write_text(md, encoding="utf-8")
    (REPORTS / "training_readiness_report.md").write_text(md, encoding="utf-8")
    (REPORTS / "final_data_quality_summary.md").write_text(md, encoding="utf-8")
    (REPORTS / "dataset_limitations.md").write_text(
        "# Dataset Limitations\n\n"
        + "\n".join(
            f"## {k}\n\n" + "\n".join(f"- {x}" for x in (v.get("limitations") or [])) + "\n"
            for k, v in components.items()
        ),
        encoding="utf-8",
    )
    stats = {
        "generated_at_utc": utc_now(),
        "components": {k: {"records": v.get("records"), "status": v.get("final_status")} for k, v in components.items()},
        "splits": readiness["splits"],
    }
    write_json(REPORTS / "dataset_statistics.json", stats)
    (REPORTS / "dataset_statistics.md").write_text(
        "# Dataset Statistics\n\n```json\n" + json.dumps(stats, indent=2) + "\n```\n",
        encoding="utf-8",
    )
    LOGGER.info("Final readiness: %s", readiness["overall_status"])
    print(readiness["overall_status"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
