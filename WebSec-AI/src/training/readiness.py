"""Say whether the checked-in data can support a first baseline training run.

The report does not start training. A true baseline flag means the in-domain
split and validation metric are in place. Binary retired binary classifier checkpoints are
retired; Qwen SFT uses separate research readiness. This does not mean a
cross-language or cross-project claim is supported.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from src.config import load_config
from src.device import detect_device
from src.io_utils import write_json
from src.paths import DATA_DIR, REPORTS_DIR, ROOT, ensure_dirs


def decide_readiness(checks: dict[str, Any]) -> dict[str, Any]:
    blockers = []
    if not checks.get("train_nonempty"):
        blockers.append("The in-domain training split is empty.")
    if not checks.get("validation_nonempty"):
        blockers.append("The validation split is empty, so a checkpoint cannot be selected without the test set.")
    if not checks.get("both_classes_in_train"):
        blockers.append("Training does not contain both labels.")
    if not checks.get("all_languages_in_train"):
        blockers.append("Training does not contain all four languages.")
    if not checks.get("test_disjoint_from_train"):
        blockers.append("A leakage group appears in both train and test.")
    if not checks.get("juliet_separated"):
        blockers.append("Juliet records are mixed into the in-domain splits.")
    # Binary CodeBERT base is retired — do not block dataset readiness on it.
    if not checks.get("pretrained_separate_from_output"):
        blockers.append("The training output directory is the pretrained checkpoint directory.")
    return {
        "ready_for_baseline_training": not blockers,
        "ready_for_generalization_claims": False,
        "blockers": blockers,
        "generalization_limits": checks.get("generalization_limits") or [],
        "binary_classifier": "codebert_removed",
    }


def write_readiness_report(config: dict | None = None, *, persist: bool = True) -> dict[str, Any]:
    config = config or load_config()
    manifest_path = DATA_DIR / "splits" / "split_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    counts = manifest.get("sample_counts") or {}
    languages = (manifest.get("language_distributions") or {}).get("train") or {}
    classes = (manifest.get("class_distributions") or {}).get("train") or {}
    protocols = manifest.get("protocols") or {}
    base_dir = ROOT / config["training"]["base_model_dir"]
    output_dir = ROOT / config["training"]["output_dir"]
    try:
        device = detect_device("auto")
    except Exception as exc:
        device = {"device": "unknown", "reason": str(exc)}
    limits = []
    cross_language = (protocols.get("cross_language") or {}).get("by_language") or {}
    for language, assessment in cross_language.items():
        if assessment.get("status") != "scoreable":
            limits.append(f"{language} cross-language evaluation: " + " ".join(assessment.get("reasons") or ["insufficient data"]))
    cross_project = (protocols.get("cross_project") or {}).get("by_language") or {}
    for language, assessment in cross_project.items():
        if assessment.get("status") != "scoreable":
            limits.append(f"{language} cross-project evaluation: " + " ".join(assessment.get("reasons") or ["insufficient data"]))
    absent = (protocols.get("in_domain") or {}).get("cwes_absent_from_test") or []
    if absent:
        limits.append("In-domain test has no records for " + ", ".join(absent) + ".")
    checks = {
        "train_nonempty": int(counts.get("train") or 0) > 0,
        "validation_nonempty": int(counts.get("validation") or 0) > 0,
        "both_classes_in_train": int(classes.get("0") or 0) > 0 and int(classes.get("1") or 0) > 0,
        "all_languages_in_train": all(int(languages.get(language) or 0) > 0 for language in ("php", "python", "javascript", "java")),
        "test_disjoint_from_train": _disjoint_splits(),
        "juliet_separated": _juliet_separated(),
        "pretrained_present": (base_dir / "config.json").is_file() and (base_dir / "pytorch_model.bin").is_file(),
        "pretrained_separate_from_output": base_dir.resolve() != output_dir.resolve(),
        "generalization_limits": limits,
    }
    decision = decide_readiness(checks)
    report = {
        "checks": checks,
        "decision": decision,
        "device": device,
        "sample_counts": counts,
        "languages_in_train": languages,
        "protocols": {
            "in_domain_test": counts.get("test"),
            "external_juliet": (protocols.get("external_juliet") or {}).get("records"),
            "cross_project_test": (protocols.get("cross_project") or {}).get("test_records"),
        },
        "training_command": "python -m src.training.train",
        "note": "This report does not start training and does not use the test split to choose a model.",
    }
    if persist:
        ensure_dirs()
        write_json(REPORTS_DIR / "training_readiness.json", report)
        (REPORTS_DIR / "training_readiness.md").write_text(_markdown(report), encoding="utf-8")
    return report


def _disjoint_splits() -> bool:
    splits = {name: _records(name) for name in ("train", "validation", "test")}
    if not splits["train"] or not splits["test"]:
        return False
    id_sets = [{record["sample_id"] for record in rows} for rows in splits.values()]
    if not id_sets[0].isdisjoint(id_sets[1]) or not id_sets[0].isdisjoint(id_sets[2]) or not id_sets[1].isdisjoint(id_sets[2]):
        return False
    key_sets = [_leak_keys(rows) for rows in splits.values()]
    return key_sets[0].isdisjoint(key_sets[1]) and key_sets[0].isdisjoint(key_sets[2]) and key_sets[1].isdisjoint(key_sets[2])


def _juliet_separated() -> bool:
    in_domain = _records("train") + _records("validation") + _records("test")
    external = _records("external_juliet")
    if not external or not in_domain:
        return False
    if any(record["provenance"]["source"] == "nist-sard-juliet" for record in in_domain):
        return False
    return {record["sample_id"] for record in in_domain}.isdisjoint({record["sample_id"] for record in external})


def _leak_keys(records: list[dict[str, Any]]) -> set[tuple[str, str]]:
    keys: set[tuple[str, str]] = set()
    for record in records:
        provenance = record.get("provenance") or {}
        family = str(provenance.get("family_id") or provenance.get("pair_id") or record["sample_id"])
        keys.add(("family", family))
        for field in ("exact_cluster_id", "structural_cluster_id", "near_duplicate_cluster_id"):
            value = record.get(field)
            if value:
                keys.add((field, str(value)))
    return keys


def _records(name: str) -> list[dict[str, Any]]:
    path = DATA_DIR / "splits" / f"{name}.jsonl"
    if not path.is_file():
        return []
    from src.io_utils import iter_jsonl

    return [record for _, record, error in iter_jsonl(path) if record and not error]


def _markdown(report: dict[str, Any]) -> str:
    decision = report["decision"]
    lines = [
        "# Training readiness",
        "",
        f"Ready for a first baseline training run: {decision['ready_for_baseline_training']}.",
        "Ready for a cross-language or cross-project performance claim: false.",
        "",
        report["note"],
        "",
        "## Checks",
        "",
    ]
    for name, value in report["checks"].items():
        if name == "generalization_limits":
            continue
        lines.append(f"- {name}: {value}")
    lines.extend(["", "## Limits that remain", ""])
    limits = decision["generalization_limits"] or ["None recorded."]
    for item in limits:
        lines.append(f"- {item}")
    if decision["blockers"]:
        lines.extend(["", "## Blockers", ""])
        for item in decision["blockers"]:
            lines.append(f"- {item}")
    lines.extend(
        [
            "",
            f"Device that training would select: {report['device'].get('device')}.",
            f"In-domain counts: {report['sample_counts']}.",
            "",
            "The baseline command, when you choose to run it, is `python -m src.training.train`.",
            "Evaluation must keep Juliet in `external_juliet` and must not use the test split to pick a checkpoint.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    argparse.ArgumentParser(description="Write the WebSec-AI training readiness report.").parse_args()
    report = write_readiness_report(load_config())
    print(json.dumps(report["decision"], indent=2))


if __name__ == "__main__":
    main()
