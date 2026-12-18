"""True leave-one-language-out (LOLO) experiment runner.

Language-slice scoring of a multilingual-trained checkpoint is NOT LOLO.
This module prepares held-out-language splits, configs, and manifests; trains
only when explicitly requested; and never auto-starts expensive jobs from plans.
Historical experiment results under reports/experiments/lolo/ are preserved.
"""

from __future__ import annotations

import argparse
import json
import shutil
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from src.config import load_config
from src.dataset.coverage import slice_assessment
from src.io_utils import iter_jsonl, sha256_file, write_json, write_jsonl
from src.paths import CONFIG_DIR, DATA_DIR, REPORTS_DIR, ROOT


LANGUAGES = ("php", "python", "javascript", "java")
HISTORY_DIR = REPORTS_DIR / "experiments" / "lolo"


def _load(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [r for _, r, e in iter_jsonl(path) if r and not e]


def _hash_jsonl(path: Path) -> str | None:
    return sha256_file(path) if path.is_file() else None


def _force_js_insufficient(held_out: str, assessment: dict[str, Any], eval_rows: list[dict[str, Any]]) -> dict[str, Any]:
    if held_out != "javascript":
        return assessment
    # Keep JS INSUFFICIENT_DATA until enough independently labeled samples exist.
    independent = sum(
        1
        for row in eval_rows
        if str((row.get("provenance") or {}).get("source") or "") == "nist-sard"
        or not bool((row.get("provenance") or {}).get("synthetic"))
    )
    reasons = list(assessment.get("reasons") or [])
    if assessment.get("scoreable") and independent < 20:
        reasons.append(
            f"JavaScript has only {independent} independently labeled eval samples; "
            "LOLO remains INSUFFICIENT_DATA until enough independently labeled samples are available."
        )
    if len(eval_rows) < 20:
        reasons.append(f"JavaScript eval size {len(eval_rows)} is below the minimum of 20.")
    # Always mark JS insufficient under current data policy.
    reasons = reasons or [
        "JavaScript remains INSUFFICIENT_DATA until enough independently labeled samples are available."
    ]
    return {
        **assessment,
        "scoreable": False,
        "status": "insufficient_data",
        "reasons": list(dict.fromkeys(reasons)),
    }


def prepare_lolo_experiment(held_out: str, *, min_records: int = 20) -> dict[str, Any]:
    held_out = held_out.lower().strip()
    if held_out not in LANGUAGES:
        raise ValueError(f"Unsupported language: {held_out}")

    train = _load(DATA_DIR / "splits" / "train.jsonl")
    validation = _load(DATA_DIR / "splits" / "validation.jsonl")
    test = _load(DATA_DIR / "splits" / "test.jsonl")

    train_eligible = [r for r in train if r.get("language") != held_out]
    val_eligible = [r for r in validation if r.get("language") != held_out]
    eval_rows = [r for r in test if r.get("language") == held_out]

    # Isolation checks
    train_langs = sorted({str(r.get("language")) for r in train_eligible})
    val_langs = sorted({str(r.get("language")) for r in val_eligible})
    leaked_train = [r["sample_id"] for r in train_eligible if r.get("language") == held_out]
    leaked_val = [r["sample_id"] for r in val_eligible if r.get("language") == held_out]
    eval_other = [r["sample_id"] for r in eval_rows if r.get("language") != held_out]

    assessment = slice_assessment(eval_rows, min_records=min_records, require_independent=True)
    assessment = _force_js_insufficient(held_out, assessment, eval_rows)
    status = "PLANNED" if assessment.get("scoreable") else "INSUFFICIENT_DATA"

    split_dir = DATA_DIR / "splits" / "lolo" / held_out
    split_dir.mkdir(parents=True, exist_ok=True)
    train_path = split_dir / "train.jsonl"
    val_path = split_dir / "validation.jsonl"
    eval_path = split_dir / "eval_held_out.jsonl"
    write_jsonl(train_path, train_eligible)
    write_jsonl(val_path, val_eligible)
    write_jsonl(eval_path, eval_rows)

    dataset_manifest = {
        "protocol": "leave_one_language_out",
        "held_out_language": held_out,
        "train_languages": train_langs,
        "validation_languages": val_langs,
        "train_samples": len(train_eligible),
        "validation_samples": len(val_eligible),
        "eval_samples": len(eval_rows),
        "train_class_counts": dict(Counter(int(r["label"]) for r in train_eligible)),
        "validation_class_counts": dict(Counter(int(r["label"]) for r in val_eligible)),
        "eval_class_counts": dict(Counter(int(r["label"]) for r in eval_rows)),
        "file_sha256": {
            "train": _hash_jsonl(train_path),
            "validation": _hash_jsonl(val_path),
            "eval_held_out": _hash_jsonl(eval_path),
        },
        "isolation": {
            "held_out_absent_from_train": len(leaked_train) == 0,
            "held_out_absent_from_validation": len(leaked_val) == 0,
            "eval_only_held_out": len(eval_other) == 0,
            "leaked_train_ids": leaked_train[:20],
            "leaked_validation_ids": leaked_val[:20],
        },
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    manifest_path = split_dir / "dataset_manifest.json"
    write_json(manifest_path, dataset_manifest)
    dataset_manifest_hash = sha256_file(manifest_path)

    base = load_config()
    train_overlay = CONFIG_DIR / "train.yaml"
    if train_overlay.is_file():
        overlay = yaml.safe_load(train_overlay.read_text(encoding="utf-8")) or {}
        if isinstance(overlay, dict):
            base.setdefault("training", {}).update(overlay)
    config = json.loads(json.dumps(base))
    config.setdefault("training", {})
    config["training"]["split_dir"] = str((Path("data") / "splits" / "lolo" / held_out).as_posix())
    config["training"]["output_dir"] = f"models/finetuned/_retired_codebert_vuln-lolo-{held_out}"
    config["experiment"] = {
        "name": f"lolo_{held_out}",
        "protocol": "leave_one_language_out",
        "held_out_language": held_out,
        "auto_train": False,
    }
    config_dir = CONFIG_DIR / "experiments" / "lolo"
    config_dir.mkdir(parents=True, exist_ok=True)
    config_path = config_dir / f"lolo_{held_out}.yaml"
    config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")

    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    result = {
        "protocol": "leave_one_language_out",
        "held_out_language": held_out,
        "train_languages": train_langs,
        "train_samples": len(train_eligible),
        "validation_samples": len(val_eligible),
        "eval_samples": len(eval_rows),
        "eval_class_counts": dataset_manifest["eval_class_counts"],
        "train_class_counts": dataset_manifest["train_class_counts"],
        "assessment": assessment,
        "status": status,
        "checkpoint": None,
        "checkpoint_sha256": None,
        "dataset_manifest": str(manifest_path.relative_to(ROOT)).replace("\\", "/"),
        "dataset_manifest_sha256": dataset_manifest_hash,
        "split_dir": str(split_dir.relative_to(ROOT)).replace("\\", "/"),
        "config_path": str(config_path.relative_to(ROOT)).replace("\\", "/"),
        "isolation": dataset_manifest["isolation"],
        "train_command": f"python -m src.training.cross_language_lolo --held-out {held_out} --train",
        "note": (
            "No LOLO checkpoint is attached. Train explicitly with --train only when intentional. "
            "Language-slice scores of the multilingual model are not LOLO results."
        ),
    }
    write_json(HISTORY_DIR / f"lolo_{held_out}_prepared.json", result)
    return result


def plan_lolo_experiments(min_records: int = 20) -> dict[str, Any]:
    experiments = {}
    for held_out in LANGUAGES:
        experiments[held_out] = prepare_lolo_experiment(held_out, min_records=min_records)
    report = {
        "status": "planned",
        "disclaimer": (
            "Existing cross_language/*.jsonl evaluations are language-slice scores of a model "
            "trained with all languages present. They are not leave-one-language-out results."
        ),
        "experiments": experiments,
        "auto_train": False,
        "history_dir": str(HISTORY_DIR.relative_to(ROOT)).replace("\\", "/"),
    }
    out = REPORTS_DIR / "evaluation" / "cross_language_lolo_plan.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    write_json(out, report)
    (REPORTS_DIR / "evaluation" / "cross_language_lolo_plan.md").write_text(_plan_markdown(report), encoding="utf-8")
    return report


def _plan_markdown(report: dict[str, Any]) -> str:
    rows = []
    for lang, block in (report.get("experiments") or {}).items():
        rows.append(
            f"| {lang} | {block.get('status')} | {block.get('train_samples')} | "
            f"{block.get('eval_samples')} | `{block.get('dataset_manifest_sha256')}` |"
        )
    return f"""# Leave-one-language-out plan

{report.get('disclaimer')}

Auto-train: **{report.get('auto_train')}**

| held-out | status | train n | eval n | dataset manifest sha256 |
| --- | --- | --- | --- | --- |
{chr(10).join(rows)}

Historical prepared manifests are preserved under `{report.get('history_dir')}`.
"""


def train_lolo_experiment(
    held_out: str,
    *,
    device_preference: str = "auto",
    max_steps: int | None = None,
) -> dict[str, Any]:
    """Explicit LOLO training entrypoint. Not invoked by plan-only flows."""
    from src.training.train import train

    prepared = prepare_lolo_experiment(held_out)
    if prepared["status"] == "INSUFFICIENT_DATA":
        result = {**prepared, "status": "INSUFFICIENT_DATA", "note": "Training skipped: insufficient held-out data."}
        write_json(HISTORY_DIR / f"lolo_{held_out}_result.json", result)
        return result

    config_path = ROOT / prepared["config_path"]
    config = load_config(config_path)
    summary = train(config, max_steps=max_steps, device_preference=device_preference)
    output_dir = ROOT / (config.get("training") or {}).get("output_dir", f"models/finetuned/_retired_codebert_vuln-lolo-{held_out}")
    checkpoint = output_dir / "best.pt"
    checkpoint_hash = sha256_file(checkpoint) if checkpoint.is_file() else None
    result = {
        **prepared,
        "status": "TRAINED",
        "checkpoint": str(checkpoint.relative_to(ROOT)).replace("\\", "/") if checkpoint.is_file() else None,
        "checkpoint_sha256": checkpoint_hash,
        "training_summary": {
            "best_validation_macro_f1": summary.get("best_validation_macro_f1"),
            "job_id": summary.get("job_id"),
            "device": (summary.get("device") or {}).get("device"),
        },
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    # Preserve prior result if present.
    prior = HISTORY_DIR / f"lolo_{held_out}_result.json"
    if prior.is_file():
        archive = HISTORY_DIR / "history" / f"lolo_{held_out}_result_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
        archive.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(prior, archive)
    write_json(prior, result)
    return result


def evaluate_lolo_checkpoint(
    held_out_language: str,
    checkpoint: Path | str,
    *,
    device_preference: str = "auto",
    min_records: int = 20,
) -> dict[str, Any]:
    """Score an explicitly provided LOLO checkpoint on the held-out language test rows."""
    from src.config import load_config as _load_config
    from src.training.checkpoint_verify import assert_checkpoint_usable, verify_checkpoint
    from src.training.evaluate import _runtime_config, _score_model

    held_out_language = held_out_language.lower().strip()
    prepared = prepare_lolo_experiment(held_out_language, min_records=min_records)
    if prepared["status"] == "INSUFFICIENT_DATA":
        result = {**prepared, "status": "INSUFFICIENT_DATA"}
        write_json(HISTORY_DIR / f"lolo_{held_out_language}_eval.json", result)
        return result

    verification = verify_checkpoint(checkpoint)
    assert_checkpoint_usable(verification)
    config = _runtime_config(_load_config())
    training = config.get("training") or {}
    base_dir = ROOT / (training.get("base_model_dir") or "models/base/_retired_codebert_base")
    eval_rows = _load(DATA_DIR / "splits" / "lolo" / held_out_language / "eval_held_out.jsonl")
    if not eval_rows:
        eval_rows = [r for r in _load(DATA_DIR / "splits" / "test.jsonl") if r.get("language") == held_out_language]
    scored, _preds = _score_model(
        base_dir,
        Path(verification["checkpoint"]),
        eval_rows,
        config,
        device_preference,
        "lolo_checkpoint",
    )
    result = {
        **prepared,
        "status": "EVALUATED",
        "checkpoint": verification["checkpoint"],
        "checkpoint_sha256": verification.get("sha256"),
        "dataset_manifest_sha256": prepared.get("dataset_manifest_sha256"),
        "metrics": scored,
        "note": "Genuine LOLO evaluation of an explicitly supplied held-out-language checkpoint.",
    }
    out = REPORTS_DIR / "evaluation" / f"lolo_{held_out_language}.json"
    write_json(out, result)
    # Preserve history
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    prior = HISTORY_DIR / f"lolo_{held_out_language}_eval.json"
    if prior.is_file():
        archive = HISTORY_DIR / "history" / f"lolo_{held_out_language}_eval_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
        archive.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(prior, archive)
    write_json(prior, result)
    return result


def language_slice_status(block: dict[str, Any]) -> str:
    """Map protocol blocks to explicit dashboard statuses."""
    if not block:
        return "NOT_EVALUATED"
    if block.get("status") in {"insufficient_data", "INSUFFICIENT_DATA"}:
        return "INSUFFICIENT_DATA"
    finetuned = block.get("codebert_finetuned") or {}
    if finetuned.get("status") == "scored":
        return "EVALUATED"
    if finetuned.get("status") == "not_run":
        return "NOT_EVALUATED"
    if block.get("status") == "scored" and block.get("metrics"):
        return "EVALUATED"
    if block.get("status") == "failed":
        return "FAILED"
    return "NOT_EVALUATED"


def main() -> None:
    parser = argparse.ArgumentParser(description="Plan, prepare, train, or evaluate leave-one-language-out experiments.")
    parser.add_argument("--plan-only", action="store_true", help="Prepare all LOLO plans/splits without training.")
    parser.add_argument("--held-out", default=None)
    parser.add_argument("--checkpoint", default=None)
    parser.add_argument("--train", action="store_true", help="Explicitly launch LOLO training (expensive).")
    parser.add_argument("--device", default="auto")
    parser.add_argument("--max-steps", type=int, default=None, help="Optional smoke cap for --train.")
    args = parser.parse_args()

    if args.train:
        if not args.held_out:
            raise SystemExit("--held-out is required with --train")
        result = train_lolo_experiment(args.held_out, device_preference=args.device, max_steps=args.max_steps)
        print(json.dumps({"status": result.get("status"), "held_out": args.held_out, "checkpoint": result.get("checkpoint")}, indent=2))
        return

    if args.checkpoint:
        if not args.held_out:
            raise SystemExit("--held-out is required with --checkpoint")
        result = evaluate_lolo_checkpoint(args.held_out, args.checkpoint, device_preference=args.device)
        print(json.dumps({"status": result.get("status"), "held_out": args.held_out}, indent=2))
        return

    # Default: plan/prepare only — never auto-train.
    if args.held_out:
        result = prepare_lolo_experiment(args.held_out)
        print(json.dumps({"status": result.get("status"), "held_out": args.held_out, "manifest": result.get("dataset_manifest_sha256")}, indent=2))
        return

    report = plan_lolo_experiments()
    print(
        json.dumps(
            {
                "status": report["status"],
                "auto_train": report["auto_train"],
                "languages": {k: v.get("status") for k, v in report["experiments"].items()},
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
