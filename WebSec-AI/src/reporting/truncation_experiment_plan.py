"""Controlled truncation-length experiment configurations (256 / 384 / 512).

Creates configs and a results scaffold. Does not change the default training
configuration and does not select a length based on test performance.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import yaml

from src.config import load_config
from src.io_utils import write_json
from src.paths import CONFIG_DIR, REPORTS_DIR, ROOT


LENGTHS = (256, 384, 512)
METRICS = (
    "validation_macro_f1",
    "vulnerability_recall",
    "precision",
    "false_positive_rate",
    "false_negative_rate",
    "gpu_memory_peak_mb",
    "training_time_seconds",
    "truncation_rate",
)


def build_truncation_experiment_plan(*, write_configs: bool = True) -> dict[str, Any]:
    base = load_config()
    train_overlay_path = CONFIG_DIR / "train.yaml"
    if train_overlay_path.is_file():
        overlay = yaml.safe_load(train_overlay_path.read_text(encoding="utf-8")) or {}
        if isinstance(overlay, dict):
            base.setdefault("training", {}).update(overlay)

    default_length = int((base.get("training") or {}).get("max_sequence_length") or (base.get("model") or {}).get("max_sequence_length") or 256)
    exp_dir = CONFIG_DIR / "experiments" / "truncation"
    if write_configs:
        exp_dir.mkdir(parents=True, exist_ok=True)

    experiments: dict[str, Any] = {}
    for length in LENGTHS:
        name = f"truncation_{length}"
        config = json.loads(json.dumps(base))  # deep copy via JSON
        config.setdefault("training", {})["max_sequence_length"] = length
        config.setdefault("model", {})["max_sequence_length"] = length
        config["training"]["output_dir"] = f"models/finetuned/_retired_codebert_vuln-trunc{length}"
        config["experiment"] = {
            "name": name,
            "kind": "token_truncation_ablation",
            "max_sequence_length": length,
            "selection_policy": "validation_only",
            "do_not_select_on_test": True,
            "is_default": length == default_length,
        }
        config_path = exp_dir / f"{name}.yaml"
        if write_configs:
            config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
        experiments[name] = {
            "max_sequence_length": length,
            "config_path": str(config_path.relative_to(ROOT)).replace("\\", "/"),
            "output_dir": config["training"]["output_dir"],
            "is_current_default": length == default_length,
            "status": "PENDING",
            "metrics": {key: None for key in METRICS},
            "command": f"python -m src.training.train --config {config_path.as_posix()}",
        }

    audit_path = REPORTS_DIR / "data_quality" / "token_truncation_report.json"
    existing_audit = None
    if audit_path.is_file():
        existing_audit = json.loads(audit_path.read_text(encoding="utf-8"))

    # Preserve any previously recorded results.
    results_ledger_path = REPORTS_DIR / "experiments" / "truncation_experiment_results.json"
    prior_results = {}
    if results_ledger_path.is_file():
        try:
            prior_results = json.loads(results_ledger_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            prior_results = {}
    for name, block in experiments.items():
        prior = ((prior_results.get("experiments") or {}).get(name) or {})
        if prior.get("status") in {"COMPLETED", "FAILED", "RUNNING"}:
            block["status"] = prior["status"]
            block["metrics"] = prior.get("metrics") or block["metrics"]
            block["recorded_at"] = prior.get("recorded_at")
            block["job_id"] = prior.get("job_id")
            block["checkpoint_sha256"] = prior.get("checkpoint_sha256")

    plan = {
        "status": "planned",
        "protocol": "token_truncation_controlled_experiment",
        "default_max_sequence_length": default_length,
        "default_unchanged": True,
        "production_default_unchanged": True,
        "selection_policy": (
            "Compare on validation metrics only. Do not change the default configuration "
            "until validation results support the change. Never select using test performance."
        ),
        "auto_train": False,
        "existing_truncation_audit": existing_audit,
        "metrics_to_compare": list(METRICS),
        "experiments": experiments,
        "results_ledger": str(results_ledger_path.relative_to(ROOT)).replace("\\", "/"),
        "note": (
            "Configs are scaffolds. Full training jobs are not started automatically. "
            "Record metrics via the results ledger after explicit runs; keep historical archives."
        ),
    }

    out_dir = REPORTS_DIR / "experiments"
    out_dir.mkdir(parents=True, exist_ok=True)
    if not results_ledger_path.is_file():
        write_json(
            results_ledger_path,
            {
                "status": "empty",
                "auto_train": False,
                "default_max_sequence_length": default_length,
                "experiments": {
                    name: {"status": "PENDING", "metrics": {key: None for key in METRICS}}
                    for name in experiments
                },
            },
        )
    write_json(out_dir / "truncation_experiment_plan.json", plan)
    (out_dir / "truncation_experiment_plan.md").write_text(_markdown(plan), encoding="utf-8")
    return plan


def _markdown(plan: dict[str, Any]) -> str:
    rows = "\n".join(
        f"| {name} | {block['max_sequence_length']} | {block['status']} | `{block['config_path']}` |"
        for name, block in (plan.get("experiments") or {}).items()
    )
    metrics = ", ".join(plan.get("metrics_to_compare") or [])
    return f"""# Token truncation experiment plan

Default max_sequence_length remains **{plan.get('default_max_sequence_length')}** until validation evidence supports a change.

Selection policy: {plan.get('selection_policy')}

Compare: {metrics}

| experiment | length | status | config |
| --- | --- | --- | --- |
{rows}

Auto-train: **{plan.get('auto_train')}**
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Write truncation experiment configs and plan.")
    parser.add_argument("--no-write-configs", action="store_true")
    args = parser.parse_args()
    plan = build_truncation_experiment_plan(write_configs=not args.no_write_configs)
    print(json.dumps({"status": plan["status"], "experiments": list(plan["experiments"])}, indent=2))


if __name__ == "__main__":
    main()
