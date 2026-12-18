"""Validation-only classification-threshold calibration.

Never reads the test split. Threshold choice is recorded with provenance so
test evaluation can apply a fixed operating point without leakage.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import load_config
from src.logging_utils import get_logger
from src.paths import REPORTS_DIR, ROOT, ensure_dirs
from src.model.labels import classify_vulnerable
from src.training.checkpoint_load import cached_sha256
from src.training.checkpoint_verify import assert_checkpoint_usable, verify_checkpoint
from src.training.evaluate import _runtime_config
from src.training.lineage import default_checkpoint_path, read_bound_split, threshold_binding_fields
from src.training.metrics import binary_metrics, probability_curves

LOGGER = get_logger("websec.threshold")

DEFAULT_THRESHOLDS = [round(x * 0.05, 2) for x in range(1, 20)]  # 0.05 .. 0.95


def calibrate_threshold(
    *,
    checkpoint: Path | str | None = None,
    device_preference: str = "auto",
    thresholds: list[float] | None = None,
    min_recall: float | None = 0.6,
    config: dict[str, Any] | None = None,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    ensure_dirs()
    config = _runtime_config(config or load_config())
    ckpt_path = ROOT / Path(checkpoint) if checkpoint else default_checkpoint_path(config)
    verification = verify_checkpoint(ckpt_path, expected_sha256=expected_sha256, config=config)
    assert_checkpoint_usable(verification)
    digest = verification["sha256"]
    binding = threshold_binding_fields(checkpoint_sha256=digest, config=config, checkpoint=ckpt_path)
    manifest_digest = verification["dataset_manifest_sha256"]
    val_records, validation_digest, manifest = read_bound_split("validation", manifest_sha256=manifest_digest)
    if binding["validation_sha256"] != validation_digest or binding["dataset_manifest_sha256"] != manifest_digest:
        raise RuntimeError("The checkpoint's input lineage changed before calibration.")

    probs, labels, device = _validation_probabilities(ckpt_path, val_records, config, device_preference, digest)
    grid = thresholds or DEFAULT_THRESHOLDS
    rows: list[dict[str, Any]] = []
    for thr in grid:
        preds = [classify_vulnerable(p, thr) for p in probs]
        metrics = binary_metrics(labels, preds)
        rows.append(
            {
                "threshold": thr,
                "precision": metrics.get("precision"),
                "recall": metrics.get("recall"),
                "f1": metrics.get("f1"),
                "macro_f1": metrics.get("macro_f1"),
                "false_negative_rate": metrics.get("false_negative_rate"),
                "false_positive_rate": metrics.get("false_positive_rate"),
                "false_negative": metrics.get("false_negative"),
                "false_positive": metrics.get("false_positive"),
                "true_positive": metrics.get("true_positive"),
                "true_negative": metrics.get("true_negative"),
                "confusion_matrix": metrics.get("confusion_matrix"),
            }
        )

    default_row = next((r for r in rows if abs(r["threshold"] - 0.5) < 1e-9), None)
    if default_row is None:
        raise ValueError("The threshold grid must include 0.5 for the fixed-default comparison.")
    max_f1_row = max(rows, key=lambda r: (r["f1"] is not None, r["f1"] or -1.0, -(r["threshold"] or 0)))
    recall_constrained = None
    if min_recall is not None:
        eligible = [r for r in rows if (r["recall"] or 0) >= float(min_recall)]
        if eligible:
            # Among recall-feasible points, prefer highest precision then F1.
            recall_constrained = max(
                eligible,
                key=lambda r: (r["precision"] or 0.0, r["f1"] or 0.0, -r["false_positive_rate"] if r["false_positive_rate"] is not None else -1.0),
            )

    curves = probability_curves(labels, probs)
    report = {
        "status": "completed",
        "split": "validation",
        "note": "Thresholds were selected using the validation split only. The test split was not used.",
        "checkpoint": verification["checkpoint"],
        "checkpoint_sha256": digest,
        "job_id": verification.get("job_id"),
        "model_version": f"retired-binary-{digest}",
        "calibrated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_version": manifest.get("dataset_version"),
        "validation_sha256": validation_digest,
        "dataset_manifest_sha256": manifest_digest,
        "config_sha256": binding["config_sha256"],
        "input_policy": "source_only",
        "device": device,
        "sample_count": len(labels),
        "label_counts": {"secure": labels.count(0), "vulnerable": labels.count(1)},
        "min_recall_objective": min_recall,
        "thresholds_evaluated": grid,
        "grid": rows,
        "selections": {
            "default_0_5": {
                "criterion": "fixed_default",
                "threshold": 0.5,
                **{k: default_row[k] for k in default_row if k != "threshold"},
            },
            "max_validation_f1": {
                "criterion": "maximize_validation_f1",
                "threshold": max_f1_row["threshold"],
                **{k: max_f1_row[k] for k in max_f1_row if k != "threshold"},
            },
            "recall_constrained": (
                {
                    "criterion": f"min_recall>={min_recall}; maximize_precision",
                    "threshold": recall_constrained["threshold"],
                    **{k: recall_constrained[k] for k in recall_constrained if k != "threshold"},
                }
                if recall_constrained
                else {
                    "criterion": f"min_recall>={min_recall}",
                    "status": "unavailable",
                    "reason": "No validation threshold met the minimum recall objective.",
                }
            ),
        },
        "probability_curves": curves,
        "selected_for_downstream": {
            "name": "max_validation_f1",
            "threshold": max_f1_row["threshold"],
            "criterion": "maximize_validation_f1",
        },
    }

    out_dir = REPORTS_DIR / "evaluation"
    if (cached_sha256(ckpt_path) != digest
            or threshold_binding_fields(checkpoint_sha256=digest, config=config, checkpoint=ckpt_path) != binding):
        raise RuntimeError("Checkpoint or validation inputs changed during calibration; no threshold published.")
    selected = report["selected_for_downstream"] | binding | {
        "model_version": report["model_version"],
        "calibrated_at": report["calibrated_at"],
        "validation_sample_count": report["sample_count"],
        "input_policy": report["input_policy"],
    }
    release_dir = out_dir / "model_versions" / report["model_version"]
    calibration_json = (json.dumps(report, indent=2) + "\n").encode("utf-8")
    calibration_md = _markdown(report).encode("utf-8")
    selected_json = (json.dumps(selected, indent=2) + "\n").encode("utf-8")
    paths = {
        out_dir / "threshold_calibration.json": calibration_json,
        out_dir / "threshold_calibration.md": calibration_md,
        REPORTS_DIR / "selected_threshold.json": selected_json,
    }
    for path in paths:
        if path.is_file():
            previous = path.read_bytes()
            name = f"{path.stem}-{hashlib.sha256(previous).hexdigest()}{path.suffix}"
            archive = REPORTS_DIR / "evaluation_history" / name
            if not archive.is_file():
                _atomic_write(archive, previous)
    for path, content in paths.items():
        _atomic_write(release_dir / path.name, content)
        _atomic_write(path, content)
    LOGGER.info(
        "Threshold calibration wrote default=0.5 max_f1=%s recall_constrained=%s",
        max_f1_row["threshold"],
        None if not recall_constrained else recall_constrained["threshold"],
    )
    return report


def _atomic_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        try:
            handle.write(content)
            handle.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def apply_threshold(probabilities: list[float], threshold: float) -> list[int]:
    return [classify_vulnerable(p, threshold) for p in probabilities]


def _validation_probabilities(
    checkpoint: Path,
    records: list[dict[str, Any]],
    config: dict[str, Any],
    device_preference: str,
    expected_sha256: str,
) -> tuple[list[float], list[int], dict[str, Any]]:
    import torch
    from transformers import AutoModel

    from src.device import detect_device
    from src.model.classifier import build_classifier
    from src.model.tokenizer import CodeTokenizer

    training = config.get("training") or {}
    base_dir = ROOT / (training.get("base_model_dir") or "models/base/_retired_codebert_base")
    max_length = int(training.get("max_sequence_length") or 256)
    device_info = detect_device(device_preference)
    device = torch.device(device_info["device"])
    from src.training.checkpoint_load import load_checkpoint_payload

    tokenizer = CodeTokenizer(str(base_dir), max_length=max_length, local_files_only=True)
    model = build_classifier(AutoModel.from_pretrained(base_dir, local_files_only=True), dropout=0.0)
    payload = load_checkpoint_payload(checkpoint, expected_sha256=expected_sha256)
    model.load_state_dict(payload["model_state"])
    model.to(device)
    model.eval()
    probs: list[float] = []
    labels: list[int] = []
    with torch.no_grad():
        for record in records:
            encoded = tokenizer.encode(record["source_code"], max_length=max_length)
            logits = model(
                input_ids=torch.tensor([encoded.input_ids], device=device),
                attention_mask=torch.tensor([encoded.attention_mask], device=device),
            )
            probability = torch.softmax(logits, dim=-1)[0]
            probs.append(float(probability[1].item()))
            labels.append(int(record["label"]))
    return probs, labels, device_info


def _markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Validation threshold calibration",
        "",
        report["note"],
        "",
        f"- Checkpoint: `{report['checkpoint']}`",
        f"- SHA-256: `{report['checkpoint_sha256']}`",
        f"- Validation samples: {report['sample_count']}",
        "",
        "## Selections",
        "",
    ]
    for name, block in (report.get("selections") or {}).items():
        if block.get("status") == "unavailable":
            lines.append(f"- **{name}**: unavailable — {block.get('reason')}")
        else:
            lines.append(
                f"- **{name}**: threshold={block.get('threshold')} "
                f"precision={block.get('precision')} recall={block.get('recall')} "
                f"f1={block.get('f1')} FNR={block.get('false_negative_rate')} "
                f"FPR={block.get('false_positive_rate')}"
            )
    lines.extend(["", "## Caution", "", "High recall alone is not good detection; inspect precision and FPR.", ""])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Calibrate vulnerable-class threshold on validation only.")
    parser.add_argument("--checkpoint", default=None)
    parser.add_argument("--expected-sha256", default=None)
    parser.add_argument("--device", default="auto")
    parser.add_argument("--min-recall", type=float, default=0.6)
    args = parser.parse_args()
    report = calibrate_threshold(
        checkpoint=args.checkpoint,
        device_preference=args.device,
        min_recall=args.min_recall,
        expected_sha256=args.expected_sha256,
    )
    selected = report["selected_for_downstream"]
    print(json.dumps({"status": report["status"], "selected": selected}, indent=2))


if __name__ == "__main__":
    main()
