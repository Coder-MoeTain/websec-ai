"""Ablation registry.

Each study has a research question. A study that was not run stores no score.
The linear class-weight comparison is labeled as a linear baseline, not as the
retired binary classifier ablation.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from src.paths import REPORTS_DIR

STUDIES = [
    {
        "id": "A",
        "question": "Does a shared multi-task loss change binary macro F1 relative to a binary-only retired binary classifier head on the same in-domain split?",
        "status": "not_run",
        "reason": "Neither the binary nor the multi-task retired binary classifier checkpoint was trained.",
    },
    {
        "id": "B",
        "question": "Does LoRA fine-tuning match full fine-tuning on validation macro F1 for this encoder?",
        "status": "not_run",
        "reason": "No fine-tuning run was started. The LoRA adapter code is implemented and untrained.",
    },
    {
        "id": "C",
        "question": "Do AST node features change validation macro F1 when added beside the code tokens?",
        "status": "not_run",
        "reason": "No model was trained with or without AST features.",
    },
    {
        "id": "D",
        "question": "Does the intra-function assignment note change validation macro F1 relative to code-only input?",
        "status": "not_run",
        "reason": "The assignment note is a heuristic and was not used as a trained feature.",
    },
    {
        "id": "E",
        "question": "Do overlapping windows change recall on samples whose vulnerable region exceeds 256 tokens?",
        "status": "not_run",
        "reason": "Window aggregation is implemented. No model scores were produced.",
    },
    {
        "id": "F",
        "question": "Does class balancing change macro F1 relative to an unweighted loss on the same split?",
        "status": "not_run_for_codebert",
        "reason": "The neural comparison was not trained. A TF-IDF logistic regression comparison may be present under linear_proxy.",
    },
    {
        "id": "G",
        "question": "How do AI-only, scanner-only, and hybrid decisions compare on the same labeled files?",
        "status": "not_run",
        "reason": "No model checkpoint was scored and neither Semgrep nor CodeQL was executed.",
    },
    {
        "id": "H",
        "question": "Does temperature scaling on validation logits reduce expected calibration error on the untouched test split?",
        "status": "not_run",
        "reason": "No validation logits from a trained model were available. The scaler was not fit on test data.",
    },
]


def write_ablation(linear_proxy: dict[str, Any] | None = None, destination: Path | None = None) -> dict[str, Any]:
    payload = {"studies": STUDIES, "linear_proxy_for_F": linear_proxy}
    destination = destination or (REPORTS_DIR / "ablation" / "ablation.json")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Write the ablation registry.")
    parser.add_argument("--baselines", default="reports/evaluation/baselines.json")
    parser.add_argument("--output", default=None)
    args = parser.parse_args()
    proxy = None
    path = Path(args.baselines)
    if path.is_file():
        stored = json.loads(path.read_text(encoding="utf-8"))
        if stored.get("status") == "computed":
            proxy = {
                "scope": "tfidf_logistic_regression_only",
                "balanced_macro_f1": stored["tfidf_logreg_balanced"]["metrics"]["macro_f1"],
                "unbalanced_macro_f1": stored["tfidf_logreg_unbalanced"]["metrics"]["macro_f1"],
                "answers_codebert_ablation": False,
            }
    destination = Path(args.output) if args.output else None
    write_ablation(proxy, destination)
    print(destination or (REPORTS_DIR / "ablation" / "ablation.json"))


if __name__ == "__main__":
    main()
