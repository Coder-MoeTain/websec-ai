"""Bootstrap intervals, paired tests, and effect sizes.

The functions compute only what the supplied predictions support. A neural
multi-seed study is not invented here.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any

import numpy as np

from src.evaluation.binary import binary_evaluation
from src.paths import REPORTS_DIR
from src.training.metrics import mcnemar_test


def bootstrap_macro_f1(y_true: list[int], y_pred: list[int], resamples: int = 1000, seed: int = 42) -> dict[str, Any]:
    if len(y_true) < 2 or len(y_true) != len(y_pred):
        return {"status": "insufficient_data", "reason": "Bootstrap needs at least two aligned predictions."}
    point = binary_evaluation(y_true, y_pred)["macro_f1"]
    if point is None:
        return {"status": "insufficient_data", "reason": "Macro F1 is undefined for this prediction."}
    generator = np.random.default_rng(seed)
    scores = []
    truth = np.array(y_true)
    pred = np.array(y_pred)
    for _ in range(resamples):
        indexes = generator.integers(0, len(y_true), len(y_true))
        value = binary_evaluation(truth[indexes].tolist(), pred[indexes].tolist())["macro_f1"]
        if value is not None:
            scores.append(value)
    if not scores:
        return {"status": "insufficient_data", "point": point, "reason": "Resamples did not define macro F1."}
    return {
        "status": "computed",
        "point": point,
        "low": float(np.quantile(scores, 0.025)),
        "high": float(np.quantile(scores, 0.975)),
        "resamples": len(scores),
        "seed": seed,
    }


def summarize_seeds(scores: list[float]) -> dict[str, Any]:
    if len(scores) < 2:
        return {"status": "insufficient_data", "reason": "Mean and standard deviation need at least two seed scores."}
    array = np.array(scores, dtype=float)
    return {"status": "computed", "seeds": len(scores), "mean": float(array.mean()), "std": float(array.std(ddof=1)), "scores": scores}


def cohens_h(first: float | None, second: float | None) -> float | None:
    if first is None or second is None or not 0 <= first <= 1 or not 0 <= second <= 1:
        return None
    return 2 * math.asin(math.sqrt(first)) - 2 * math.asin(math.sqrt(second))


def paired_comparison(y_true: list[int], first: list[int], second: list[int]) -> dict[str, Any]:
    result = mcnemar_test(y_true, first, second)
    first_accuracy = binary_evaluation(y_true, first).get("accuracy")
    second_accuracy = binary_evaluation(y_true, second).get("accuracy")
    result["effect_size_cohens_h"] = cohens_h(first_accuracy, second_accuracy)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize stored evaluation predictions.")
    parser.add_argument("--predictions", default="reports/evaluation/baseline_predictions.json")
    parser.add_argument("--output", default=None)
    args = parser.parse_args()
    path = Path(args.predictions)
    destination = Path(args.output) if args.output else REPORTS_DIR / "statistical" / "summary.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file():
        payload = {"status": "not_run", "reason": f"{path} does not exist. Run python -m src.evaluation.run_all first."}
    else:
        stored = json.loads(path.read_text(encoding="utf-8"))
        payload = {
            "majority_bootstrap": bootstrap_macro_f1(stored["labels"], stored["majority"]),
            "logreg_seeds": summarize_seeds(stored.get("logreg_seed_macro_f1") or []),
            "majority_versus_logreg": paired_comparison(stored["labels"], stored["majority"], stored["logreg"]),
            "neural_seeds": {"status": "not_run", "reason": "The multi-task retired binary classifier model was not trained."},
        }
    destination.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(destination)


if __name__ == "__main__":
    main()
