"""Single-label view of the CWE task.

The primary CWE task is multi-label. This module reports a single-label
confusion view only for rows that have exactly one CWE. It does not collapse
a multi-label row into one class.
"""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import confusion_matrix


def single_label_subset(y_true: list[list[int]], y_pred: list[list[int]], label_names: list[str]) -> dict[str, Any]:
    usable = []
    for truth, pred in zip(y_true, y_pred):
        if sum(truth) != 1:
            continue
        usable.append((int(np.argmax(truth)), int(np.argmax(pred)) if sum(pred) == 1 else -1))
    if not usable:
        return {"status": "insufficient_data", "reason": "No single-label rows were available."}
    truth_ids = [item[0] for item in usable]
    pred_ids = [item[1] for item in usable]
    labels = list(range(len(label_names))) + [-1]
    matrix = confusion_matrix(truth_ids, pred_ids, labels=labels)
    return {
        "status": "computed",
        "samples": len(usable),
        "excluded_multi_or_unknown": len(y_true) - len(usable),
        "labels": label_names + ["no_single_prediction"],
        "confusion_matrix": matrix.tolist(),
    }
