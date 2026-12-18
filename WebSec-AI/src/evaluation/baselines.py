"""Classical baselines fit on the training split only.

Semgrep and CodeQL are reported as not executed. A missing rule pack is not
recorded as a failed detection.
"""

from __future__ import annotations

import shutil
from typing import Any

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC

from src.evaluation.binary import binary_evaluation, majority_prediction


def linear_baselines(
    train_text: list[str],
    train_labels: list[int],
    test_text: list[str],
    test_labels: list[int],
    seeds: tuple[int, ...] = (41, 42, 43),
) -> dict[str, Any]:
    if len(set(train_labels)) < 2 or len(test_labels) < 2:
        return {"status": "insufficient_data", "reason": "Linear baselines need both classes in train and a test row."}
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), min_df=1, max_features=40000)
    train_matrix = vectorizer.fit_transform(train_text)
    test_matrix = vectorizer.transform(test_text)
    majority = majority_prediction(train_labels, len(test_labels))
    logreg_seeds = []
    primary = None
    unbalanced = None
    for seed in seeds:
        model = LogisticRegression(max_iter=500, class_weight="balanced", random_state=seed)
        model.fit(train_matrix, train_labels)
        predicted = [int(value) for value in model.predict(test_matrix)]
        scores = [float(value) for value in model.predict_proba(test_matrix)[:, 1]]
        metrics = binary_evaluation(test_labels, predicted, scores)
        logreg_seeds.append({"seed": seed, "macro_f1": metrics["macro_f1"]})
        if seed == seeds[0]:
            primary = {"predictions": predicted, "scores": scores, "metrics": metrics}
    plain = LogisticRegression(max_iter=500, class_weight=None, random_state=seeds[0])
    plain.fit(train_matrix, train_labels)
    plain_pred = [int(value) for value in plain.predict(test_matrix)]
    unbalanced = binary_evaluation(test_labels, plain_pred, [float(value) for value in plain.predict_proba(test_matrix)[:, 1]])
    svm = LinearSVC(class_weight="balanced", random_state=seeds[0], dual="auto")
    svm.fit(train_matrix, train_labels)
    svm_pred = [int(value) for value in svm.predict(test_matrix)]
    svm_scores = [float(value) for value in svm.decision_function(test_matrix)]
    return {
        "status": "computed",
        "vectorizer_fit_on": "train",
        "majority": {"predictions": majority, "metrics": binary_evaluation(test_labels, majority, [float(label) for label in majority])},
        "tfidf_logreg_balanced": primary,
        "tfidf_logreg_seeds": logreg_seeds,
        "tfidf_logreg_unbalanced": {"predictions": plain_pred, "metrics": unbalanced},
        "tfidf_svm": {"predictions": svm_pred, "metrics": binary_evaluation(test_labels, svm_pred, svm_scores)},
        "static_tools": static_tool_status(),
        "codebert_frozen_head": {"status": "not_run", "reason": "No frozen classification head checkpoint is trained by this command."},
        "codebert_binary_finetuned": {"status": "not_run", "reason": "No fine-tuned binary checkpoint was found, and this command does not train one."},
        "codebert_multitask": {"status": "not_run", "reason": "Multi-task retired binary classifier training was not executed."},
        "hybrid": {"status": "not_run", "reason": "A hybrid score needs both a trained model and an executed scanner."},
    }


def static_tool_status() -> dict[str, Any]:
    return {
        "semgrep": {
            "status": "not_executed",
            "binary": shutil.which("semgrep"),
            "reason": "The scanner was not run. This is not a detection-coverage result.",
        },
        "codeql": {
            "status": "not_executed",
            "binary": shutil.which("codeql"),
            "reason": "The scanner was not run. Missing language queries are not counted as misses.",
        },
    }


def error_examples(sample_ids: list[str], y_true: list[int], y_pred: list[int], limit: int = 20) -> dict[str, Any]:
    false_positive = [sample_id for sample_id, truth, pred in zip(sample_ids, y_true, y_pred) if truth == 0 and pred == 1][:limit]
    false_negative = [sample_id for sample_id, truth, pred in zip(sample_ids, y_true, y_pred) if truth == 1 and pred == 0][:limit]
    return {"false_positive_ids": false_positive, "false_negative_ids": false_negative, "truncated_to": limit}
