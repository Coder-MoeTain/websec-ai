"""Offline context, calibration, and error diagnostics. Never opens test data."""

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import platform
import re
import subprocess

import numpy as np
from scipy.optimize import minimize_scalar
from scipy.special import expit, logit
from sklearn.metrics import auc

from src.evaluation.codebert_v2_context import aggregate, windows
from src.evaluation.codebert_v2_data import bound_rows, digest, group
from src.io_utils import sha256_file
from src.model.classifier import build_classifier
from src.model.tokenizer import CodeTokenizer
from src.schema import line_count
from src.training.checkpoint_load import architecture_errors, load_checkpoint_payload
from src.training.metrics import binary_metrics, probability_curves
from src.training.train import _prepare

BASELINE = "73fd67056994bd7979513e45fb33c73c8b0432ab2428bcac007d81ad821a4b0a"
BASELINE_JOB = "train-20261211T085026Z-bd793ec0"
BASE = Path("/app/models/base/codebert-base")
ARCHIVE = Path("/vault")
INPUTS = Path("/inputs")
STUDY = Path("/study")
POSITIVE = {"0": "secure", "1": "vulnerable"}
TOLERANCE = 1e-4
MATRIX_ARMS = ("source-256", "source-512", "unweighted-256", "focal-256", "sampling-256")


def _read(path):
    return json.loads(path.read_bytes())


def publish(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as file:
        json.dump(value, file, indent=2, allow_nan=False)
        file.write("\n")


def finite_curves(y, p):
    values = probability_curves(y, p)
    pr = values["pr_curve"]
    values["pr_auc_trapezoidal"] = float(auc(pr["recall"], pr["precision"])) if pr else None
    if values["roc_curve"]:
        values["roc_curve"]["thresholds"] = [t if math.isfinite(t) else None
                                                for t in values["roc_curve"]["thresholds"]]
    return values


def _metrics(y, p, threshold=None):
    # Original trainer uses argmax, which breaks exact ties in favor of class 0.
    pred = [int(x > 0.5) if threshold is None else int(x >= threshold) for x in p]
    stats = binary_metrics(y, pred)
    tp, fp, fn = (stats[k] for k in ("true_positive", "false_positive", "false_negative"))
    stats["f2"] = 5 * tp / (5 * tp + 4 * fn + fp) if (tp or fn or fp) else 0.0
    return stats


def _reliability(y, p):
    y = np.asarray(y, dtype=float)
    p = np.asarray(p, dtype=float)
    buckets = np.minimum((p * 10).astype(int), 9)
    bins = []
    for i in range(10):
        used = buckets == i
        if np.any(used):
            bins.append({"bin": i, "count": int(used.sum()), "mean_score": float(p[used].mean()),
                         "positive_rate": float(y[used].mean())})
    return {"brier": float(np.mean((p-y)**2)), "ece_10": sum(
        x["count"] * abs(x["mean_score"] - x["positive_rate"]) for x in bins
    ) / len(y), "reliability_bins": bins}


def calibrate(y, p, *, min_recall=None, min_precision=None):
    if set(y) != {0, 1} or len(y) != len(p) or any(not 0 <= f <= 1 for f in p):
        raise ValueError("Calibration requires aligned binary labels and probability scores.")
    if any(v is not None and not 0 <= v <= 1 for v in (min_recall, min_precision)):
        raise ValueError("Optional operating-point targets must be in [0,1].")
    grid = sorted(set([0.0, 0.5, 1.0, *p]))
    sweep = [{"threshold": t, **_metrics(y, p, t)} for t in grid]
    eligible = [r for r in sweep if r["true_positive"] + r["false_positive"] > 0
                and (min_recall is None or r["recall"] >= min_recall)
                and (min_precision is None or r["precision"] >= min_precision)]
    points = {}
    for name, keys in {"balanced": ("macro_f1", "mcc"), "high_precision": ("precision", "recall"),
                       "high_recall": ("f2", "recall")}.items():
        points[name] = max(eligible, key=lambda x: (*[x[k] for k in keys], x["threshold"]), default=None)
    margins = logit(np.clip(p, 1e-7, 1 - 1e-7))
    target = np.asarray(y)

    def nll(log_temperature):
        scores = margins / math.exp(log_temperature)
        return float(np.mean(np.logaddexp(0, scores) - target * scores))

    fit = minimize_scalar(nll, bounds=(-3, 3), method="bounded")
    temperature = math.exp(fit.x) if fit.success else None
    return {
        "threshold_sweep": sweep, "operating_points": points, "argmax": _metrics(y, p),
        "min_recall": min_recall, "min_precision": min_precision,
        "raw_reliability": _reliability(y, p), "probability_curves": finite_curves(y, p),
        "temperature_experiment": {
            "fit_and_measured_on_same_calibration_rows": True, "used_for_operating_points": False,
            "temperature": temperature, "nll_before": nll(0), "nll_after": float(fit.fun) if fit.success else None,
            "reliability": _reliability(y, expit(margins/temperature)) if temperature is not None else None,
        },
    }


def write_curves(path, calibration):
    """Render the aggregate calibration curves without releasing per-row scores."""
    curves = calibration["probability_curves"]
    sweep = calibration["threshold_sweep"]
    bins = calibration["raw_reliability"]["reliability_bins"]
    pr, roc = curves["pr_curve"], curves["roc_curve"]
    panels = [
        ("Precision vs recall", [(pr["recall"], pr["precision"], "#075985", "precision")]),
        ("True vs false positive rate", [(roc["fpr"], roc["tpr"], "#075985", "TPR"),
                                         ([0, 1], [0, 1], "#64748b", "diagonal")]),
        ("Metrics by threshold", [([p["threshold"] for p in sweep], [p[k] for p in sweep], c, k)
                                  for k, c in (("recall", "#075985"), ("precision", "#a33412"),
                                               ("false_positive_rate", "#166534"))]),
        ("Reliability: observed vs predicted", [([b["mean_score"] for b in bins], [b["positive_rate"] for b in bins],
                                                "#075985", "observed"), ([0, 1], [0, 1], "#64748b", "ideal")]),
    ]
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 520" role="img">',
           '<title>CodeBERT V2 validation and calibration curves</title>',
           '<rect width="760" height="520" fill="white"/>',
           '<g font-family="sans-serif" font-size="13" fill="#0f172a">']
    for i, (title, lines) in enumerate(panels):
        x, y = 40 + (i % 2)*380, 40 + (i // 2)*260
        w, h = 300, 180
        svg += [f'<text x="{x}" y="{y-11}">{title}</text>',
                f'<path d="M {x} {y} v {h} h {w}" fill="none" stroke="#64748b"/>',
                f'<text x="{x-13}" y="{y+5}">1</text>', f'<text x="{x-13}" y="{y+h+5}">0</text>',
                f'<text x="{x+w}" y="{y+h+16}">1</text>']
        for j, (xx, yy, color, label) in enumerate(lines):
            points = " ".join(f"{x+w*a:.2f},{y+h-h*b:.2f}" for a,b in zip(xx, yy, strict=True))
            label_x = x + j*98
            svg += [f'<polyline points="{points}" fill="none" stroke="{color}" stroke-width="1.7"/>',
                    f'<text x="{label_x}" y="{y+h+33}" fill="{color}">{label}</text>']
    svg.append("</g></svg>")
    with path.open("x", encoding="utf-8") as file:
        file.write("\n".join(svg))


def tokenizer_digests(base):
    required = ("config.json", "merges.txt", "vocab.json", "tokenizer_config.json", "special_tokens_map.json")
    optional = ("tokenizer.json", "added_tokens.json")
    return {name: sha256_file(base / name) for name in (*required, *(f for f in optional if (base / f).exists()))}


def load_weights(path, sha, repro, device, job, manifest_sha, epoch):
    import torch
    from transformers import AutoConfig, AutoModel

    if sha256_file(path) != sha:
        raise ValueError("Checkpoint SHA-256 mismatch before loading.")
    base_digests = tokenizer_digests(BASE)
    if any(repro["base_model_files"].get(name) != value for name, value in base_digests.items()):
        raise ValueError("Tokenizer/base model inputs do not match training provenance.")
    if repro["split_manifest_sha256"] != manifest_sha:
        raise ValueError("Reproducibility split manifest mismatch.")
    payload = load_checkpoint_payload(path, expected_sha256=sha)
    if (payload.get("job_id") != job or payload.get("epoch") != epoch
            or payload.get("training_config_sha256") != repro["training_config_sha256"]
            or payload.get("dataset_manifest_sha256") != manifest_sha):
        raise ValueError("Checkpoint training metadata does not match the recorded job.")
    recorded = repro["model_config"]
    if (recorded["pooling"] != "pooler_output" or payload.get("pooling") != recorded["pooling"]
            or payload.get("base_repository") != recorded["repository"]
            or payload.get("label_mapping") != POSITIVE
            or any(payload["model_config"].get(name) != recorded[name]
                   for name in ("dropout", "num_labels", "pooling", "hidden_size", "freeze_encoder"))):
        raise ValueError("Architecture, pooling, or label metadata differs from training provenance.")
    config = AutoConfig.from_pretrained(BASE, local_files_only=True)
    errors = architecture_errors(payload, expected_hidden=config.hidden_size)
    if errors:
        raise ValueError("; ".join(errors))
    if device == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA unavailable; no fallback allowed.")
    model = build_classifier(AutoModel.from_config(config), dropout=0.0)
    model.load_state_dict(payload["model_state"], strict=True)
    model.to(device).eval()
    tokenizer = CodeTokenizer(str(BASE), local_files_only=True)
    limit = min(int(tokenizer.tokenizer.model_max_length),
                int(config.max_position_embeddings) - int(config.pad_token_id) - 1)
    return model, tokenizer, base_digests, limit


def predict(model, tokenizer, rows, size, method, device, *, overlap=0, batch=8):
    import torch

    payload = []
    info = []
    if method == "oracle":
        rows, _ = _prepare(rows, tokenizer, size, True, "validation")
    backend = tokenizer.tokenizer
    for row in rows:
        if method == "oracle":
            encoding = tokenizer.encode(row["source_code"], row.get("code_location"), size, pad=True)
            ids = [encoding.input_ids[:sum(encoding.attention_mask)]]
            flags = {"tokens": encoding.token_count_untruncated, "truncated": encoding.truncated, "fallback": False}
        else:
            parts, flags = windows(backend, row["source_code"], row["language"], size, overlap, method)
            ids = [list(part.ids) for part in parts]
        payload.extend(ids)
        info.append(flags | {"windows": len(ids)})
    flat = []
    with torch.inference_mode():
        for i in range(0, len(payload), batch):
            values = payload[i:i+batch]
            padded = [v + [backend.pad_token_id] * (size - len(v)) for v in values]
            masks = [[1]*len(v) + [0]*(size-len(v)) for v in values]
            logits = model(input_ids=torch.tensor(padded, device=device),
                           attention_mask=torch.tensor(masks, device=device))
            flat.extend(torch.softmax(logits, dim=-1)[:, 1].cpu().tolist())
    scores = []
    cursor = 0
    for row in info:
        n = row["windows"]
        scores.append(flat[cursor:cursor+n])
        cursor += n
    return scores, info


def _error_report(rows, p, info, threshold):
    buckets = defaultdict(list)
    for row, score, item in zip(rows, p, info, strict=True):
        state = ("true_" if bool(score >= threshold) == bool(row["label"]) else "false_") + (
            "positive" if score >= threshold else "negative"
        )
        tokens = item["tokens"]
        length = "over512" if tokens > 512 else ("257to512" if tokens > 256 else "upto256")
        loc = row.get("code_location")
        lines = line_count(row["source_code"])
        if not loc or not lines:
            location = "unknown"
        elif loc["start_line"] == 1 and loc["end_line"] == lines:
            location = "whole_file_annotation"
        else:
            location = "later_half" if loc["start_line"] > lines / 2 else "first_half"
        for name, key in (("language", row["language"]), ("recorded_cwe_not_verified", row["cwe_id"]),
                          ("source", row["provenance"]["source"]), ("token_length", length),
                          ("truncated", str(item["truncated"])), ("confidence_band", str(int(abs(score - threshold)*10))),
                          ("annotation_position", location), ("window_count", "one" if item["windows"] == 1 else "multiple"),
                          ("synthetic", str(bool(row.get("synthetic"))))):
            buckets[(name, key)].append((row["label"], score, state))
    output = defaultdict(dict)
    for (name, value), records in sorted(buckets.items()):
        counts = {k: sum(z[2] == k for z in records)
                  for k in ("true_negative", "false_negative", "true_positive", "false_positive")}
        counts["support"] = len(records)
        counts["independent_result"] = False
        counts["interpretation"] = "insufficient_support" if min(
            sum(z[0] == 0 for z in records), sum(z[0] == 1 for z in records)
        ) < 10 else "descriptive_only"
        output[name][value] = counts
    return output


def _bootstrap(rows, p, threshold):
    clusters = defaultdict(list)
    for r, score in zip(rows, p, strict=True):
        clusters[group(r)].append((r["label"], int(score >= threshold)))
    cells = np.stack([np.bincount([2*y + pred for y, pred in values], minlength=4)
                      for _, values in sorted(clusters.items())])
    rng = np.random.default_rng(42)
    counts = cells[rng.integers(len(cells), size=(2000, len(cells)))].sum(axis=1)
    tn, fp, fn, tp = counts.T
    result = {}
    for name, numer, denom in (("accuracy", tn+tp, counts.sum(axis=1)), ("recall", tp, tp+fn),
                               ("precision", tp, tp+fp), ("specificity", tn, tn+fp)):
        good = denom > 0
        result[name] = {"valid_draws": int(good.sum()), "interval_95": np.quantile(
            numer[good] / denom[good], [0.025, 0.975]
        ).tolist() if np.any(good) else None}
    return {"project_groups": len(clusters), "draws": 2000, "fixed_threshold_conditional": True, "intervals": result}


def context():
    rows = bound_rows(INPUTS, "validation")
    sha = digest((INPUTS / "split_manifest.json").read_bytes())
    repro = _read(ARCHIVE / "baseline-evidence/models/finetuned/codebert-vuln/reproducibility.json")
    model, tokenizer, bindings, support = load_weights(ARCHIVE / f"weights/{BASELINE}/best.pt",
                                                      BASELINE, repro, "cuda", BASELINE_JOB, sha, 7)
    if support < 512:
        raise ValueError("Tokenizer or architecture does not support 512 positions.")
    report = {"checkpoint_sha256": BASELINE, "tokenizer_files": bindings, "sequence_limit": support,
              "scope": "Repeated validation; input strategy ablation on fixed weights; no test data.", "arms": {}}
    labels = [r["label"] for r in rows]
    for tag, size, method, overlap in (("oracle-256", 256, "oracle", 0), ("head-256", 256, "head", 0),
                                       ("head-512", 512, "head", 0), ("sliding-256", 256, "sliding", 0),
                                       ("overlap-256", 256, "sliding", 64),
                                       ("overlap-512", 512, "sliding", 128),
                                       ("functions-256", 256, "functions", 64)):
        import torch
        from time import perf_counter

        torch.cuda.reset_peak_memory_stats()
        start = perf_counter()
        raw, info = predict(model, tokenizer, rows, size, method, "cuda", overlap=overlap)
        elapsed = perf_counter() - start
        choices = {}
        for name in ("max", "mean", "topk") if method in {"sliding", "functions"} else ("max",):
            p = [aggregate(row, name) for row in raw]
            curve = finite_curves(labels, p)
            choices[name] = {"argmax_equivalent": _metrics(labels, p), "average_precision": curve["average_precision"],
                             "roc_auc": curve["roc_auc"]}
        report["arms"][tag] = {
            "seconds": elapsed, "peak_allocated_bytes": torch.cuda.max_memory_allocated(), "size": size,
            "windows": sum(x["windows"] for x in info), "truncated_records": sum(x["truncated"] for x in info),
            "function_parser_fallbacks": sum(x["fallback"] for x in info), "aggregation": choices,
            "oracle_annotations": method == "oracle", "overlap_tokens": overlap,
        }
        print(tag, {key: round(value["argmax_equivalent"]["macro_f1"], 4) for key, value in choices.items()}, flush=True)
    publish(STUDY / "evaluation/context_validation.json", report)
    p, info = predict(model, tokenizer, rows, 256, "head", "cuda")
    p = [r[0] for r in p]
    result = calibrate(labels, p)
    publish(STUDY / "calibration/epoch7_validation_reuse.json", result | {
        "checkpoint_sha256": BASELINE, "split_sha256": sha256_file(INPUTS / "validation.jsonl"),
        "note": "Original validation split was also used for checkpoint selection; descriptive only. No live threshold written.",
        "label_mapping": POSITIVE,
    })
    write_curves(STUDY / "calibration/epoch7_validation_reuse.svg", result)
    publish(STUDY / "error_analysis/epoch7_source_only.json", _error_report(rows, p, info, 0.5))


def _rank_candidates(experiments, run_tag):
    if not re.fullmatch(r"[a-z0-9-]+", run_tag):
        raise ValueError("Invalid run tag.")
    eligible = []
    cohort = None
    for arm in MATRIX_ARMS:
        job = f"codebert-v2-{run_tag}-{arm}"
        folder = experiments / job
        meta = _read(folder / "experiment.json")
        result = _read(folder / "result.json")
        if (meta["arm"] != arm or meta["experiment_id"] != job
                or result["experiment_id"] != job or result.get("status") != "completed"
                or meta.get("test_access") is not False):
            raise ValueError(f"Unexpected experiment metadata: {job}.")
        keys = (meta["split_manifest_sha256"], meta["input_files"])
        if cohort is not None and keys != cohort:
            raise ValueError("Matrix candidates were not fit and compared on the same cohorts.")
        cohort = keys
        summary = _read(folder / "training_summary.json")
        best = next(row["validation"] for row in summary["history"] if row["epoch"] == summary["best_epoch"])
        if (result["epoch"] != summary["best_epoch"]
                or result["validation_macro_f1"] != best["macro_f1"]):
            raise ValueError(f"Checkpoint selection metadata disagrees: {job}.")
        eligible.append((best["macro_f1"], best["recall"], best["precision"], arm, folder))
    return sorted(eligible, key=lambda row: (-row[0], -row[1], -row[2], row[3]))


def compare(run_tag):
    """Score each completed matrix arm on its shared selection cohort."""
    audit = _read(STUDY / "dataset_audit.json")
    manifest_sha = sha256_file(INPUTS / "split_manifest.json")
    if manifest_sha != audit["dataset_manifest_sha256"]:
        raise ValueError("Configured comparison inputs changed.")
    lookup = {row["sample_id"]: row for row in bound_rows(INPUTS, "validation")}
    ids = audit["prototype_ids"]["selection"]
    rows = [lookup[i] for i in ids]
    labels = [r["label"] for r in rows]
    arms = {}

    def score(path, sha, repro, job, split, epoch, size, method, overlap=0):
        model, tokenizer, _, limit = load_weights(path, sha, repro, "cuda", job, split, epoch)
        if size > limit:
            raise ValueError("Comparison exceeds tokenizer or architecture constraints.")
        values, info = predict(model, tokenizer, rows, size, method, "cuda", overlap=overlap)
        p = [aggregate(row, "mean") for row in values]
        curves = finite_curves(labels, p)
        return {
            "checkpoint_sha256": sha, "window_size": size, "method": method, "overlap": overlap,
            "argmax_equivalent": _metrics(labels, p),
            "roc_auc": curves["roc_auc"], "average_precision": curves["average_precision"],
            "pr_auc_trapezoidal": curves["pr_auc_trapezoidal"],
            "raw_reliability": _reliability(labels, p),
            "truncated_records": sum(row["truncated"] for row in info),
        }

    for _, _, _, arm, folder in _rank_candidates(STUDY / "experiments", run_tag):
        meta = _read(folder / "experiment.json")
        result = _read(folder / "result.json")
        arms[arm] = score(folder / "checkpoints/best.pt", result["checkpoint_sha256"],
                          _read(folder / "checkpoints/reproducibility.json"), meta["experiment_id"],
                          meta["split_manifest_sha256"], result["epoch"],
                          meta["config"]["training"]["max_sequence_length"], "head")
    repro = _read(ARCHIVE / "baseline-evidence/models/finetuned/codebert-vuln/reproducibility.json")
    archived = ARCHIVE / f"weights/{BASELINE}/best.pt"
    arms["epoch7-head-reused"] = score(archived, BASELINE, repro, BASELINE_JOB, manifest_sha, 7, 256, "head")
    arms["epoch7-sliding-reused"] = score(archived, BASELINE, repro, BASELINE_JOB, manifest_sha, 7, 256, "sliding")
    publish(STUDY / f"evaluation/matrix_selection-{run_tag}.json", {
        "scope": "Development selection only. Historical epoch-7 arms also selected on these rows.",
        "ordered_selection_ids_sha256": digest("\n".join(ids).encode()),
        "validation_sha256": sha256_file(INPUTS / "validation.jsonl"),
        "arms": arms,
    })


def candidate(min_recall, min_precision, run_tag):
    from time import perf_counter
    import torch
    import transformers

    audit = _read(STUDY / "dataset_audit.json")
    if sha256_file(INPUTS / "split_manifest.json") != audit["dataset_manifest_sha256"]:
        raise ValueError("Configured calibration inputs changed.")
    ranked = _rank_candidates(STUDY / "experiments", run_tag)
    macro_f1, recall, precision, arm, folder = ranked[0]
    meta = _read(folder / "experiment.json")
    selected = _read(folder / "result.json")
    path = folder / "checkpoints/best.pt"
    repro = _read(folder / "checkpoints/reproducibility.json")
    ids = audit["prototype_ids"]["calibration"]
    lookup = {r["sample_id"]: r for r in bound_rows(INPUTS, "validation")}
    rows = [lookup[i] for i in ids]
    selection_rows = [lookup[i] for i in audit["prototype_ids"]["selection"]]
    size = int(meta["config"]["training"]["max_sequence_length"])
    job = meta["experiment_id"]
    sha = selected["checkpoint_sha256"]
    model, tokenizer, binding, limit = load_weights(path, sha, repro, "cuda", job, meta["split_manifest_sha256"],
                                                    selected["epoch"])
    if size > limit:
        raise ValueError("Candidate exceeds tokenizer or architecture constraints.")
    # Register exactly two deployment-available context policies before
    # scoring calibration. Break ties in favor of the cheaper head policy.
    policies = {"head": ("head", 0), "sliding_mean": ("sliding", size // 4)}
    selection_policy = {}
    for mode, (method, overlap) in policies.items():
        scores, _ = predict(model, tokenizer, selection_rows, size, method, "cuda", overlap=overlap)
        selection_policy[mode] = _metrics([row["label"] for row in selection_rows],
                                          [aggregate(value, "mean") for value in scores])
    policy = max(policies, key=lambda mode: (selection_policy[mode]["macro_f1"],
                                              selection_policy[mode]["recall"], mode == "head"))
    method, overlap = policies[policy]
    raw, info = predict(model, tokenizer, rows, size, method, "cuda", overlap=overlap)
    p = [aggregate(row, "mean") for row in raw]
    result = calibrate([r["label"] for r in rows], p, min_recall=min_recall, min_precision=min_precision)
    point = result["operating_points"]["balanced"]
    binding_info = {
        "checkpoint_sha256": sha, "model_id": f"codebert-v2-{sha}", "experiment_id": job, "arm": arm,
        "tokenizer_files": binding, "source_validation_sha256": sha256_file(INPUTS / "validation.jsonl"),
        "architecture": repro["model_config"], "dataset_version": _read(INPUTS / "split_manifest.json")["dataset_version"],
        "ordered_calibration_ids_sha256": digest("\n".join(ids).encode()),
        "training_split_manifest_sha256": meta["split_manifest_sha256"],
        "training_config_sha256": repro["training_config_sha256"],
        "input_policy": f"source_only_{policy}", "max_length": size, "label_mapping": POSITIVE,
        "aggregation": "mean_vulnerable_probability_per_record", "window_overlap_tokens": overlap,
        "threshold_rule": "vulnerable iff score >= threshold",
        "model_version": "2.0-research",
        "selection_context_policy_comparison": selection_policy,
        "preprocessing_sha256": sha256_file(Path(__file__).with_name("codebert_v2_context.py")),
        "evaluator_sha256": sha256_file(Path(__file__)),
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "selection_rule": "selection macro-F1, then recall, then precision, then arm ID ascending",
        "selection_ranking": [{"macro_f1": m, "recall": r, "precision": p, "arm": a} for m, r, p, a, _ in ranked],
        "selection_metrics": {"macro_f1": macro_f1, "recall": recall, "precision": precision},
        "independent_test_access": False,
    }
    revision = digest(json.dumps({
        key: value for key, value in binding_info.items() if key != "created_utc"
    } | {"min_precision": min_precision, "min_recall": min_recall}, sort_keys=True).encode())
    binding_info["calibration_revision_sha256"] = revision
    key = f"{sha[:16]}-{revision[:12]}"
    publish(STUDY / f"calibration/{key}.json", result | binding_info)
    write_curves(STUDY / f"calibration/{key}.svg", result)
    threshold = point["threshold"] if point is not None else None
    if threshold is not None:
        publish(STUDY / f"error_analysis/{key}.json",
                {"grouped_errors": _error_report(rows, p, info, threshold),
                 "project_bootstrap": _bootstrap(rows, p, threshold), "threshold": threshold, **binding_info})
    # Take both short and long inputs, keep the same preprocessing, and check
    # both single and batched inference separately on each accelerator.
    short = min(range(len(info)), key=lambda i: info[i]["tokens"])
    long = max(range(len(info)), key=lambda i: info[i]["tokens"])
    fixtures = [rows[short], rows[long]]
    agree = []
    all_scores = {}
    device_seconds = {}
    for target in ("cuda", "cpu"):
        start = perf_counter()
        model.to(target)
        values = [[aggregate(x, "mean") for x in predict(
            model, tokenizer, fixtures, size, method, target, overlap=overlap, batch=batch
        )[0]]
                  for batch in (1, 2, 2)]
        if target == "cuda":
            torch.cuda.synchronize()
        device_seconds[target] = perf_counter() - start
        all_scores[target] = values
        agree.extend(abs(a-b) for series in values[1:] for a,b in zip(values[0], series, strict=True))
    del model
    torch.cuda.empty_cache()
    agree.extend(abs(a-b) for a,b in zip(all_scores["cuda"][1], all_scores["cpu"][1], strict=True))
    classify = (lambda score: score >= threshold) if threshold is not None else (lambda score: score > .5)
    same = len({tuple(map(classify, scores)) for runs in all_scores.values() for scores in runs}) == 1
    try:
        driver = subprocess.check_output(["nvidia-smi", "--query-gpu=driver_version", "--format=csv,noheader"],
                                         text=True, timeout=5).strip()
    except (OSError, subprocess.SubprocessError):
        driver = None
    publish(STUDY / f"evaluation/{key}_compatibility.json", binding_info | {
        "tolerance_abs": TOLERANCE, "max_abs_delta": max(agree), "label_agreement": same,
        "status": "VERIFIED" if max(agree) <= TOLERANCE and same else "FAILED",
        "input_tokens": [info[i]["tokens"] for i in (short, long)], "scores": all_scores, "seconds": device_seconds,
        "python": platform.python_version(), "torch": torch.__version__, "transformers": transformers.__version__,
        "cuda": torch.version.cuda, "gpu": torch.cuda.get_device_name(0), "nvidia_driver": driver,
        "native_windows": "NOT_VERIFIED", "gpu_memory_allocated_after_model_release_bytes": torch.cuda.memory_allocated(),
    })
    publish(STUDY / f"model_metadata/{key}.json", binding_info | {
        "status": "EVALUATION_PENDING" if threshold is not None else "CALIBRATION_REQUIRED",
        "checkpoint_relative_to_research_root": path.relative_to(STUDY).as_posix(), "threshold": threshold,
        "calibration_report": f"calibration/{key}.json", "probability_calibration_applied": None,
        "eligible_for_production": False, "registered_test_result": None,
        "evaluation": "BLOCKED — independent custodian inventory and blinded holdout unavailable",
    })
    print({"checkpoint": sha, "threshold": threshold, "arm": arm, "max_cpu_cuda_delta": max(agree),
           "label_agreement": same}, flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("phase", choices=("context", "candidate", "compare"))
    cli.add_argument("--min-recall", type=float)
    cli.add_argument("--min-precision", type=float)
    cli.add_argument("--run-tag", default="20261211")
    args = cli.parse_args()
    if args.phase == "context":
        context()
    elif args.phase == "compare":
        compare(args.run_tag)
    else:
        candidate(args.min_recall, args.min_precision, args.run_tag)
