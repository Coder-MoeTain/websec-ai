"""V2.2 paired-seed development comparison, calibration and exact replay."""

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
from statistics import mean, stdev
import subprocess

from scipy.special import expit, logit
from sklearn.model_selection import GroupShuffleSplit

from src.dataset.code_norm import normalize_code
from src.evaluation.codebert_v2_data import bound_rows, digest, near_pairs, shingles
from src.evaluation.codebert_v2_eval import _metrics, _reliability, calibrate, finite_curves, publish
from src.evaluation.codebert_v22_context import POLICIES, combine, evidence, score_batch, segment, strategy
from src.evaluation.codebert_v22_data import NEAR, components
from src.evaluation.codebert_v22_inference import LABELS, METHOD, MODEL_VERSION, load_bound, tokenizer_files, validate_registry
from src.io_utils import sha256_file
from src.paths import CONFIG_DIR, MODELS_DIR

INPUTS = Path("/inputs")
STUDY = Path("/study")
BASE = MODELS_DIR / "base/codebert-base"
PLAN = CONFIG_DIR / "codebert_v22.json"
V20 = Path("/legacy")
VAULT = Path("/vault")
ARM_SIZE = {"source-256": 256, "source-512": 512}
ARCHIVED = (
    ("epoch6", VAULT / "active/best.pt", VAULT / "active/reproducibility.json",
     "train-20261211T094341Z-cfb181de", 6, "b56e7d1ff5ae16aceb803fdbfafa7ac2319ff8ba5bc15394e67df3d6b2cabe68"),
    ("epoch7", V20 / "weights/73fd67056994bd7979513e45fb33c73c8b0432ab2428bcac007d81ad821a4b0a/best.pt",
     V20 / "baseline-evidence/models/finetuned/codebert-vuln/reproducibility.json",
     "train-20261211T085026Z-bd793ec0", 7, "73fd67056994bd7979513e45fb33c73c8b0432ab2428bcac007d81ad821a4b0a"),
)


def _read(path):
    return json.loads(path.read_bytes())


def cohorts():
    audit = _read(STUDY / "dataset_audit.json")
    if (audit["dataset_manifest_sha256"] != sha256_file(INPUTS / "split_manifest.json")
            or audit["protocol"] != "codebert-v2.2-grouped-dev-v1" or any(audit["known_project_overlap"].values())):
        raise ValueError("Dataset audit is not bound to known-project-disjoint development splits.")
    all_rows = {r["sample_id"]: r for split in ("train", "validation") for r in bound_rows(INPUTS, split)}
    by_role = {role: [all_rows[i] for i in ids] for role, ids in audit["prototype_ids"].items()}
    return audit, by_role


def _packed_digest(rows):
    return digest(b"".join(json.dumps(row, ensure_ascii=False).encode("utf-8") + b"\n" for row in rows))


def benchmark(model, tokenizer, rows, size, overlap, policies, *, device="cuda", include_evidence=False, batch=8):
    scores, details = {policy: [] for policy in policies}, {}
    kinds = tuple(dict.fromkeys(strategy(policy) for policy in policies))
    for kind in kinds:
        flat = []
        index = []
        for row in rows:
            windows, flags = segment(tokenizer, row["source_code"], row["language"], size, overlap, kind)
            index.append((len(flat), len(windows), flags))
            flat.extend(windows)
        p = score_batch(model, tokenizer, flat, size, device, batch=batch)
        details[kind] = []
        for start, n, flags in index:
            ws, ps = flat[start:start+n], p[start:start+n]
            for policy in policies:
                if strategy(policy) == kind:
                    scores[policy].append(combine(ws, ps, policy))
            details[kind].append(flags | {"window_count": n} | (
                {"windows": evidence(ws, ps)} if include_evidence else {}))
    return scores, details


def metrics(y, p, threshold=None):
    curves = finite_curves(y, p)
    stats = _metrics(y, p, threshold)
    reliability = _reliability(y, p)
    return stats | {k: curves[k] for k in ("roc_auc", "average_precision", "pr_auc_trapezoidal")} | {
        k: reliability[k] for k in ("brier", "ece_10")}


def provenance(checkpoint, repro_file, job, epoch, sha):
    repro = _read(repro_file)
    all_files = tokenizer_files(BASE)
    if any(v != repro["base_model_files"].get(k) for k, v in all_files.items()) or sha256_file(checkpoint) != sha:
        raise ValueError("Training checkpoint or tokenizer does not match lineage.")
    return {"checkpoint_sha256": sha, "training_job": job, "checkpoint_epoch": epoch,
            "training_split_sha256": repro["split_manifest_sha256"], "training_config_sha256": repro["training_config_sha256"],
            "tokenizer_files": all_files}


def sweep(y, p):
    all_points = calibrate(y, p)
    options = [m for m in all_points["threshold_sweep"] if m["true_positive"] + m["false_positive"]]
    best = max(options, key=lambda x: (x["f1"], x["mcc"], x["threshold"]))
    cut = best["threshold"]
    lower = max((x for x in p if x < cut), default=0.0)
    deployed = (lower + cut) / 2
    result = all_points["operating_points"] | {
        "default_0_5": {"threshold": .5, **_metrics(y, p, .5)},
        "f1": {"threshold": deployed, "observed_cutoff": cut, **_metrics(y, p, deployed)},
    }
    return {"operating_points": result, "metrics_at_f1": metrics(y, p, deployed),
            "threshold_sweep": all_points["threshold_sweep"], "curves": all_points["probability_curves"],
            "reliability": all_points["raw_reliability"]}


def temperature_comparison(rows, p):
    y = [r["label"] for r in rows]
    norm = [normalize_code(r["source_code"], r["language"]) for r in rows]
    terms = [shingles(n["tokens"]) for n in norm]
    groups = components(rows, norm, [(i, j) for i, j in near_pairs(terms, terms, NEAR) if i < j])
    split = GroupShuffleSplit(n_splits=30, test_size=.5, random_state=220)
    for fit, score in split.split(rows, groups=groups):
        fit_y, score_y = [y[i] for i in fit], [y[i] for i in score]
        if min(tuple(fit_y.count(k) for k in (0,1)) + tuple(score_y.count(k) for k in (0,1))) < 12:
            continue
        fit_report = calibrate(fit_y, [p[i] for i in fit])
        temperature = fit_report["temperature_experiment"]["temperature"]
        if temperature is None:
            continue
        score_p = [p[i] for i in score]
        scaled = expit(logit([min(1-1e-7, max(1e-7, x)) for x in score_p])/temperature).tolist()
        return {"temperature": temperature, "fit_records": len(fit), "threshold_diagnostic_records": len(score),
                "fit_id_sha256": digest("\n".join(rows[i]["sample_id"] for i in fit).encode()),
                "diagnostic_id_sha256": digest("\n".join(rows[i]["sample_id"] for i in score).encode()),
                "raw": sweep(score_y, score_p), "temperature_scaled": sweep(score_y, scaled),
                "used_for_registry": False, "scope": "Group-disjoint temperature fit; diagnostics are not final test."}
    return {"status": "BLOCKED — no calibration subpartition with both-class support", "used_for_registry": False}


def errors(rows, p, details, threshold):
    groups = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
    records = []
    for row, score, detail in zip(rows, p, details, strict=True):
        label = row["label"]
        pred = int(score >= threshold)
        state = ("true_" if label == pred else "false_") + ("positive" if pred else "negative")
        flags = {"language": row["language"], "length": "over_512" if detail["content_tokens"] > 510 else
                 "256_to_512" if detail["content_tokens"] > 254 else "max_256",
                 "truncated": str(detail["truncated"]), "function_fallback": str(detail["function_fallback"]),
                 "source": row["provenance"]["source"],
                 "synthetic": str(bool(row.get("synthetic"))), "certainty": row["validation"].get("status", "unknown"),
                 "score_margin": "under_0.1" if abs(score-threshold) < .1 else "at_least_0.1"}
        for group, value in flags.items():
            groups[group][value][state] += 1
        records.append({"id": row["sample_id"], "dataset_label": label, "score": score, "outcome": state,
                        "file": row["provenance"].get("file"), **flags, "context": detail})
    return {"slices": groups, "records": records, "scope": "Recorded development labels; no causal claims or relabeling."}


def _seed_job(plan, arm, seed):
    return STUDY / "experiments" / f"codebert-v22-{plan['run_tag']}-{arm}-s{seed}"


def _key_stats(run_metrics):
    keys = ("accuracy", "precision", "recall", "specificity", "f1", "macro_f1", "mcc", "roc_auc",
            "average_precision", "pr_auc_trapezoidal", "brier", "ece_10", "false_positive_rate", "false_negative_rate")
    return {k: {"mean": mean(r[k] for r in run_metrics), "sample_std": stdev(r[k] for r in run_metrics)}
            for k in keys}


def evaluate():
    import torch
    import transformers

    plan = _read(PLAN)
    if (plan["seeds"] != [42, 43, 44] or plan["registered_seed"] != 42
            or set(plan["training_arms"]) != set(ARM_SIZE)
            or plan["calibration_policy"] != METHOD or plan["top_k"] != 3):
        raise ValueError("V2.2 evaluation requires its registered plan.")
    audit, data = cohorts()
    select, cal = data["selection"], data["calibration"]
    y = [r["label"] for r in select]
    expected_inputs = {"train": {"sha256": _packed_digest(data["train"]), "records": len(data["train"])},
                       "validation": {"sha256": _packed_digest(select), "records": len(select)}}
    per_arm, lineage = {}, {}
    for arm in plan["training_arms"]:
        size = ARM_SIZE[arm]
        overlap = int(size * plan["sliding_overlap_fraction"])
        per_arm[arm], lineage[arm] = {}, {}
        for seed in plan["seeds"]:
            folder = _seed_job(plan, arm, seed)
            run = _read(folder / "result.json")
            spec = _read(folder / "experiment.json")
            if (run["status"] != "completed" or run["experiment_id"] != folder.name
                    or spec["input_files"] != expected_inputs or spec["config"]["training"]["seed"] != seed
                    or spec["config"]["training"]["max_sequence_length"] != size or spec["test_access"] is not False):
                raise ValueError("Mismatched or incomplete matrix.")
            path = folder / "checkpoints/best.pt"
            prov = provenance(path, folder / "checkpoints/reproducibility.json", folder.name,
                              run["epoch"], run["checkpoint_sha256"])
            lineage[arm][seed] = prov
            model, tokenizer, limit = load_bound(path, BASE, prov, "cuda")
            if size > limit:
                raise ValueError("Requested model window exceeds tokenizer/encoder.")
            pred, detail = benchmark(model, tokenizer, select, size, overlap, POLICIES)
            per_arm[arm][seed] = {policy: metrics(y, p) | {
                "truncated_records": sum(d["truncated"] for d in detail[strategy(policy)]),
                "windows": sum(d["window_count"] for d in detail[strategy(policy)]),
                "parser_fallbacks": sum(d["function_fallback"] for d in detail[strategy(policy)]),
            } for policy, p in pred.items()}
            print(arm, seed, {p: round(m["mcc"], 4) for p,m in per_arm[arm][seed].items()}, flush=True)
            del model
    aggregates = {arm: {policy: _key_stats([runs[seed][policy] for seed in plan["seeds"]])
                        for policy in POLICIES} for arm, runs in per_arm.items()}
    ranks = [(arm, policy) for arm in aggregates for policy in POLICIES]
    ranks.sort(key=lambda pair: (*(-aggregates[pair[0]][pair[1]][key]["mean"]
                                   for key in ("mcc", "macro_f1", "average_precision")), *pair))
    archived = {}
    for name, path, repro_path, job, epoch, sha in ARCHIVED:
        prov = provenance(path, repro_path, job, epoch, sha)
        model, tokenizer, limit = load_bound(path, BASE, prov, "cuda")
        if limit < 512:
            raise ValueError("Archived CodeBERT tokenizer does not support 512 positions.")
        values = {}
        for size in (256, 512):
            scores, _ = benchmark(model, tokenizer, select, size, size//4, ("head", "sliding_mean"))
            values[str(size)] = {policy: metrics(y, p) for policy, p in scores.items()}
        archived[name] = values | {"checkpoint_sha256": sha}
        del model
    publish(STUDY / "selection_comparison.json", {
        "plan": plan, "plan_sha256": sha256_file(PLAN), "dataset_version": audit["dataset_version"],
        "selection_sha256": expected_inputs["validation"]["sha256"], "scope": "Development selection; archived arms are retrospective.",
        "matrix": per_arm, "matrix_checkpoint_identities": lineage, "mean_and_sample_std": aggregates,
        "archived": archived, "rank_order": ranks,
    })
    arm, policy = ranks[0]
    seed = plan["registered_seed"]
    size = ARM_SIZE[arm]
    overlap = int(size * plan["sliding_overlap_fraction"])
    folder = _seed_job(plan, arm, seed)
    path = folder / "checkpoints/best.pt"
    prov = lineage[arm][seed]
    model, tokenizer, limit = load_bound(path, BASE, prov, "cuda")
    if size > limit:
        raise ValueError("Frozen policy exceeds model context support.")
    scores, details = benchmark(model, tokenizer, cal, size, overlap, (policy,), include_evidence=True)
    p = scores[policy]
    details = details[strategy(policy)]
    raw = sweep([r["label"] for r in cal], p)
    threshold = raw["operating_points"]["f1"]["threshold"]
    ctx = Path(__file__).with_name("codebert_v22_context.py")
    binding = prov | {"model_version": MODEL_VERSION, "dataset_version": audit["dataset_version"],
                      "calibration_dataset_version": f"{audit['dataset_version']}:grouped-dev-v1:{_packed_digest(cal)}",
                      "calibration_timestamp": datetime.now(timezone.utc).isoformat(),
                      "threshold": threshold, "method": METHOD, "label_mapping": LABELS, "policy": policy, "size": size,
                      "overlap": overlap, "top_k": plan["top_k"], "context_source_sha256": sha256_file(ctx),
                      "inference_source_sha256": sha256_file(ctx.with_name("codebert_v22_inference.py"))}
    report = {"binding": binding, "scope": "Development calibration only; no independent labels.",
              "raw": raw, "temperature_comparison": temperature_comparison(cal, p)}
    error = errors(cal, p, details, threshold) | {"binding": binding}
    # Check shortest/longest and one example furthest from threshold on each
    # available side. Keep policy, preprocessing, and threshold unchanged.
    cases = {min(range(len(cal)), key=lambda i: details[i]["content_tokens"]),
             max(range(len(cal)), key=lambda i: details[i]["content_tokens"])}
    for side in (True, False):
        candidates = [i for i in range(len(cal)) if (p[i] >= threshold) == side]
        if candidates:
            cases.add(max(candidates, key=lambda i: abs(p[i]-threshold)))
    fixtures = [cal[i] for i in sorted(cases)]
    parity = {}
    for device in ("cuda", "cpu"):
        model.to(device)
        parity[device] = [benchmark(model, tokenizer, fixtures, size, overlap, (policy,), device=device, batch=batch)[0][policy]
                          for batch in (1, 4, 4)]
    max_delta = max(abs(a-b) for predictions in parity.values() for series in predictions
                    for a,b in zip(series, parity["cuda"][0], strict=True))
    same = len({tuple(v >= threshold for v in x) for series in parity.values() for x in series}) == 1
    del model
    torch.cuda.empty_cache()
    try:
        driver = subprocess.check_output(["nvidia-smi", "--query-gpu=driver_version", "--format=csv,noheader"],
                                         text=True, timeout=5).strip()
    except (OSError, subprocess.SubprocessError):
        driver = None
    compatibility = {"binding": binding, "batch_sizes": [1,4,4], "numerical_tolerance": 1e-4,
                     "max_probability_delta": max_delta, "same_classes": same, "probabilities": parity,
                     "content_tokens": [details[i]["content_tokens"] for i in sorted(cases)],
                     "passed": max_delta <= 1e-4 and same, "python": platform.python_version(),
                     "torch": torch.__version__, "transformers": transformers.__version__, "cuda": torch.version.cuda,
                     "gpu": torch.cuda.get_device_name(0), "driver": driver, "native_windows": "NOT_QUALIFIED"}
    publish(STUDY / "calibration.json", report)
    publish(STUDY / "error_analysis.json", error)
    publish(STUDY / "compatibility.json", compatibility)
    if not compatibility["passed"]:
        raise ValueError("CPU/CUDA parity failed; registry was not published.")
    publish(STUDY / "model_registry.json", {
        "binding": binding, "status": "RESEARCH", "production_eligible": False,
        "checkpoint_file": path.relative_to(STUDY).as_posix(), "calibration_file": "calibration.json",
        "calibration_file_sha256": sha256_file(STUDY / "calibration.json"),
        "independent_evaluation": "BLOCKED", "independent_results": None,
    })
    publish(STUDY / "independent_status.json", {
        "binding": binding, "status": "BLOCKED", "historical_test_opened": False, "independent_rows_scored": 0,
        "missing": ["Complete prior-use inventory linked to the frozen V2.2 cohorts",
                    "Fresh repository-disjoint candidate features and verified custodian labels"],
        "independent_language_results": {lang: None for lang in ("java", "php", "python", "javascript")},
        "independent_cwe_results": None, "release_approval": False,
    })
    print({"arm": arm, "policy": policy, "threshold": threshold, "max_cpu_cuda_delta": max_delta}, flush=True)


def replicate():
    registry, checkpoint = validate_registry(STUDY)
    binding = registry["binding"]
    az, dataset = cohorts()
    rows = dataset["calibration"]
    if not binding["calibration_dataset_version"].endswith(":"+_packed_digest(rows)) or az["dataset_version"] != binding["dataset_version"]:
        raise ValueError("Calibration cohort differs from frozen package.")
    model, tok, _ = load_bound(checkpoint, BASE, binding, "cuda")
    scores, _ = benchmark(model, tok, rows, binding["size"], binding["overlap"], (binding["policy"],))
    values = sweep([r["label"] for r in rows], scores[binding["policy"]])
    matched = values["operating_points"]["f1"] == _read(STUDY / "calibration.json")["raw"]["operating_points"]["f1"]
    publish(STUDY / "calibration_replay.json", {"binding": binding, "exact_point_and_cells_match": matched,
                                              "recomputed": values["operating_points"]["f1"]})
    if not matched:
        raise ValueError("Calibration point replay mismatch.")
    print("Exact threshold and validation confusion counts reproduced.", flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("phase", choices=("evaluate", "replicate"))
    args = cli.parse_args()
    (evaluate if args.phase == "evaluate" else replicate)()
