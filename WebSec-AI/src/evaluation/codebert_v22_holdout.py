"""Blind prediction then sealed scoring on custodian-reviewed packages."""

import argparse
from collections import Counter
from datetime import datetime
from pathlib import Path

from src.evaluation import holdout_gate
from src.evaluation.codebert_v2_data import digest
from src.evaluation.codebert_v2_eval import publish
from src.evaluation.codebert_v2_holdout_metrics import evaluate_released
from src.evaluation.codebert_v22_eval import BASE, STUDY, benchmark, cohorts
from src.evaluation.codebert_v22_inference import HEX, load_bound, validate_registry
from src.io_utils import sha256_file
from src.paths import CONFIG_DIR

PLAN = CONFIG_DIR / "codebert_v22_holdout.json"
USES = {"train": "train", "selection": "validation", "calibration": "development"}


def _read(path):
    return holdout_gate._read(path)


def indexed(rows, fields, key="record_id"):
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{key} records must be a nonempty array.")
    result = {}
    for row in rows:
        if (not isinstance(row, dict) or set(row) != fields or not isinstance(row[key], str)
                or not row[key].strip() or row[key] in result):
            raise ValueError(f"Malformed or duplicate {key} record.")
        result[row[key]] = row
    return result


def text_hash(source):
    if not isinstance(source, str) or not source.strip():
        raise ValueError("Source evidence is absent.")
    return digest(source.replace("\r\n", "\n").replace("\r", "\n").encode())


def timestamp(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def intake(bundle, development, registry_path):
    refs, candidate = bundle / "reference.json", bundle / "candidate.json"
    audit = holdout_gate.audit(holdout_gate.PROTOCOL, refs, candidate)
    if audit["status"] != "ELIGIBLE_FOR_CUSTODIAN_REVIEW":
        raise ValueError("The reference inventory or candidate manifest failed the independent eligibility gate.")
    protocol_sha = audit["protocol_sha256"]
    prior, ref_sha = holdout_gate._manifest(refs, protocol_sha, "reference")
    proposed, cand_sha = holdout_gate._manifest(candidate, protocol_sha, "candidate")
    if (audit["reference_sha256"], audit["candidate_sha256"]) != (ref_sha, cand_sha):
        raise ValueError("Input changed during the eligibility check.")
    prior_by_id = {row["record_id"]: row for row in prior}
    links, link_sha = _read(bundle / "links.json")
    indexed_links = indexed(links["records"], {"sample_id", "record_id"}, "sample_id")
    expected_ids = {row["sample_id"] for rows in development.values() for row in rows}
    if set(indexed_links) != expected_ids:
        raise ValueError("Reference links do not cover the exact development cohorts.")
    for role, rows in development.items():
        for row in rows:
            known = prior_by_id.get(indexed_links[row["sample_id"]]["record_id"])
            if known is None or USES[role] not in known["uses"] or known["content_sha256"] != text_hash(row["source_code"]):
                raise ValueError(f"Reference does not bind {role} source and use.")
    features_file, features_sha = _read(bundle / "features.json")
    if set(features_file) != {"records"}:
        raise ValueError("Blinded features envelope must not include labels.")
    features = indexed(features_file["records"], {"record_id", "source_code", "language"})
    if set(features) != {row["record_id"] for row in proposed}:
        raise ValueError("Blinded features do not match registered IDs.")
    for row in proposed:
        feature = features[row["record_id"]]
        if (text_hash(feature["source_code"]) != row["content_sha256"]
                or len(feature["source_code"].encode()) > 131072
                or not isinstance(feature["language"], str) or not feature["language"].strip()):
            raise ValueError("Blinded source or language differs from the accepted package.")
    paths = Path(__file__)
    bindings = {"reference_sha256": ref_sha, "candidate_sha256": cand_sha, "features_sha256": features_sha,
                "links_sha256": link_sha, "eligibility_protocol_sha256": protocol_sha,
                "registry_sha256": sha256_file(registry_path), "holdout_protocol_sha256": sha256_file(PLAN),
                "scorer_sha256": sha256_file(paths), "metrics_sha256": sha256_file(paths.with_name("codebert_v2_holdout_metrics.py"))}
    receipt, intake_sha = _read(bundle / "registration.json")
    if (receipt.get("bindings") != bindings or receipt.get("reference_inventory_complete") is not True
            or receipt.get("licenses_and_label_review_attested") is not True
            or not isinstance(receipt.get("external_registration"), str) or not receipt["external_registration"].strip()):
        raise ValueError("Custody receipt does not bind the frozen model and reviewed corpus.")
    return proposed, features, bindings, intake_sha, timestamp(receipt["registered_at"])


def blind(bundle, output):
    if output.exists():
        raise FileExistsError(output)
    registry, checkpoint = validate_registry(STUDY)
    _, data = cohorts()
    proposed, features, bindings, receipt, _ = intake(bundle, data, STUDY / "model_registry.json")
    binding = registry["binding"]
    model, tokenizer, limit = load_bound(checkpoint, BASE, binding, "cuda")
    if binding["size"] > limit:
        raise ValueError("Frozen context exceeds the architecture limit.")
    source = [features[r["record_id"]] for r in proposed]
    scores, _ = benchmark(model, tokenizer, source, binding["size"], binding["overlap"], (binding["policy"],))
    publish(output, {"bindings": bindings, "registration_sha256": receipt, "scores": [
        {"record_id": r["record_id"], "score": p} for r,p in zip(proposed, scores[binding["policy"]], strict=True)
    ]})


def report_gold(proposed, features, scores, gold, binding, policy):
    ids = {r["record_id"] for r in proposed}
    predictions = indexed(scores["scores"], {"record_id", "score"})
    truth = indexed(gold["records"], {"record_id", "label_status", "label", "reviewer_ids", "adjudication_reference", "cwe"})
    if set(truth) != ids or set(predictions) != ids:
        raise ValueError("Gold and predictions must cover identical registered IDs.")
    statuses, joined = Counter(), []
    for r in proposed:
        rid = r["record_id"]
        row, value = truth[rid], predictions[rid]["score"]
        if type(value) not in (int, float) or not 0 <= value <= 1:
            raise ValueError("Invalid sealed probability.")
        status = row["label_status"]
        if status not in {"verified", "synthetic", "uncertain"}:
            raise ValueError("Unknown evidence quality status.")
        statuses[status] += 1
        if status != "verified":
            continue
        reviewers = row["reviewer_ids"]
        if (not isinstance(reviewers, list) or any(not isinstance(i, str) or not i.strip() for i in reviewers)
                or len({i.strip().casefold() for i in reviewers}) < 2
                or not isinstance(row["adjudication_reference"], str) or not row["adjudication_reference"].strip()
                or type(row["label"]) is not int or row["label"] not in (0, 1)):
            raise ValueError("Verified labels require separate reviewers, adjudication, and a binary decision.")
        joined.append((row["label"], value, r["project_family"], features[rid]["language"], row["cwe"]))
    coverage = {label: len({r[2] for r in joined if r[0] == label}) for label in (0, 1)}
    families = len({r[2] for r in joined})
    ready = families >= policy["min_project_families"] and min(coverage.values()) >= policy["min_families_per_class"]
    metrics = evaluate_released(
        *map(list, zip(*joined)), threshold=binding["threshold"], min_language_per_class=policy["min_language_per_class"],
        min_cwe_positives=policy["min_cwe_positives"], min_project_families=policy["min_project_families"],
        draws=policy["bootstrap_draws"], seed=policy["bootstrap_seed"],
    ) if ready else None
    return {"label_status_counts": statuses, "verified_project_families": families, "families_by_class": coverage,
            "status": "INSUFFICIENT_EVIDENCE" if not ready else (
                "QUARANTINED_INPUTS — VERIFIED SUBSET ONLY" if any(statuses[x] for x in ("synthetic", "uncertain"))
                else "INDEPENDENT_EVALUATION_RECORDED"), "verified_metrics_only": metrics,
            "binding": binding, "production_approval": False}


def score(bundle, output):
    if output.exists():
        raise FileExistsError(output)
    registry, _ = validate_registry(STUDY)
    _, data = cohorts()
    facts, features, bindings, registered_sha, registered = intake(bundle, data, STUDY / "model_registry.json")
    scores, score_sha = _read(bundle / "predictions.json")
    release, release_sha = _read(bundle / "release.json")
    if (scores.get("bindings") != bindings or scores.get("registration_sha256") != registered_sha
            or release.get("registration_sha256") != registered_sha or release.get("predictions_sha256") != score_sha
            or not isinstance(release.get("labels_sha256"), str) or not HEX.fullmatch(release["labels_sha256"])
            or not isinstance(release.get("release_reference"), str) or not release["release_reference"].strip()
            or not registered <= timestamp(release["predictions_deposited_at"]) < timestamp(release["labels_released_at"])):
        raise ValueError("Prediction deposit or label release receipt is not bound to the blinded study.")
    # Check all prediction IDs and probabilities before the gold file is read.
    by_id = indexed(scores["scores"], {"record_id", "score"})
    if set(by_id) != {r["record_id"] for r in facts} or any(
        type(r["score"]) not in (float, int) or not 0 <= r["score"] <= 1 for r in by_id.values()
    ):
        raise ValueError("Sealed predictions do not match the candidate IDs or probability range.")
    gold, gold_sha = _read(bundle / "gold.json")
    if gold_sha != release["labels_sha256"]:
        raise ValueError("The gold data bytes do not match the release receipt.")
    policy, _ = _read(PLAN)
    report = report_gold(facts, features, scores, gold, registry["binding"], policy)
    publish(output, report | {"bindings": bindings, "release_sha256": release_sha,
                              "predictions_sha256": score_sha, "labels_sha256": gold_sha})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("phase", choices=("predict", "score"))
    cli.add_argument("bundle", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    (blind if args.phase == "predict" else score)(args.bundle, args.output)
