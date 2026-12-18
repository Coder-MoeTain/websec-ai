"""Freeze, predict blind, and score a custodian-released offline cohort."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import platform
import re
from typing import Any

import numpy as np

from src.dataset import code_norm, split
from src.evaluation import baseline_study, holdout_gate, project_transfer, shortcut_study
from src.io_utils import sha256_file, sha256_text
from src.paths import REPORTS_DIR, SPLITS_DIR

PROTOCOL_SHA = "e21419ab6e0ebbe573e4c8ca1b2e7f1f3384f577f42a604e016679d5e8354180"
WORKFLOW = "websec-confirmatory-v1"
MAX_BYTES = 64 * 1024 * 1024
MAX_SOURCE_BYTES = 200_000
MODEL_NAMES = (*baseline_study.MODELS, "syntax_only_tfidf")
ATTACHMENTS = ("lock_sha256", "reference_sha256", "candidate_sha256", "links_sha256", "features_sha256")
USE = {"train": "train", "validation": "validation", "test": "prior_evaluation"}


def _read(path: Path) -> tuple[dict, str]:
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError(f"{path.name}: duplicate JSON field.")
        return obj

    with path.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError(f"{path.name}: artifact exceeds the study input limit.")
    payload = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(payload, dict):
        raise ValueError(f"{path.name}: expected a JSON object.")
    return payload, hashlib.sha256(raw).hexdigest()


def _shape(obj: Any, keys: set[str], context: str) -> None:
    if not isinstance(obj, dict) or set(obj) != keys:
        raise ValueError(f"{context}: unexpected artifact fields.")


def _digest(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def content_sha256(source: str) -> str:
    return sha256_text(source.replace("\r\n", "\n").replace("\r", "\n"))


def _utc(value: Any) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value):
        raise ValueError("Custodian receipt timestamps must use UTC YYYY-MM-DDTHH:MM:SSZ.")
    return datetime.fromisoformat(value)


def _by_id(artifact: dict, fields: set[str], context: str, *, key: str = "record_id") -> dict[str, dict]:
    _shape(artifact, {"records"}, context)
    rows = artifact["records"]
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{context}: missing records.")
    output = {}
    for row in rows:
        _shape(row, fields, context)
        identity = row[key]
        if not _text(identity) or identity in output:
            raise ValueError(f"{context}: missing or duplicate record ID.")
        output[identity] = row
    return output


def _runtime() -> dict:
    files = (__file__, baseline_study.__file__, code_norm.__file__, split.__file__,
             shortcut_study.__file__, holdout_gate.__file__, project_transfer.__file__)
    return {
        "implementation_sha256": {Path(path).name: sha256_file(Path(path)) for path in files},
        "python_minor": ".".join(platform.python_version_tuple()[:2]),
        "dependency_versions": {
            name: version(name)
            for name in ("numpy", "scikit-learn", "scipy", "tree-sitter",
                         *(f"tree-sitter-{lang}" for lang in shortcut_study.LANGUAGES))
        },
    }


def _tokens(row: dict) -> list[str] | None:
    if row["language"] not in shortcut_study.LANGUAGES:
        return None
    if len(row["source_code"].encode("utf-8")) > MAX_SOURCE_BYTES:
        return None
    return shortcut_study.syntax_tokens(row["source_code"], row["language"])


def _eligible(rows: list[dict]) -> list[tuple[dict, str]]:
    eligible = []
    for row in rows:
        if not row["synthetic"] and (tokens := _tokens(row)):
            eligible.append((row, " ".join(tokens)))
    return eligible


def _context(directory: Path) -> tuple[dict, dict, list, list]:
    if sha256_file(holdout_gate.PROTOCOL) != PROTOCOL_SHA:
        raise ValueError("The registered protocol bytes changed.")
    splits, _, dataset = baseline_study.load_frozen_splits(directory)
    train, test = (_eligible(splits[name]) for name in ("train", "test"))
    if not train or not test:
        raise ValueError("No compatible training or in-domain reference records.")

    def selection(eligible: list) -> dict:
        return {"records": len(eligible),
                "sample_ids_sha256": sha256_text("\n".join(row["sample_id"] for row, _ in eligible))}

    return {
        "workflow": WORKFLOW,
        "protocol_sha256": PROTOCOL_SHA,
        "split_manifest_sha256": dataset["manifest_sha256"],
        "runtime": _runtime(),
        "training": selection(train),
        "in_domain": selection(test),
        "rules": {"fit_split": "train", "synthetic": "excluded", "nonparseable": "excluded_before_labels",
                  "seed": baseline_study.DEFAULT_SEED, "max_source_bytes": MAX_SOURCE_BYTES,
                  "models": list(MODEL_NAMES), "retired_binary_classifier": "not_run"},
    }, splits, train, test


def freeze(directory: Path) -> dict:
    return _context(directory)[0]


def provenance(directory: Path) -> dict:
    splits, _, dataset = baseline_study.load_frozen_splits(directory)
    result: dict[str, Any] = {}
    for name, rows in splits.items():
        counts: dict[str, Counter] = {}
        for row in rows:
            item = row["provenance"]
            tally = counts.setdefault(item["source"], Counter())
            tally["records"] += 1
            for field in ("observed_on", "commit_date", "commit", "source_reference",
                          "project_id", "license", "reviewers"):
                tally[field] += bool(item.get(field) or row.get(field))
        result[name] = {source: dict(tally) for source, tally in sorted(counts.items())}
    return {
        "status": "NOT_AN_ATTESTED_REFERENCE_MANIFEST",
        "split_manifest_sha256": dataset["manifest_sha256"],
        "counts_by_split_and_source": result,
        "scope": "Presence only; source dates, canonical family/clone IDs, and prior-use completeness require evidence.",
    }


def _intake(directory: Path, paths: dict[str, Path]) -> tuple:
    expected, splits, train, test = _context(directory)
    lock, lock_sha = _read(paths["lock"])
    if lock != expected:
        raise ValueError("Study lock does not match the current code, dependencies, and frozen data.")
    _, reference_bytes_sha = _read(paths["reference"])
    _, candidate_bytes_sha = _read(paths["candidate"])
    gate = holdout_gate.audit(holdout_gate.PROTOCOL, paths["reference"], paths["candidate"])
    if gate["status"] != "ELIGIBLE_FOR_CUSTODIAN_REVIEW":
        raise ValueError("The blinded holdout manifests did not pass the eligibility gate.")
    known, reference_sha = holdout_gate._manifest(paths["reference"], PROTOCOL_SHA, "reference")
    proposed, candidate_sha = holdout_gate._manifest(paths["candidate"], PROTOCOL_SHA, "candidate")
    if (gate["reference_sha256"] != reference_sha or gate["candidate_sha256"] != candidate_sha
            or reference_bytes_sha != reference_sha or candidate_bytes_sha != candidate_sha):
        raise ValueError("Holdout manifest changed during verification.")
    links, links_sha = _read(paths["links"])
    mapping = _by_id(links, {"sample_id", "record_id"}, "reference links", key="sample_id")
    if set(mapping) != {row["sample_id"] for rows in splits.values() for row in rows}:
        raise ValueError("The reference links do not cover exactly the frozen split records.")
    known_by_id = {row["record_id"]: row for row in known}
    linked: dict[str, dict] = {}
    already_linked = set()
    for name, rows in splits.items():
        for row in rows:
            record_id = mapping[row["sample_id"]]["record_id"]
            if not _digest(record_id) or record_id in already_linked:
                raise ValueError("Reference links must be one-to-one and bound to canonical records.")
            reference = known_by_id.get(record_id)
            if (reference is None or USE[name] not in reference["uses"]
                    or reference["content_sha256"] != content_sha256(row["source_code"])):
                raise ValueError("A reference link does not match the frozen source or its recorded use.")
            already_linked.add(record_id)
            linked[row["sample_id"]] = reference

    features, features_sha = _read(paths["features"])
    by_id = _by_id(features, {"record_id", "language", "source", "source_code"}, "blinded features")
    if set(by_id) != {row["record_id"] for row in proposed}:
        raise ValueError("Blinded features do not cover exactly the candidate manifest.")
    for row in proposed:
        example = by_id[row["record_id"]]
        if (not all(_text(example[k]) for k in ("language", "source", "source_code"))
                or content_sha256(example["source_code"]) != row["content_sha256"]):
            raise ValueError("Candidate source does not match the blinded manifest.")
    bindings = dict(zip(ATTACHMENTS, (lock_sha, reference_sha, candidate_sha, links_sha, features_sha), strict=True))
    intake, intake_sha = _read(paths["intake"])
    _shape(intake, {*ATTACHMENTS, "protocol_sha256", "registered_at", "registration_reference",
                    "custodian_receipt_id"}, "registration receipt")
    if (any(intake[key] != value for key, value in bindings.items()) or intake["protocol_sha256"] != PROTOCOL_SHA
            or not _text(intake["registration_reference"]) or not _text(intake["custodian_receipt_id"])):
        raise ValueError("Registration receipt does not bind the reviewed study inputs.")
    return bindings, intake_sha, _utc(intake["registered_at"]), train, test, linked, proposed, by_id


def _cohorts(test, linked, proposed, by_id) -> tuple[list, list, list]:
    in_domain = [(linked[row["sample_id"]], row, syntax) for row, syntax in test]
    independent, excluded = [], []
    for record in proposed:
        rid = record["record_id"]
        row = by_id[rid]
        if tokens := _tokens(row):
            independent.append((record, row | {"provenance": {"source": row["source"]}}, " ".join(tokens)))
        else:
            excluded.append(rid)
    policy, _ = _read(holdout_gate.PROTOCOL)
    if len({record["project_family"] for record, _, _ in independent}) < policy["candidate_min_project_families"]:
        raise ValueError("Too few independent project families remain after blinded coverage screening.")
    return in_domain, independent, excluded


def predict(directory: Path, paths: dict[str, Path]) -> dict:
    """Fit on train only; the input schemas and CLI have no independent label input."""
    bindings, intake_sha, _, train, test, linked, proposed, by_id = _intake(directory, paths)
    in_domain, independent, excluded = _cohorts(test, linked, proposed, by_id)
    joint = in_domain + independent
    rows = [row for row, _ in train]
    seed = baseline_study.DEFAULT_SEED
    prediction = baseline_study._predict(rows, [row for _, row, _ in joint], seed)
    prediction["syntax_only_tfidf"] = shortcut_study.fit_syntax(
        [syntax for _, syntax in train], [row["label"] for row in rows], [syntax for _, _, syntax in joint], seed,
    )
    sealed = [
        {"record_id": record["record_id"], **{model: prediction[model][i] for model in MODEL_NAMES}}
        for i, (record, _, _) in enumerate(joint)
    ]
    return {
        "workflow": WORKFLOW, "protocol_sha256": PROTOCOL_SHA, **bindings, "intake_sha256": intake_sha,
        "independent_excluded_before_labels": excluded,
        "in_domain": sealed[:len(in_domain)], "independent": sealed[len(in_domain):],
    }


def score(directory: Path, paths: dict[str, Path], predictions: Path, release: Path, gold: Path) -> dict:
    """Score only the sealed decisions recorded by the custodian before releasing labels."""
    bindings, intake_sha, registered_at, _, test, linked, proposed, by_id = _intake(directory, paths)
    in_domain, independent, excluded = _cohorts(test, linked, proposed, by_id)
    sealed, seal_sha = _read(predictions)
    _shape(sealed, {"workflow", "protocol_sha256", *ATTACHMENTS, "intake_sha256",
                    "independent_excluded_before_labels", "in_domain", "independent"}, "sealed predictions")
    if (sealed["workflow"] != WORKFLOW or sealed["protocol_sha256"] != PROTOCOL_SHA
            or any(sealed[key] != value for key, value in bindings.items())
            or sealed["intake_sha256"] != intake_sha or sealed["independent_excluded_before_labels"] != excluded):
        raise ValueError("Prediction seal is not bound to the exact registered study and cohorts.")
    fields = {"record_id", *MODEL_NAMES}
    aligned = {}
    for name, cohort in {"in_domain": in_domain, "independent": independent}.items():
        items = _by_id({"records": sealed[name]}, fields, f"{name} predictions")
        if set(items) != {record["record_id"] for record, _, _ in cohort}:
            raise ValueError(f"{name}: predictions do not match the blinded cohort IDs.")
        if any(type(row[key]) is not int or row[key] not in (0, 1)
               for row in items.values() for key in MODEL_NAMES):
            raise ValueError(f"{name}: prediction is not a binary integer.")
        aligned[name] = [items[record["record_id"]] for record, _, _ in cohort]

    receipt, release_sha = _read(release)
    _shape(receipt, {"protocol_sha256", "intake_sha256", "predictions_sha256", "predictions_recorded_at",
                     "released_at", "labels_sha256", "release_reference"}, "label release receipt")
    if (receipt["protocol_sha256"] != PROTOCOL_SHA or receipt["intake_sha256"] != intake_sha
            or receipt["predictions_sha256"] != seal_sha or not _digest(receipt["labels_sha256"])
            or not _text(receipt["release_reference"])
            or not registered_at <= _utc(receipt["predictions_recorded_at"]) < _utc(receipt["released_at"])):
        raise ValueError("Release receipt does not attest to these predictions before label release.")
    labels, gold_sha = _read(gold)
    if gold_sha != receipt["labels_sha256"]:
        raise ValueError("Gold label file does not match its release receipt.")
    gold_rows = _by_id(labels, {"record_id", "label", "reviewer_ids", "adjudication_reference"}, "gold labels")
    if set(gold_rows) != {record["record_id"] for record, _, _ in independent}:
        raise ValueError("Gold labels do not match the exact pre-unblinding independent cohort.")
    for row in gold_rows.values():
        reviewers = row["reviewer_ids"]
        if (type(row["label"]) is not int or row["label"] not in (0, 1)
                or not isinstance(reviewers, list) or len(reviewers) < 2 or not all(_text(i) for i in reviewers)
                or len({i.strip().casefold() for i in reviewers}) != len(reviewers)
                or not _text(row["adjudication_reference"])):
            raise ValueError("Gold labels require binary decisions, distinct reviewer IDs, and adjudication references.")

    truths = {
        "in_domain": [row["label"] for _, row, _ in in_domain],
        "independent": [gold_rows[record["record_id"]]["label"] for record, _, _ in independent],
    }
    stats, absolute = {}, {}
    for name, rows in (("in_domain", in_domain), ("independent", independent)):
        preds = aligned[name]
        stats[name] = project_transfer.Cohort(
            truths[name], [row["raw_code_tfidf"] for row in preds], [row["syntax_only_tfidf"] for row in preds],
            [record["project_family"] for record, _, _ in rows],
        )
        absolute[name] = {}
        for model in MODEL_NAMES:
            cells = np.bincount([2 * y + row[model] for y, row in zip(truths[name], preds, strict=True)], minlength=4)
            f1 = float(baseline_study._macro_f1(cells))
            absolute[name][model] = {"macro_f1": f1 if np.isfinite(f1) else None,
                                     "confusion_tn_fp_fn_tp": cells.tolist()}
    primary = project_transfer.estimate(stats["in_domain"], stats["independent"])
    if primary["protocol_sha256"] != PROTOCOL_SHA:
        raise ValueError("Protocol changed during scoring.")
    return {
        "workflow": WORKFLOW, "protocol_sha256": PROTOCOL_SHA, **bindings,
        "registration_receipt_sha256": intake_sha, "label_release_receipt_sha256": release_sha,
        "predictions_sha256": seal_sha, "labels_sha256": gold_sha,
        "primary": primary, "absolute": absolute, "independent_excluded_before_labels": len(excluded),
        "codebert_status": "NOT_RUN", "custody": "Receipts checked for byte bindings; reviewer independence is attested externally.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    defaults = {"freeze": "confirmatory_lock", "provenance": "reference_provenance",
                "predict": "sealed_predictions", "score": "confirmatory_result"}
    for name, filename in defaults.items():
        sub = subparsers.add_parser(name)
        sub.add_argument("--split-dir", type=Path, default=SPLITS_DIR)
        sub.add_argument("--output", type=Path, default=REPORTS_DIR / "research" / f"{filename}.json")
        if name in {"predict", "score"}:
            for key in ("lock", "reference", "candidate", "links", "features", "intake"):
                sub.add_argument(f"--{key}", type=Path, required=True)
        if name == "score":
            for key in ("predictions", "release", "gold"):
                sub.add_argument(f"--{key}", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command in {"freeze", "provenance"}:
            result = freeze(args.split_dir) if args.command == "freeze" else provenance(args.split_dir)
        else:
            inputs = {key: getattr(args, key) for key in ("lock", "reference", "candidate", "links", "features", "intake")}
            result = (predict(args.split_dir, inputs) if args.command == "predict"
                      else score(args.split_dir, inputs, args.predictions, args.release, args.gold))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(result, indent=2, allow_nan=False) + "\n")
    except (OSError, ValueError, KeyError, TypeError, baseline_study.ConvergenceWarning) as exc:
        parser.exit(1, f"Study artifact not published: {exc}\n")
    print(f"{args.output} sha256={sha256_file(args.output)}")


if __name__ == "__main__":
    main()
