"""V2.2 development cohort audit. Does not read the historical test split."""

import argparse
from collections import Counter, defaultdict
from itertools import combinations
import json
from pathlib import Path
import re

import numpy as np

from src.dataset.code_norm import normalize_code
from src.evaluation.codebert_v2_data import bound_rows, describe, digest, near_pairs, shingles
from src.schema import validate_record

NEAR = 0.88
ROLES = ("train", "selection", "calibration")


def project(row):
    p = row["provenance"]
    source, identifier = p["source"], p.get("project_id")
    if source == "badass":
        return "repository:omnia-projetcs/badass"
    if source == "nist-sard" and identifier:
        return "sard-case:" + re.sub(r"-v\d[\d.]*$", "", identifier.casefold())
    return f"{source}:{identifier.casefold() if identifier else '__unknown__'}"


def components(rows, norms, pairs):
    parent = list(range(len(rows)))
    seen = {}

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i, (row, norm) in enumerate(zip(rows, norms, strict=True)):
        p = row["provenance"]
        keys = [("project", project(row)), ("normalized", norm["normalized"]),
                ("raw", row["source_code"].replace("\r\n", "\n").replace("\r", "\n"))]
        keys += [(field, p["source"], p[field]) for field in ("family_id", "pair_id", "group_id", "source_reference")
                 if p.get(field)]
        for key in keys:
            parent[find(i)] = find(seen.setdefault(key, i))
    for a, b in pairs:
        parent[find(b)] = find(a)
    return [find(i) for i in range(len(rows))]


def assign(rows, roots):
    groups = defaultdict(list)
    for i, root in enumerate(roots):
        groups[root].append(i)
    atoms = sorted(groups.values(), key=lambda members: (-len(members), members[0]))
    # Keep any project/clone component larger than the requested dev slices in
    # fitting. Then select a balanced partition of the remaining components.
    anchor = [group for group in atoms if len(group) > .20 * len(rows)]
    free = [group for group in atoms if len(group) <= .20 * len(rows)]
    labels = np.array([[sum(rows[i]["label"] == k for i in grp) for k in (0, 1)] for grp in free])
    target = np.sum(labels, axis=0) * .32
    rng = np.random.default_rng(20261222)
    best = None
    for _ in range(1200):
        options = rng.choice(3, size=len(free), p=(.36, .32, .32))
        sizes = np.array([labels[options == k].sum(axis=0) for k in range(3)])
        if np.any(sizes[1:] < 20):
            continue
        non_synth = [sum(not rows[i].get("synthetic") for k, members in enumerate(free)
                         if options[k] == role for i in members) for role in (1, 2)]
        if min(non_synth) < 30:
            continue
        score = float(np.sum(((sizes[1:] - target) / np.maximum(target, 1))**2))
        if best is None or score < best[0]:
            best = (score, options)
    if best is None:
        raise ValueError(f"No feasible grouped development partition; component sizes: {[len(x) for x in atoms[:12]]}")
    parts = [[i for members in anchor for i in members], [], []]
    for role, members in zip(best[1], free, strict=True):
        parts[role].extend(members)
    return [sorted(p) for p in parts], [len(group) for group in atoms]


def audit(data, output):
    manifest_raw = (data / "split_manifest.json").read_bytes()
    prior = [bound_rows(data, split) for split in ("train", "validation")]
    rows = sorted(prior[0] + prior[1], key=lambda row: row["sample_id"])
    if len({r["sample_id"] for r in rows}) != len(rows):
        raise ValueError("Duplicate record identities must be resolved before partitioning.")
    norms = [normalize_code(r["source_code"], r["language"]) for r in rows]
    terms = [shingles(n["tokens"]) for n in norms]
    pairs = [(i, j) for i, j in near_pairs(terms, terms, threshold=NEAR) if i < j]
    reasons = defaultdict(set)
    labels = defaultdict(set)
    for r, n in zip(rows, norms, strict=True):
        labels[n["normalized"]].add(r["label"])
    for i, (r, n) in enumerate(zip(rows, norms, strict=True)):
        if validate_record(r):
            reasons["schema"].add(i)
        if len(labels[n["normalized"]]) > 1:
            reasons["normalized_conflict"].add(i)
    for i, j in pairs:
        if rows[i]["label"] != rows[j]["label"]:
            reasons["near_conflict"].update((i, j))
    excluded = set().union(*reasons.values())
    # Keep exclusions in graph construction so a removed row cannot break a
    # clone link between two remaining development records.
    roots = components(rows, norms, pairs)
    eligible = [i for i in range(len(rows)) if i not in excluded]
    kept = [rows[i] for i in eligible]
    parts, sizes = assign(kept, [roots[i] for i in eligible])
    parent_roles = {eligible[i]: role for role, part in zip(ROLES, parts, strict=True) for i in part}
    for a, b in pairs:
        if a in parent_roles and b in parent_roles and parent_roles[a] != parent_roles[b]:
            raise RuntimeError("Cross-role clone link in grouped partition.")
    projects = [{project(kept[i]) for i in p} for p in parts]
    project_overlap = {f"{ROLES[i]}:{ROLES[j]}": len(projects[i] & projects[j])
                       for i, j in combinations(range(len(parts)), 2)}
    if any(project_overlap.values()):
        raise RuntimeError("Known project overlap in grouped partition.")
    split = {role: [kept[i] for i in part] for role, part in zip(ROLES, parts, strict=True)}
    result = {
        "dataset_version": json.loads(manifest_raw)["dataset_version"],
        "dataset_manifest_sha256": digest(manifest_raw),
        "protocol": "codebert-v2.2-grouped-dev-v1", "historical_test_opened": False,
        "historical_test_independent": False, "independent_evaluation": "BLOCKED",
        "historical_project_overlap": len({project(r) for r in prior[0]} & {project(r) for r in prior[1]}),
        "known_project_overlap": project_overlap, "near_duplicate_jaccard": NEAR,
        "near_duplicate_pairs_all_development": len(pairs),
        "near_duplicate_pairs_across_new_roles": 0, "largest_components": sizes[:16],
        "excluded_unique_rows": len(excluded),
        "exclusions": {reason: [rows[i]["sample_id"] for i in sorted(indices)] for reason, indices in reasons.items()},
        "cohorts": {role: describe(values) | {
            "known_projects": len(projects[index]),
            "provenance_scope": dict(Counter("synthetic" if r.get("synthetic") else "recorded_source_not_independently_reviewed"
                                            for r in values)),
        } for index, (role, values) in enumerate(split.items())},
        "prototype_ids": {role: [r["sample_id"] for r in values] for role, values in split.items()},
        "limitations": ["SARD case families are not independently reviewed repositories.",
                        "Canonical forks and prior-development uses need a custodian inventory.",
                        "Synthetic labels are not external evidence."],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as file:
        json.dump(result, file, indent=2)
    print({k: (v["rows"], dict(v["labels"])) for k, v in result["cohorts"].items()}, flush=True)


def duplicate_diagnostics(data, audit_path, output):
    prior = {role: bound_rows(data, role) for role in ("train", "validation")}
    registered = json.loads(audit_path.read_bytes())
    if digest((data / "split_manifest.json").read_bytes()) != registered["dataset_manifest_sha256"]:
        raise ValueError("Duplicate diagnostics must use the exact audited dataset.")
    keys, labels = defaultdict(dict), {}
    for rows in prior.values():
        for r in rows:
            rid = r["sample_id"]
            if rid in labels:
                raise ValueError("Duplicate record identity in frozen inputs.")
            n = normalize_code(r["source_code"], r["language"])
            keys["record_id"][rid] = rid
            keys["exact_code"][rid] = r["source_code"].replace("\r\n", "\n").replace("\r", "\n")
            keys["normalized_code"][rid] = n["normalized"]
            keys["structural_signature"][rid] = n["skeleton"]
            labels[rid] = r["label"]
    stats = {}
    for key, sources in keys.items():
        counts = Counter(sources.values())
        sets = {role: {sources[i] for i in ids} for role, ids in registered["prototype_ids"].items()}
        from_label = defaultdict(set)
        for rid, token in sources.items():
            from_label[token].add(labels[rid])
        stats[key] = {"repeated_keys": sum(n > 1 for n in counts.values()),
                      "records_in_repeats": sum(n for n in counts.values() if n > 1),
                      "keys_with_both_labels": sum(len(x) > 1 for x in from_label.values()),
                      "shared_across_new_roles": {f"{a}:{b}": len(sets[a] & sets[b])
                                                  for a,b in combinations(ROLES,2)}}
    if any(v for k in ("record_id", "exact_code", "normalized_code") for v in stats[k]["shared_across_new_roles"].values()):
        raise ValueError("Unexpected cross-role duplicate.")
    result = {"dataset_version": registered["dataset_version"], "audit_sha256": digest(audit_path.read_bytes()),
              "findings": stats, "scope": "Development only. Equal structural signatures are not sufficient to certify clones.",
              "historical_test_opened": False}
    with output.open("x", encoding="utf-8") as file:
        json.dump(result, file, indent=2)
    print(stats, flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--data", type=Path, default=Path("data/splits"))
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--duplicate-diagnostics-for", type=Path)
    args = cli.parse_args()
    if args.duplicate_diagnostics_for:
        duplicate_diagnostics(args.data, args.duplicate_diagnostics_for, args.output)
    else:
        audit(args.data, args.output)
