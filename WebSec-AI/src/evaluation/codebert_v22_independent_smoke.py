"""Verify the comparative inference path on already-used development rows."""

import argparse
from pathlib import Path

from src.evaluation.codebert_v2_eval import publish
from src.evaluation.codebert_v22_independent import _probability, infer
from src.evaluation.codebert_v22_inference import validate_registry
from src.evaluation.codebert_v22_validation_evidence import POLICIES, development


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("study", "inputs", "base", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    registry, checkpoint = validate_registry(args.study)
    binding = registry["binding"]
    cohorts, _ = development(args.study, args.inputs)
    sources = [{**row, "record_id": row["sample_id"]} for row in cohorts["selection"][:2]]
    devices = {}
    for device in ("cpu", "cuda"):
        rows, environment = infer(binding, checkpoint, args.base, sources, POLICIES, device)
        if [row["record_id"] for row in rows] != [row["record_id"] for row in sources] or any(
            set(row["scores"]) != set(POLICIES) or not all(_probability(p) for p in row["scores"].values()) for row in rows
        ):
            raise ValueError(f"{device} smoke failed")
        devices[device] = {"environment": environment, "rows": rows}
    delta = max(abs(a["scores"][name] - b["scores"][name])
                for a, b in zip(devices["cpu"]["rows"], devices["cuda"]["rows"], strict=True) for name in POLICIES)
    if delta > 1e-4:
        raise ValueError(f"CPU/CUDA smoke exceeded tolerance: {delta}")
    publish(args.output, {"status": "VERIFIED_DEVELOPMENT_SMOKE", "checkpoint_sha256": binding["checkpoint_sha256"],
                          "dataset_version": binding["dataset_version"], "max_probability_abs_delta": delta,
                          "tolerance": 1e-4, "devices": devices, "independent_evidence": False})


if __name__ == "__main__":
    main()
