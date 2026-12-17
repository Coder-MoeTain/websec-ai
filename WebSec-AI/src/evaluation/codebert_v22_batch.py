"""Batch isolated trainer processes in the disposable V2.2 container."""

import json
from pathlib import Path
import subprocess
import sys

from src.paths import REPORTS_DIR


if __name__ == "__main__":
    plan = json.loads(Path("/app/config/codebert_v22.json").read_bytes())
    allowed = {f"{arm}:{seed}" for arm in plan["training_arms"] for seed in plan["seeds"]}
    for spec in sys.argv[1:]:
        if spec not in allowed:
            raise ValueError(f"Unregistered training job: {spec}")
        arm, seed = spec.split(":")
        name = f"codebert-v22-{plan['run_tag']}-{arm}-s{seed}"
        web = REPORTS_DIR / "web"
        if web.exists():
            web.rename(REPORTS_DIR / f"web-before-{name}")
        subprocess.run([sys.executable, "-m", "src.evaluation.codebert_v2_train", "--arm", arm,
                        "--seed", seed, "--id", name], check=True)
