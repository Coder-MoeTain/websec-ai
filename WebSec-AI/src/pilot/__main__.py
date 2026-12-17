"""Record a shadow-mode staging pilot from local evidence files.

Example:
    python -m src.pilot --case cases/app-a --output reports/pilot/app-a
"""

from __future__ import annotations

import argparse
from pathlib import Path

from src.pilot.workflow import run_case


def main() -> None:
    parser = argparse.ArgumentParser(description="Record an authorized staging pilot. This command does not scan.")
    parser.add_argument("--case", required=True, help="Directory of authorization and imported evidence JSON.")
    parser.add_argument("--output", required=True, help="Directory for pilot artifacts.")
    parser.add_argument("--score", action="store_true", help="Score source snippets with the verified checkpoint.")
    parser.add_argument("--device", default="cpu")
    args = parser.parse_args()
    predictor = None
    if args.score:
        from src.pilot.model_predictor import ModelUnavailable, build_predictor

        try:
            predictor = build_predictor(device=args.device)
        except ModelUnavailable as exc:
            print(exc)
            raise SystemExit(3) from exc
    result = run_case(Path(args.case), Path(args.output), predictor=predictor)
    print(result["status"])
    if result["status"] == "rejected":
        for error in result.get("errors") or []:
            print(error)
        raise SystemExit(2)
    if args.score:
        predictions = (result.get("predictions") or {}).get("predictions") or []
        blocked = [item for item in predictions if item.get("status") == "not_run"]
        if not predictions or blocked:
            print("Source snippets were not scored. A dummy predictor was not used.")
            raise SystemExit(4)


if __name__ == "__main__":
    main()
