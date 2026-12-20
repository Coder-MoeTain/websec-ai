#!/usr/bin/env python3
"""Write an empty independent-eval review sheet. Does not fill judgments."""

from __future__ import annotations

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EVAL = ROOT / "datasets" / "evaluation" / "websec_independent_v1"
OUT = EVAL / "review" / "REVIEW_SHEET.csv"


def load_jsonl(path: Path) -> list[dict]:
    import json

    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def main() -> None:
    rows = load_jsonl(EVAL / "development" / "cases.jsonl") + load_jsonl(EVAL / "sealed" / "cases" / "cases.jsonl")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "case_id",
                "split",
                "domain",
                "category",
                "question",
                "reviewer_slot",
                "accept_or_revise",
                "reviewer_id",
                "notes",
                "completed",
            ],
        )
        writer.writeheader()
        for row in rows:
            for slot in ("reviewer_slot_01", "reviewer_slot_02"):
                writer.writerow(
                    {
                        "case_id": row["id"],
                        "split": row["split"],
                        "domain": row["domain"],
                        "category": row["category"],
                        "question": row["question"],
                        "reviewer_slot": slot,
                        "accept_or_revise": "",
                        "reviewer_id": "",
                        "notes": "",
                        "completed": "false",
                    }
                )
    readme = EVAL / "review" / "README.md"
    readme.write_text(
        "\n".join(
            [
                "# Independent eval review sheets",
                "",
                "Empty dual-slot sheets for human reviewers.",
                "Do not pre-fill judgments. `n_reviewed` stays 0 until named reviewers complete rows.",
                "Sealed gold is not included in this sheet.",
                "",
            ]
        ),
        encoding="utf-8",
    )
    print({"sheet": str(OUT), "rows": len(rows) * 2})


if __name__ == "__main__":
    main()
