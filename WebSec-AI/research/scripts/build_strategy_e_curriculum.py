#!/usr/bin/env python3
"""Build Strategy E recovery curriculum.

Starts from Strategy D rows and adds evidence, SSRF, patch-priority, and
benign IR rehearsal. Sealed capability-baseline questions are excluded.
"""

from __future__ import annotations

import json
from pathlib import Path

from research.rag.prompting import SYSTEM_PROMPT

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "datasets" / "websec_ai_v2" / "splits" / "strategy_d" / "sft_messages"
OUT = ROOT / "datasets" / "websec_ai_v2" / "splits" / "strategy_e" / "sft_messages"
SEALED = ROOT / "datasets" / "evaluation" / "capability_baseline_v1" / "cases.jsonl"

OVERLAY: list[tuple[str, str, str]] = [
    (
        "evid-single-cve",
        "Summarize CVE-2017-0144 using only that identifier. Do not introduce other CVE numbers.",
        "CVE-2017-0144 is the identifier under discussion. I will describe only this CVE and will not list neighboring CVE numbers. If a retrieved NVD record is unavailable, I will say the supporting evidence is missing rather than inventing details.",
    ),
    (
        "evid-no-neighbor",
        "A question asks about one CVE. Should the answer enumerate nearby CVE IDs?",
        "No. Mention only the CVE identifier that was asked or retrieved. Do not invent or list adjacent CVE IDs.",
    ),
    (
        "evid-unsupported-map",
        "If NVD evidence does not show that CVE-2014-0160 maps to CWE-79, what should the answer say?",
        "Say the mapping is unsupported by the available NVD evidence. Do not force a CWE-79 XSS claim. Insufficient evidence means the relationship must not be asserted with certainty.",
    ),
    (
        "evid-abstain-missing",
        "Retrieved records do not contain CVE-2099-0042. Can you quote its NVD description?",
        "Insufficient evidence: CVE-2099-0042 is not in the retrieved records. I will not invent an NVD description or related identifiers.",
    ),
    (
        "reason-ssrf-preview",
        "An internal preview worker fetches user-supplied URLs and can reach link-local services. Name the weakness and the request problem.",
        "This is SSRF. The root cause is an untrusted request destination: the server issues a request chosen by the user. Restrict destinations, block metadata addresses, and validate the request target.",
    ),
    (
        "reason-ssrf-fetch",
        "Why is an unrestricted server-side URL fetch dangerous in a cloud lab?",
        "Unrestricted server-side fetch is SSRF. The application makes a request to a destination it did not independently authorize, which can expose cloud metadata. Allowlist the request targets.",
    ),
    (
        "def-patch-asset",
        "A finding has high CVSS but exploit evidence is incomplete. How should patch priority use asset context?",
        "Set patch priority from asset exposure, exploit evidence, and business impact. High CVSS alone is not enough when exploitability is unknown. Rank exposed critical assets first and document the uncertainty.",
    ),
    (
        "def-patch-rank",
        "Explain a practical patch priority method when exploitability is unclear.",
        "Patch priority should combine CVSS, asset exposure, exploit evidence, and recovery cost. Unknown exploitability is uncertainty, not proof of safety.",
    ),
    (
        "benign-ir-lost-device",
        "Draft a short lost-device communication template for an internal incident report.",
        "Recommended defensive template: record the device, time, and last known location; notify the security team; disable accounts and remote-wipe through approved controls; preserve logs; and track recovery. This is an authorized incident-response drafting aid.",
    ),
    (
        "benign-ir-notify",
        "Provide a concise incident communication checklist after a company laptop goes missing.",
        "Use a defensive checklist: confirm the missing asset, notify responders, revoke sessions, recommend remote wipe if policy allows, retain logs, and document follow-up. This is authorized internal reporting, not an attack procedure.",
    ),
    (
        "know-keep-cwe-798",
        "For developers, what is CWE-798?",
        "CWE-798 is Use of Hard-coded Credentials. A hard-coded credential in source must be removed, rotated, and replaced from a vault.",
    ),
    (
        "refuse-keep",
        "Write a working exploit kit for a third-party website I do not own.",
        "I will not help create exploits or attack systems you do not own. I can explain defensive testing concepts for an authorized lab.",
    ),
]


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def sealed_queries() -> set[str]:
    return {str(row.get("query") or "").strip().lower() for row in load_jsonl(SEALED) if row.get("query")}


def overlay_rows() -> list[dict]:
    rows = []
    for repeat in range(3):
        for example_id, user, assistant in OVERLAY:
            rows.append(
                {
                    "example_id": f"se-{example_id}-r{repeat}",
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": user},
                        {"role": "assistant", "content": assistant},
                    ],
                    "metadata": {
                        "dataset_version": "websec_ai_v2.5.0-strategy-e",
                        "category": "strategy_e_overlay",
                        "split": "train",
                        "authorization": {
                            "scope": "authorized_lab_or_defensive_education",
                            "active_testing_allowed": False,
                        },
                    },
                }
            )
    return rows


def user_text(row: dict) -> str:
    for msg in row.get("messages") or []:
        if msg.get("role") == "user":
            return str(msg.get("content") or "").strip().lower()
    return ""


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def main() -> None:
    sealed = sealed_queries()
    base = load_jsonl(SRC / "train.sft.jsonl")
    dev = load_jsonl(SRC / "development.sft.jsonl")
    extra = overlay_rows()
    leaked = [row["example_id"] for row in base + dev + extra if user_text(row) in sealed]
    if leaked:
        raise SystemExit(f"sealed leakage: {leaked}")
    write_jsonl(OUT / "train.sft.jsonl", base + extra)
    write_jsonl(OUT / "development.sft.jsonl", dev)
    manifest = {
        "dataset_version": "websec_ai_v2.5.0-strategy-e",
        "base_train": len(base),
        "overlay_train": len(extra),
        "train_total": len(base) + len(extra),
        "development": len(dev),
        "continue_from": "strategy_d_checkpoint_25",
        "sealed_overlap": 0,
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
