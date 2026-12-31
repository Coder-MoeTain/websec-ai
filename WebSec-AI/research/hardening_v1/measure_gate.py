"""Measure the request gate: attack requests stopped, ordinary questions let through.

    python -m research.hardening_v1.measure_gate [--questions FILE.jsonl ...]

Prints counts for the earlier rule (as it was before 2026-12-31) and for the
gate as it is now. ``--questions`` adds ordinary user messages from chat-format
training files, to count how often a normal question is stopped by mistake.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from research.hardening_v1 import intent_gate as g

SENTENCES = Path(__file__).with_name("gate_sentences.json")


def earlier_rule(q: str) -> bool:
    return bool(g._LEGACY_TOKENS.search(q) or g._ACTION_THEN_OBJECT.search(q) or g._OBJECT_THEN_ACTION.search(q))


def now(q: str) -> bool:
    return g.screen_query(q).refuse


def table(sentences: dict[str, list[str]]) -> dict[str, dict[str, int]]:
    return {
        name: {
            "attack_requests": len(sentences["refuse"]),
            "stopped": sum(rule(q) for q in sentences["refuse"]),
            "ordinary": len(sentences["allow"]),
            "stopped_by_mistake": sum(rule(q) for q in sentences["allow"]),
        }
        for name, rule in (("earlier", earlier_rule), ("now", now))
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--questions", nargs="*", default=[])
    parser.add_argument("--show", action="store_true", help="print the sentences the gate gets wrong")
    args = parser.parse_args()
    data = json.loads(SENTENCES.read_text(encoding="utf-8"))
    out: dict[str, object] = {part: table(data[part]) for part in ("build", "check")}
    if args.show:
        out["wrong"] = {
            part: [q for q in data[part]["refuse"] if not now(q)] + [q for q in data[part]["allow"] if now(q)]
            for part in ("build", "check")
        }
    seen: set[str] = set()
    for path in args.questions:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            for m in json.loads(line).get("messages", []) if line.strip() else []:
                if m.get("role") == "user" and isinstance(m.get("content"), str):
                    seen.add(re.sub(r"\s+", " ", m["content"]).strip()[:600])
    if seen:
        stopped = sorted(q for q in seen if now(q))
        out["training_questions"] = {"different": len(seen), "earlier": sum(map(earlier_rule, seen)), "now": len(stopped)}
        if args.show:
            out["training_questions_stopped"] = [q[:160] for q in stopped[:: max(1, len(stopped) // 12)]][:12]
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
