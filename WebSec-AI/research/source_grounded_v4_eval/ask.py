"""Ask one of the project's models by hand. Nothing is saved, scanned or executed.

Type a question or paste code, then GO on its own line. Type EXIT to stop.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.lab_agent_eval_v1 import run as agent  # noqa: E402

NAMES = {"v4": agent.V4, "base": "base", "frozen": "frozen", "strategy_e": "strategy_e"}
SYSTEM = "You are a careful secure-code reviewer. Answer briefly and only from what you are shown."


def main() -> int:
    name = sys.argv[1].lower() if len(sys.argv) > 1 else "v4"
    if name not in NAMES:
        print("choose one of:", ", ".join(NAMES))
        return 2
    if name == "v4":
        agent.add_v4_arm()
    print(f"loading {name} (about a minute) ...", flush=True)
    model = agent.LocalModel(NAMES[name], 1)
    print(f"\n=== {name} is ready. Type a question or paste code, then GO. EXIT stops. ===", flush=True)
    lines: list[str] = []
    for line in sys.stdin:
        word = line.strip().upper()
        if word == "EXIT":
            break
        if word != "GO":
            lines.append(line)
            continue
        question, lines = "".join(lines).strip(), []
        if question:
            print("thinking ...", flush=True)
            answer = model.generate([[{"role": "system", "content": SYSTEM}, {"role": "user", "content": question}]], 400)[0]
            print(f"\n--- {name} ---\n{answer}\n\nNext question, then GO (or EXIT):", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())