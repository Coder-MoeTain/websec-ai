#!/usr/bin/env python3
"""python -m research.datasets <command>"""

from __future__ import annotations

import sys


def main() -> None:
    if len(sys.argv) < 2:
        print(
            "Usage: python -m research.datasets <build|validate|deduplicate|audit|split|stats|adapt>\n"
            "Or: python -m research.datasets.validate"
        )
        raise SystemExit(2)
    cmd = sys.argv[1]
    sys.argv = [sys.argv[0]] + sys.argv[2:]
    if cmd in {"build", "build_curated"}:
        from research.datasets.build_curated import main as fn
    elif cmd == "validate":
        from research.datasets.validate import main as fn
    elif cmd in {"deduplicate", "dedupe"}:
        from research.datasets.deduplicate import main as fn
    elif cmd == "audit":
        from research.datasets.audit import main as fn
    elif cmd == "split":
        from research.datasets.split import main as fn
    elif cmd == "stats":
        from research.datasets.stats import main as fn
    elif cmd in {"adapt", "training_adapter"}:
        from research.datasets.training_adapter import main as fn
    else:
        raise SystemExit(f"Unknown command: {cmd}")
    fn()


if __name__ == "__main__":
    main()
