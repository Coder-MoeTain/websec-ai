"""CLI: python -m research.agent --query 'Explain CVE-2020-0004'"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.agent.loop import run_agent  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="WebSec-AI passive Tool Agent")
    parser.add_argument("--query", required=True)
    parser.add_argument("--source-code-file", default=None)
    parser.add_argument("--passive-job-id", default=None)
    parser.add_argument("--generate", action="store_true", help="Allow LLM narrative (WEBSEC_RAG_LLM=1)")
    parser.add_argument("--out", default=None, help="Write AgentRun JSON to this path")
    args = parser.parse_args()

    source = None
    if args.source_code_file:
        source = Path(args.source_code_file).read_text(encoding="utf-8")

    run = run_agent(
        args.query,
        source_code=source,
        passive_job_id=args.passive_job_id,
        generate_narrative=bool(args.generate),
    )
    payload = run.model_dump()
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out}", flush=True)
    else:
        print(text, flush=True)


if __name__ == "__main__":
    main()
