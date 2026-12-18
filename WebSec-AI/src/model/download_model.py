"""retired binary classifier base download removed (scope C).

Previously downloaded RETIRED_CODEBERT_BASE. That path is retired.
Use Qwen3.5 SFT base under models/qwen35/ instead.
"""

from __future__ import annotations

import argparse
import sys


def download_and_verify(*_args, **_kwargs):
    raise RuntimeError(
        "codebert_removed: RETIRED_CODEBERT_BASE download is disabled. "
        "Use Qwen3.5 SFT base models instead."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="retired binary classifier download removed — this entrypoint fails closed."
    )
    parser.parse_args(argv)
    print(
        "codebert_removed: RETIRED_CODEBERT_BASE download is disabled.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
