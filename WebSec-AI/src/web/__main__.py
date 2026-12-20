"""Launch the research console: python -m src.web"""

from __future__ import annotations

import argparse
import sys


def main() -> None:
    parser = argparse.ArgumentParser(description="WebSec-AI research console")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()

    from src.web.auth import auth_configured, production_mode, public_bind_allowed

    if production_mode() and not auth_configured():
        print(
            "Refusing to start in production without WEBSEC_API_TOKEN or WEBSEC_API_TOKENS.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    allowed, reason = public_bind_allowed(args.host)
    if not allowed:
        print(f"Refusing to bind host={args.host}: {reason}", file=sys.stderr)
        raise SystemExit(2)

    import uvicorn

    uvicorn.run(
        "src.web.app:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )


if __name__ == "__main__":
    main()
