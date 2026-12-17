"""CLI entry point for local defensive static analysis."""

import sys

from src.pilot.static_analysis import codeql, semgrep


if __name__ == "__main__":
    if sys.argv[1:2] == ["codeql"]:
        codeql.main(sys.argv[2:])
    else:
        semgrep.main()
