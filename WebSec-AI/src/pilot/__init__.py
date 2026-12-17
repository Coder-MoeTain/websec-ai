"""Authorized staging pilot records.

This package stores scope, imported evidence, source-snippet predictions, and
adjudicated metrics. It does not crawl, scan, block, or remediate.
"""

__all__ = ["run_case"]


def __getattr__(name: str):
    # The offline evidence worker does not need the legacy Pilot ML metrics
    # stack. Preserve the public import without loading it for every submodule.
    if name == "run_case":
        from src.pilot.workflow import run_case

        return run_case
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
