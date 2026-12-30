"""Keep the test suite from rewriting research evidence.

Several tests exercise builders that write into datasets/phase8 and datasets/reports.
Their output directories are redirected to a temporary tree here, before any test module
imports the constants. As a backstop, the session fails if a file that existed under a
protected directory at the start was changed or deleted by the end.
"""

from __future__ import annotations

import importlib
import shutil
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROTECTED = ("datasets/evaluation", "datasets/phase8", "datasets/reports")

REDIRECTED = {
    "research.finding_recommendation_eval_v1.evaluate": ("DATA_DIR", "REPORT_DIR"),
    "research.finding_recommendation_eval_v1.evaluate_8_9g": ("DATA_DIR", "REPORT_DIR"),
    "research.finding_recommendation_review_v1.package": ("DATA_DIR", "REPORT_DIR"),
    "research.finding_recommendation_review_v1.agreement": ("DATA_DIR", "REPORT_DIR"),
    "research.finding_recommendation_review_v1.phase8_9h": (
        "DATA_DIR",
        "REPORT_DIR",
        "DATA_DIR_8_9D",
        "REPORT_DIR_8_9D",
    ),
    "research.finding_recommendation_live_eval_v1.evaluate": ("REPORT_DIR",),
    "research.scripts.phase8_9f_registry_alignment": ("REPORT_DIR",),
    "research.scripts.phase8_10_human_approved_execution": ("REPORT_DIR",),
}

_state: dict = {}


def _snapshot() -> dict[Path, tuple[int, int]]:
    files = {}
    for name in PROTECTED:
        for path in (ROOT / name).rglob("*"):
            if path.is_file():
                stat = path.stat()
                files[path] = (stat.st_size, stat.st_mtime_ns)
    return files


def pytest_configure(config) -> None:
    sandbox = Path(tempfile.mkdtemp(prefix="websec-test-evidence-"))
    _state["sandbox"] = sandbox
    for module_name, attributes in REDIRECTED.items():
        module = importlib.import_module(module_name)
        for attribute in attributes:
            original = Path(getattr(module, attribute))
            if sandbox in original.parents:
                continue
            target = sandbox / original.relative_to(ROOT)
            if original.is_dir() and not target.exists():
                shutil.copytree(original, target)
            setattr(module, attribute, target)


def pytest_sessionstart(session) -> None:
    _state["before"] = _snapshot()


def pytest_sessionfinish(session, exitstatus) -> None:
    after = _snapshot()
    changed = sorted(
        path.relative_to(ROOT).as_posix()
        for path, signature in _state.get("before", {}).items()
        if after.get(path) != signature
    )
    if changed:
        _state["changed"] = changed
        session.exitstatus = 1


def pytest_terminal_summary(terminalreporter) -> None:
    changed = _state.get("changed")
    if changed:
        terminalreporter.section("PROTECTED EVIDENCE WAS MODIFIED BY TESTS", red=True)
        for path in changed[:40]:
            terminalreporter.write_line(path)


def pytest_unconfigure(config) -> None:
    sandbox = _state.get("sandbox")
    if sandbox:
        shutil.rmtree(sandbox, ignore_errors=True)
