"""Bounded local checks the lab agent may run on this machine.

Web exploit, fuzz, and crawl tools are refused here. URL probes are locked to
http://127.0.0.1:3000. Source checks are locked to the local lab tree.
Findings are never marked CONFIRMED.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from uuid import uuid4

from src.paths import ROOT

LAB_URL = "http://127.0.0.1:3000"
LAB_TLS_HOST = "127.0.0.1:3000"
WORKSPACE_ROOT = Path(r"D:\CKKO")
LAB_SOURCE = WORKSPACE_ROOT / "vunl_shop"
RULES_PATH = Path(__file__).with_name("semgrep_lab_rules.yaml")
LEDGER_PATH = (
    ROOT
    / "datasets"
    / "reports"
    / "phase8"
    / "command_center_runtime"
    / "local_defensive_ledger.json"
)
TESTSSL_DIR = Path(r"D:\CKKO\tools\testssl")
WSL_EXE = Path(r"C:\Windows\System32\wsl.exe")

# Tools this module is allowed to launch. Anything else is refused.
DEFENSIVE_TOOL_IDS = frozenset(
    {
        "lynis_audit",
        "semgrep_scan",
        "gitleaks_scan",
        "testssl_scan",
        "wafw00f_detect",
        "httpx_probe",
        "whatweb_scan",
    }
)

# Present in the Command Center list, but this suite must not launch them.
REFUSED_TOOL_IDS = frozenset(
    {
        "sqlmap_scan",
        "ffuf_scan",
        "dalfox_scan",
        "katana_crawl",
        "prowler_scan",
        "nikto_scan",
    }
)

_SHELL_MARKERS = ("&&", "||", ";", "|", "`", "$(", "${", "\n", "\r", ">", "<")


def _clean_exe(executable: str) -> str:
    exe = str(executable or "").strip()
    if not exe or any(marker in exe for marker in _SHELL_MARKERS):
        raise PermissionError("bad_executable")
    return exe


def to_wsl_path(path: Path) -> str:
    resolved = str(path.resolve())
    if len(resolved) < 3 or resolved[1] != ":":
        raise PermissionError("testssl_path_not_on_windows_drive")
    drive = resolved[0].lower()
    if drive != "d":
        raise PermissionError("testssl_path_outside_workspace_drive")
    rest = resolved[2:].replace("\\", "/")
    return f"/mnt/{drive}{rest}"


def find_testssl_script() -> Path | None:
    candidates = [TESTSSL_DIR / "testssl.sh"]
    if TESTSSL_DIR.is_dir():
        candidates.extend(sorted(TESTSSL_DIR.glob("*/testssl.sh")))
    for path in candidates:
        if path.is_file():
            return path
    return None


def require_lab_source(source: Path | None = None) -> Path:
    """Resolve the lab tree and refuse anything outside D:\\CKKO."""
    resolved = (source or LAB_SOURCE).resolve()
    root = WORKSPACE_ROOT.resolve()
    if resolved != root and root not in resolved.parents:
        raise PermissionError("source_outside_workspace")
    return resolved


def defensive_argv(
    tool_id: str,
    executable: str,
    *,
    source: Path | None = None,
    rules: Path | None = None,
    report_path: Path | None = None,
    testssl_script: Path | None = None,
) -> list[str]:
    """Fixed argv for one defensive tool. No caller-supplied targets or flags."""
    if tool_id in REFUSED_TOOL_IDS or tool_id not in DEFENSIVE_TOOL_IDS:
        raise PermissionError(f"tool_not_in_defensive_suite:{tool_id}")
    exe = _clean_exe(executable)
    src = require_lab_source(source)
    rule_file = rules or RULES_PATH

    if tool_id == "lynis_audit":
        return [exe, "audit", "system", "--quick", "--no-colors"]
    if tool_id == "semgrep_scan":
        return [
            exe,
            "scan",
            "--disable-version-check",
            "--metrics",
            "off",
            "--quiet",
            "--json",
            "--config",
            str(rule_file),
            str(src),
        ]
    if tool_id == "gitleaks_scan":
        report = report_path or (LEDGER_PATH.parent / "gitleaks_redacted.json")
        return [
            exe,
            "detect",
            "--source",
            str(src),
            "--no-git",
            "--redact",
            "--exit-code",
            "0",
            "--report-format",
            "json",
            "--report-path",
            str(report),
        ]
    if tool_id == "wafw00f_detect":
        return [exe, LAB_URL]
    if tool_id == "httpx_probe":
        return [exe, "-u", LAB_URL, "-silent", "-status-code", "-title", "-timeout", "5"]
    if tool_id == "whatweb_scan":
        return [exe, "--color=never", "-a", "1", LAB_URL]
    if tool_id == "testssl_scan":
        script = testssl_script or find_testssl_script()
        if script is None:
            raise PermissionError("testssl_script_missing")
        return [
            str(WSL_EXE),
            "-e",
            "bash",
            to_wsl_path(script),
            "--quiet",
            "--warnings",
            "off",
            "--protocols",
            LAB_TLS_HOST,
        ]
    raise PermissionError(f"tool_not_in_defensive_suite:{tool_id}")


def filter_ledger_tools(raw: Any) -> dict[str, dict[str, Any]]:
    """Keep only this suite's execution rows. Drop stdout and refused tools."""
    tools = raw.get("tools") if isinstance(raw, dict) else None
    if not isinstance(tools, dict):
        return {}
    kept: dict[str, dict[str, Any]] = {}
    for tool_id, row in tools.items():
        if tool_id not in DEFENSIVE_TOOL_IDS or not isinstance(row, dict):
            continue
        execution_id = row.get("execution_id")
        if not execution_id:
            continue
        kept[str(tool_id)] = {
            "tool_id": tool_id,
            "execution_id": execution_id,
            "exit_code": row.get("exit_code"),
            "ok": bool(row.get("ok")),
            "duration_ms": row.get("duration_ms"),
            "version": row.get("version"),
        }
    return kept


def ledger_artifacts() -> dict[str, dict[str, Any]]:
    if not LEDGER_PATH.is_file():
        return {}
    try:
        raw = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return filter_ledger_tools(raw)


def _write_ledger(rows: dict[str, dict[str, Any]]) -> None:
    LEDGER_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "websec_local_defensive_ledger_v1",
        "lab_url": LAB_URL,
        "source": str(require_lab_source()),
        "tools": filter_ledger_tools({"tools": rows}),
    }
    LEDGER_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _count_gitleaks(report: Path) -> int | None:
    if not report.is_file():
        return None
    try:
        data = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        return len(data["findings"])
    return None


def _count_semgrep(stdout: str) -> tuple[int | None, list[str]]:
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return None, []
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        return None, []
    ids: list[str] = []
    for item in results:
        if isinstance(item, dict) and item.get("check_id") and len(ids) < 8:
            ids.append(str(item["check_id"]))
    return len(results), ids


def run_local_defensive_suite(sess: Any) -> dict[str, Any]:
    """Run installed defensive tools for a lab session. Never marks CONFIRMED."""
    from research.tool_registry_v1.detect import detect_install
    from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
    from research.tool_registry_v1.subprocess_runner import run_captured

    target = str(getattr(sess, "target_url", "") or "").rstrip("/")
    auth = getattr(sess, "authorization", None)
    if target != LAB_URL or auth is None or not getattr(auth, "allow_real_scanner_execution", False):
        return {"ok": True, "skipped": True, "reason": "lab_real_execution_required"}
    if getattr(sess, "cancel_requested", False):
        return {"ok": True, "skipped": True, "reason": "cancelled"}

    reg = UnifiedToolRegistry(build_default_specs())
    source = require_lab_source()
    report = LEDGER_PATH.parent / "gitleaks_redacted.json"
    existing = ledger_artifacts()
    results: list[dict[str, Any]] = []

    plan = [
        "httpx_probe",
        "wafw00f_detect",
        "whatweb_scan",
        "gitleaks_scan",
        "semgrep_scan",
        "testssl_scan",
        "lynis_audit",
    ]
    timeouts = {
        "httpx_probe": 20.0,
        "wafw00f_detect": 30.0,
        "whatweb_scan": 25.0,
        "gitleaks_scan": 45.0,
        "semgrep_scan": 90.0,
        "testssl_scan": 50.0,
        "lynis_audit": 300.0,
    }

    for tool_id in plan:
        if getattr(sess, "cancel_requested", False):
            results.append({"tool_id": tool_id, "status": "cancelled"})
            break
        spec = reg.get(tool_id)
        if spec is None:
            results.append({"tool_id": tool_id, "status": "unknown"})
            continue
        if tool_id == "testssl_scan":
            if not WSL_EXE.is_file() or find_testssl_script() is None:
                results.append({"tool_id": tool_id, "status": "not_installed"})
                continue
            detected = str(WSL_EXE)
        else:
            info = detect_install(spec.executable_names, spec.version_args, timeout=8.0)
            if not info.installed or not info.path:
                results.append({"tool_id": tool_id, "status": "not_installed"})
                continue
            if tool_id == "httpx_probe" and "scripts\\httpx" in info.path.lower():
                results.append({"tool_id": tool_id, "status": "not_installed", "reason": "python_httpx_rejected"})
                continue
            detected = info.path

        try:
            argv = defensive_argv(
                tool_id,
                detected,
                source=source,
                report_path=report,
            )
        except PermissionError as exc:
            results.append({"tool_id": tool_id, "status": "refused", "reason": str(exc)})
            continue

        sess.current_tool = tool_id
        sess.brain_state = "SENDING_COMMAND"
        sess.emit("tool.execution_started", tool_id=tool_id, payload={"mode": "local_defensive"})
        # JumpServer's PYTHONPATH shadows the Semgrep venv and breaks the scan.
        env = None
        if tool_id == "semgrep_scan":
            env = os.environ.copy()
            env.pop("PYTHONPATH", None)
        cap = run_captured(argv, timeout=timeouts[tool_id], cwd=str(source), env=env)
        ran = cap.error is None and not cap.timed_out and cap.exit_code is not None
        blob = (cap.stdout or b"") + (cap.stderr or b"")
        fatal = b"Fatal error" in blob
        # Secret and SAST scanners use exit 1 for findings. testssl uses a bitmask.
        findings_ok = (
            tool_id in {"gitleaks_scan", "semgrep_scan"} and cap.exit_code in {0, 1}
        ) or (tool_id == "testssl_scan" and ran and not fatal)
        ok = (ran and cap.exit_code == 0 and not fatal) or findings_ok
        summary = "completed" if ok else (cap.error or f"exit_{cap.exit_code}")
        if tool_id == "gitleaks_scan":
            count = _count_gitleaks(report)
            summary = f"redacted_findings={count if count is not None else 'unread'}"
            try:
                report.unlink(missing_ok=True)
            except OSError:
                pass
        elif tool_id == "semgrep_scan":
            text = (cap.stdout or b"").decode("utf-8", errors="replace")
            count, rule_ids = _count_semgrep(text)
            if count is None:
                ok = False
                summary = cap.error or "semgrep_json_unreadable"
            else:
                summary = f"findings={count}"
                if rule_ids:
                    summary = summary + " rules=" + ",".join(rule_ids[:4])

        execution_id = f"exec_{uuid4().hex[:16]}"
        row = {
            "tool_id": tool_id,
            "execution_id": execution_id,
            "exit_code": 0 if ok else (cap.exit_code if cap.exit_code is not None else 1),
            "ok": ok,
            "duration_ms": round(float(cap.duration_ms or 0), 1),
            "version": None,
            "summary": summary[:180],
        }
        if ok:
            existing[tool_id] = row
            if tool_id not in sess.completed_tools:
                sess.completed_tools.append(tool_id)
            sess.emit(
                "tool.execution_completed",
                tool_id=tool_id,
                execution_id=execution_id,
                payload={"mode": "local_defensive", "summary": row["summary"], "duration_ms": row["duration_ms"]},
            )
            results.append({"tool_id": tool_id, "status": "completed", "summary": row["summary"]})
        else:
            if tool_id not in sess.failed_tools:
                sess.failed_tools.append(tool_id)
            sess.emit(
                "tool.execution_failed",
                tool_id=tool_id,
                execution_id=execution_id,
                payload={"mode": "local_defensive", "error": summary[:180]},
            )
            results.append({"tool_id": tool_id, "status": "failed", "summary": summary[:180]})

    for tool_id in sorted(REFUSED_TOOL_IDS):
        results.append({"tool_id": tool_id, "status": "not_run"})

    _write_ledger(existing)
    sess.current_tool = None
    sess.brain_state = "PLANNING"
    sess.emit(
        "agent.state_changed",
        payload={
            "brain_state": "PLANNING",
            "mode": "local_defensive",
            "tools": results,
            "auto_human_confirmed": False,
        },
    )
    return {"ok": True, "skipped": False, "tools": results}
