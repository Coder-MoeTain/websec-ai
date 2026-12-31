"""Portable contract tests for the Windows launch path and lab safety defaults."""
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]

def test_windows_launcher_binds_loopback_and_requires_authentication():
    script = (ROOT / "run-windows.ps1").read_text(encoding="utf-8")
    assert "--host 127.0.0.1" in script
    assert '$env:WEBSEC_REQUIRE_AUTH = "1"' in script
    assert '$env:WEBSEC_OPEN_ACCESS = "0"' in script
    assert '$env:WEBSEC_ALLOW_PUBLIC_BIND = "0"' in script

def test_active_lab_scan_is_explicit_opt_in_and_inference_stays_off():
    script = (ROOT / "run-windows.ps1").read_text(encoding="utf-8")
    assert "[switch]$EnableLabLiveScan" in script
    assert "[switch]$EnableAI" in script
    assert '$env:WEBSEC_AI_ENABLE = if ($EnableAI) { "1" } else { "0" }' in script
    assert '$env:WEBSEC_CC_ALLOW_LIVE_SCAN = if ($EnableLabLiveScan) { "1" } else { "0" }' in script
    assert '$env:WEBSEC_CC_ALLOW_LIVE_INFER = "0"' in script
    assert "fresh session-bound user authorization" in script

def test_configured_live_target_is_the_designated_local_lab_only():
    config = yaml.safe_load((ROOT / "config" / "default.yaml").read_text(encoding="utf-8"))
    live = config["command_center_live"]
    assert live["default_target"] == {
        "host": "127.0.0.1", "port": 3000, "protocol": "http",
        "url": "http://127.0.0.1:3000/",
    }
    assert live["reuse_historical_authorization"] is False
    assert live["allow_live_infer"] is False
    assert set(live["denied"]) >= {
        "external_targets", "other_ports", "exploitation",
        "brute_force", "denial_of_service",
    }


def test_windows_setup_has_explicit_ai_dependency_install_path():
    script = (ROOT / "setup.ps1").read_text(encoding="utf-8")
    assert "[switch]$InstallAI" in script
    assert "requirements-qwen35.txt" in script
    assert "Do not combine -InstallAI with -CpuOnly" in script
