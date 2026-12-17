"""Probe SARD for gap languages/CWEs. Writes a JSON summary."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

UA = {"User-Agent": "WebSec-AI-research/1.0", "Accept": "application/json"}
BASE = "https://samate.nist.gov/SARD/api/test-cases/search"
CWES = [
    "CWE-89",
    "CWE-79",
    "CWE-78",
    "CWE-22",
    "CWE-502",
    "CWE-918",
    "CWE-287",
    "CWE-862",
    "CWE-798",
    "CWE-327",
]
LANGS = ["python", "Python", "javascript", "js", "php"]


def probe(cwe: str, lang: str, state: str) -> dict:
    params = f"flaw%5B%5D={cwe}&language%5B%5D={lang}&state%5B%5D={state}&page=1&limit=5"
    req = urllib.request.Request(BASE + "?" + params, headers=UA)
    with urllib.request.urlopen(req, timeout=45) as resp:
        data = json.loads(resp.read().decode())
    cases = data.get("testCases") or []
    sample = None
    if cases:
        props = ((cases[0].get("sarif") or {}).get("runs") or [{}])[0].get("properties") or {}
        sample = {
            "identifier": cases[0].get("identifier"),
            "language": props.get("language"),
            "state": props.get("state"),
            "description": str(props.get("description") or "")[:120],
        }
    return {"total": data.get("total"), "n": len(cases), "sample": sample}


def main() -> None:
    rows = []
    for lang in LANGS:
        for cwe in CWES:
            for state in ("bad", "good"):
                try:
                    result = probe(cwe, lang, state)
                    rows.append({"cwe": cwe, "language": lang, "state": state, **result})
                    print(cwe, lang, state, "total=", result["total"], "n=", result["n"], flush=True)
                except Exception as exc:  # noqa: BLE001
                    rows.append({"cwe": cwe, "language": lang, "state": state, "error": str(exc)})
                    print(cwe, lang, state, "ERR", exc, flush=True)
    out = Path("reports/dataset/sard_gap_probe.json")
    out.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    print("wrote", out, flush=True)


if __name__ == "__main__":
    main()
