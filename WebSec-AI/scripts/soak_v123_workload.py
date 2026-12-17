"""Prepare explicitly synthetic offline RC inputs and real pinned predictions."""

import json
import tempfile
import time
from pathlib import Path

from scripts.benchmark_v121 import _evidence, _measure
from src.pilot.passive import prepare_capture, static_records
from src.pilot.route_inventory import inventory
from src.pilot.static_analysis.codeql_sarif import parse_sarif

EXPECTED = {"routes": 1000, "traffic": 1900, "static": 1000, "alerts": 500, "predictions": 8}


def build():
    metrics = {}
    with tempfile.TemporaryDirectory(prefix="websec-v123-fixtures-") as directory:
        root = Path(directory)
        tree = root / "source"
        tree.mkdir()
        results = []
        for i in range(EXPECTED["routes"]):
            name = f"route_{i}.py"
            (tree / name).write_text(
                f"from fastapi import FastAPI\napp = FastAPI()\n@app.get('/items/{i}')\ndef read(): ...\n",
                encoding="utf-8",
            )
            results.append({
                "ruleId": "websec/rc-offline-marker", "level": "note", "message": {"text": "Synthetic marker"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": name, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": 3, "endLine": 4},
                }}],
            })
        routes, metrics["inventory"] = _measure(lambda: inventory(tree)["routes"])
        sarif = root / "rc.sarif"
        sarif.write_text(json.dumps({
            "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": results}],
        }), encoding="utf-8")
        (observations, errors, digest), metrics["sarif"] = _measure(
            lambda: parse_sarif(sarif, tree, commit="rc-fixture")
        )
        if errors:
            raise RuntimeError(f"SARIF fixture failed normalization ({len(errors)} errors)")
        metrics["sarif"]["input_bytes"] = sarif.stat().st_size
        static = static_records({"status": "recorded", "tool": "codeql", "findings": observations})
    if root.exists():
        raise RuntimeError("The temporary source fixture directory was not removed")
    raw_har = _evidence()["har"]
    har, metrics["har"] = _measure(lambda: prepare_capture(raw_har, "har"))
    metrics["har"]["input_bytes"] = len(raw_har)
    raw_zap = json.dumps({"alerts": [{
        "url": f"http://example.invalid/items/{i}?fixture=must-be-redacted", "method": "GET",
        "alert": "Synthetic passive fixture marker", "alertRef": "rc-fixture-1",
        "risk": "Low", "confidence": "Medium", "sourceid": "3",
    } for i in range(EXPECTED["alerts"])]}).encode()
    zap, metrics["zap"] = _measure(lambda: prepare_capture(raw_zap, "zap"))
    metrics["zap"]["input_bytes"] = len(raw_zap)
    if har["warnings"] or zap["warnings"]:
        raise RuntimeError("Unexpected warnings while preparing offline capture fixtures")

    from src.pilot.classify import classify_snippets
    from src.pilot.model_predictor import build_predictor
    from src.pilot.passive_cli import DEC10_SHA256

    start = time.perf_counter()
    predictor = build_predictor(device="cpu", expected_sha256=DEC10_SHA256)
    loaded = time.perf_counter()
    if predictor.classification_threshold != 0.45:
        raise RuntimeError("The RC requires the bound 0.45 threshold")
    snippets = [{"input_kind": "source_code", "language": "python",
                 "source_code": f"def add_{i}(a, b):\n    return a + b\n"} for i in range(EXPECTED["predictions"])]
    scored = classify_snippets(
        snippets, model_version=predictor.model_version, checkpoint_sha256=DEC10_SHA256,
        classification_threshold=0.45, predictor=predictor, batch_size=8,
    )
    predictions = scored.pop("predictions")
    metrics["model"] = {"load_seconds": loaded - start, "batch_seconds": time.perf_counter() - loaded}
    if not all(item["status"] == "scored" for item in predictions):
        raise RuntimeError("One or more snippets did not produce real model predictions")
    payload = {
        "routes": routes, "traffic": har["traffic"], "static": static, "alerts": zap["alerts"],
        "predictions": predictions, "model": {**scored, "provenance": predictor.provenance},
        "inputs": [*har["inputs"], *zap["inputs"], {"kind": "synthetic_sarif", "sha256": digest}],
        "tools": [{"tool": "CodeQL", "status": "synthetic_sarif_fixture"},
                  {"tool": "ZAP", "status": "synthetic_passive_fixture"}],
        "source_binding": {"origin": "http://example.invalid", "repository": "source", "commit": "rc-fixture"},
    }
    if {key: len(payload[key]) for key in EXPECTED} != EXPECTED:
        raise RuntimeError("The mixed fixture did not produce its expected record counts")
    return {"payload": payload, "measurements": metrics, "temporary_files_cleaned": True}


if __name__ == "__main__":
    print(json.dumps(build(), allow_nan=False))
