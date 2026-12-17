"""Reproduce offline parser, inventory, static analysis and queue measurements."""

import argparse
import json
import platform
import sqlite3
import tempfile
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from src.pilot.passive import correlate, prepare_capture
from src.pilot.passive_jobs import Store
from src.pilot.route_inventory import inventory


def _measure(process):
    tracemalloc.start()
    start = time.perf_counter()
    try:
        result = process()
        return result, {"seconds": round(time.perf_counter() - start, 3),
                        "python_peak_mib": round(tracemalloc.get_traced_memory()[1] / 2**20, 2)}
    finally:
        tracemalloc.stop()


def _evidence():
    har = {"log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": f"http://example.invalid/items/{index}", "headers": []},
         "response": {"status": 200, "headers": [], "content": {"mimeType": "text/plain", "text": "a" * 1700}}}
        for index in range(1900)
    ]}}
    messages = {"messages": [
        {"requestHeader": f"GET http://example.invalid/items/{index} HTTP/1.1\r\nHost: example.invalid\r\n\r\n",
         "responseHeader": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
         "responseBody": "a" * 1700}
        for index in range(1900)
    ]}
    return {"har": json.dumps(har).encode(), "zap": json.dumps(messages).encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--semgrep-rules", type=Path,
                        help="Also run the local Semgrep adapter on the generated source tree.")
    args = parser.parse_args()
    results = {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
               "platform": platform.platform(), "memory_metric": "peak traced Python allocations; not process RSS"}
    evidence = {}
    for kind, raw in _evidence().items():
        evidence[kind], stats = _measure(lambda: prepare_capture(raw, kind))
        results[kind] = {**stats, "input_bytes": len(raw), "traffic": len(evidence[kind]["traffic"]),
                         "warnings": len(evidence[kind]["warnings"])}
    with tempfile.TemporaryDirectory(prefix="websec-v121-benchmark-") as directory:
        root = Path(directory)
        source = root / "source"
        source.mkdir()
        for i in range(1000):
            (source / f"route_{i}.py").write_text(
                f"from fastapi import FastAPI\napp = FastAPI()\n@app.get('/items/{i}')\ndef read(): ...\n",
                encoding="utf-8",
            )
        inventory_result, stats = _measure(lambda: inventory(source))
        results["source"] = {**stats, "files": 1000, "routes": len(inventory_result["routes"]),
                             "warnings": len(inventory_result["warnings"])}
        if args.semgrep_rules:
            from src.pilot.static_analysis import run_semgrep

            started = time.perf_counter()
            scan = run_semgrep(source, config=str(args.semgrep_rules), commit="synthetic-benchmark")
            results["semgrep"] = {
                "status": scan["status"], "version": scan.get("version"),
                "elapsed_seconds": round(time.perf_counter() - started, 3),
                "analysis_seconds": scan.get("duration_seconds"), "exit_code": scan.get("exit_code"),
                "findings": len(scan["findings"]), "errors": len(scan.get("errors", [])), "reason": scan.get("reason"),
            }

        db = root / "assessments.sqlite3"
        queue = Store(db)
        size_before = db.stat().st_size
        workload = {"traffic": evidence["har"]["traffic"][:100], "inputs": evidence["har"]["inputs"]}
        ids = [queue.submit(workload, "benchmark")["job_id"] for _ in range(40)]

        def drain():
            executor = Store(db)
            jobs = 0
            while executor.work_once(correlate):
                jobs += 1
            return jobs

        def process_all():
            with ThreadPoolExecutor(max_workers=2) as pool:
                return list(pool.map(lambda _: drain(), range(2)))

        completed, stats = _measure(process_all)
        assert sum(completed) == len(ids) and all(queue.get(job)["status"] == "succeeded" for job in ids)
        results["queue"] = {**stats, "jobs_by_worker": completed, "records_per_job": 100,
                            "initial_db_bytes": size_before, "final_db_bytes": db.stat().st_size}
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
