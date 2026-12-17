"""Publish a release regression record from an actual pytest JUnit artifact."""

import argparse
import hashlib
import importlib.metadata
import json
import platform
import xml.etree.ElementTree as ET
from pathlib import Path


def summarize(xml_path, exit_code, command):
    raw = xml_path.read_bytes()
    root = ET.fromstring(raw)
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    if not suites:
        raise ValueError("No executed pytest suites were present")
    counts = {name: sum(int(suite.attrib[name]) for suite in suites)
              for name in ("tests", "failures", "errors", "skipped")}
    outcomes = {tag: [] for tag in ("failure", "error", "skipped")}
    for case in root.iter("testcase"):
        for tag in outcomes:
            element = case.find(tag)
            if element is not None:
                outcomes[tag].append({
                    "id": f"{case.get('classname')}::{case.get('name')}",
                    "reason": element.get("message", tag),
                })
    return {
        "status": "VERIFIED" if exit_code == 0 and not counts["failures"] and not counts["errors"]
        and counts["tests"] > counts["skipped"] else "FAILED",
        "command": command, "exit_code": exit_code, **counts,
        "passed": counts["tests"] - counts["failures"] - counts["errors"] - counts["skipped"],
        "duration_seconds": round(sum(float(suite.attrib["time"]) for suite in suites), 3),
        "started": [suite.get("timestamp") for suite in suites],
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "pytest": importlib.metadata.version("pytest")},
        "outcomes": outcomes, "junit": str(xml_path), "junit_sha256": hashlib.sha256(raw).hexdigest(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("junit", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--exit-code", type=int, required=True)
    parser.add_argument("--command", required=True)
    args = parser.parse_args()
    data = summarize(args.junit, args.exit_code, args.command)
    args.output.parent.mkdir(exist_ok=True, parents=True)
    with args.output.open("x", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")


if __name__ == "__main__":
    main()
