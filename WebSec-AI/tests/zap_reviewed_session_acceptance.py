"""Verify an operator-reviewed, existing ZAP session without sending target traffic."""

import hashlib
import json
import os
from collections import Counter
from urllib.parse import urlsplit

from src.pilot.passive import prepare_capture
from src.pilot.passive_cli import collect_zap
from src.pilot.traffic_evidence import is_passive_zap_alert
from src.pilot.zap.evidence import EvidenceError


def summarize(report):
    if report["version"] != "2.17.1":
        raise ValueError("This release acceptance requires ZAP 2.17.1.")
    if report["passive_queue_remaining"] != 0 or report["truncated"]:
        raise ValueError("The session snapshot is incomplete or still being analyzed.")
    passive = [(index, alert) for index, alert in enumerate(report["alerts"]) if is_passive_zap_alert(alert)]
    if not passive:
        raise ValueError("No in-scope, positively identified passive alerts were available.")

    target = urlsplit(report["target"])
    origin = (target.scheme, target.hostname, target.port)
    for url in [*report["discovered_urls"], *(alert["url"] for _, alert in passive)]:
        parts = urlsplit(url)
        if (parts.scheme, parts.hostname, parts.port) != origin or parts.username is not None:
            raise ValueError("The snapshot includes an out-of-scope URL.")
    identities = []
    for index, alert in passive:
        if alert.get("validation_status") != "needs_validation" or alert.get("evidence_ref") != f"#/alerts/{index}":
            raise ValueError("A passive alert has invalid provenance or validation status.")
        identities.append(json.dumps({key: value for key, value in alert.items() if key != "evidence_ref"},
                                     sort_keys=True))
    if len(identities) != len(set(identities)):
        raise ValueError("The collector returned duplicate passive alert records.")
    normalized = prepare_capture(json.dumps({"alerts": [alert for _, alert in passive]}).encode(), "zap")
    if not normalized["alerts"] or normalized["warnings"]:
        raise ValueError("The assessment parser could not safely normalize the passive evidence.")
    if any(alert["severity"] == "unknown" for alert in normalized["alerts"]):
        raise ValueError("The passive evidence contains an unknown risk level.")

    evidence = json.dumps({"target": report["target"], "urls": sorted(report["discovered_urls"]),
                           "unique_alerts": sorted(identities)}, sort_keys=True).encode()
    return {
        "version": report["version"],
        "collected_at": report["imported_at"],
        "url_count": len(report["discovered_urls"]),
        "passive_alerts": len(passive),
        "other_alerts_excluded": len(report["alerts"]) - len(passive),
        "normalized_alerts": len(normalized["alerts"]),
        "severity_counts": dict(sorted(Counter(alert["severity"] for alert in normalized["alerts"]).items())),
        "snapshot_sha256": hashlib.sha256(evidence).hexdigest(),
    }


def main():
    required = ("WEBSEC_ZAP_API_URL", "WEBSEC_ZAP_LAB_URL", "WEBSEC_ZAP_API_KEY")
    if any(not os.environ.get(name) for name in required):
        raise SystemExit("Set the three WEBSEC_ZAP settings for the reviewed loopback session.")
    try:
        first = summarize(collect_zap(wait=30))
        second = summarize(collect_zap(wait=30))
        if first["snapshot_sha256"] != second["snapshot_sha256"]:
            raise ValueError("The session changed between reads; retry with a quiescent session.")
    except (EvidenceError, ValueError) as error:
        raise SystemExit(str(error)) from None
    print(json.dumps({**second, "status": "verified", "stable_across_two_reads": True}, sort_keys=True))


if __name__ == "__main__":
    main()
