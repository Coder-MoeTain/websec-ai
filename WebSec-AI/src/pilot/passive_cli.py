"""V12 operator commands. Only fixed loopback ZAP views can use the network."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import signal
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, current_thread, main_thread
from urllib.parse import urlsplit

from src.paths import REPORTS_DIR
from src.pilot.passive import correlate, prepare_capture, static_records

DEC10_SHA256 = "88be9ab1defade4c3e5261333a8dc807a8e061c0476c16e1936ababa3e380197"
KINDS = ("har", "http", "zap", "assessment")
MAX_LOCAL_INPUT = 8 * 1024 * 1024
LOG = logging.getLogger("websec.passive")


def database_path() -> Path:
    setting = os.environ.get("WEBSEC_PASSIVE_DB")
    return Path(setting) if setting else REPORTS_DIR / "passive" / "assessments.sqlite3"


def store():
    from src.pilot.passive_jobs import Store

    return Store(database_path(), max_pending=int(os.environ.get("WEBSEC_PASSIVE_MAX_PENDING", "512")),
                 lease_seconds=float(os.environ.get("WEBSEC_PASSIVE_LEASE_SECONDS", "300")))


def worker_health(queue) -> dict:
    record = queue.health()
    timestamp = record.get("worker_heartbeat_at")
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(timestamp)).total_seconds() if timestamp else None
    return {**record, "last_seen": timestamp, "status": "online" if age is not None and 0 <= age < 45 else
            "stale" if timestamp else "not_seen"}


def backup(destination: Path) -> None:
    from src.pilot.passive_backup import snapshot

    snapshot(database_path(), destination)


def run_worker(queue, *, once: bool = False) -> None:
    from src.pilot.passive_jobs import sqlite_busy

    stop = Event()
    previous = None
    if current_thread() is main_thread():
        previous = signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        LOG.info("event=assessment_worker_started")
        while not stop.is_set():
            try:
                worked = queue.work_once(correlate)
            except sqlite3.OperationalError as exc:
                if not sqlite_busy(exc) or once:
                    raise
                LOG.warning("event=assessment_worker_database_busy")
                worked = False
            if once:
                break
            if not worked:
                stop.wait(1)
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
        LOG.info("event=assessment_worker_stopped")


def _read(path: Path) -> bytes:
    if not path.is_file():
        raise ValueError(f"{path.name} is not a regular file.")
    with path.open("rb") as stream:
        raw = stream.read(MAX_LOCAL_INPUT + 1)
    if len(raw) > MAX_LOCAL_INPUT:
        raise ValueError(f"{path.name} exceeds the local evidence size limit.")
    return raw


def _json(raw: bytes) -> dict:
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Artifact must be a JSON object.")
    return data


def _binding(args: argparse.Namespace) -> dict:
    if bool(args.repository) != bool(args.revision):
        raise ValueError("Provide both --repository and --revision to bind source evidence.")
    if args.origin:
        url = urlsplit(args.origin)
        if (url.scheme not in {"http", "https"} or not url.hostname or url.username is not None
                or url.path not in {"", "/"} or url.query or url.fragment
                or "\\" in args.origin or any(c.isspace() for c in args.origin)
                or url.port == 0):
            raise ValueError("The binding must be a bare HTTP(S) origin.")
    if (args.repository or args.origin) and args.source is None:
        raise ValueError("Source binding requires --source.")
    return {"origin": args.origin, "repository": args.repository, "commit": args.revision,
            "provenance": "operator_supplied"}


def _append(payload: dict, raw: bytes, kind: str) -> None:
    evidence = prepare_capture(raw, kind)
    for field in ("traffic", "alerts", "warnings", "inputs"):
        payload[field].extend(evidence[field])


def collect_zap(*, wait: int | None) -> dict:
    import httpx

    from src.pilot.zap.evidence import LAB_ORIGIN, ZAP_ORIGIN, collect

    with httpx.Client(timeout=5, trust_env=False) as client:
        return collect(
            client, lab_url=os.getenv("WEBSEC_ZAP_LAB_URL", LAB_ORIGIN),
            zap_url=os.getenv("WEBSEC_ZAP_API_URL", ZAP_ORIGIN),
            api_key=os.getenv("WEBSEC_ZAP_API_KEY", ""),
            wait_passive_seconds=wait, verify_lab_homepage=False,
            on_passive_pending=lambda n: LOG.info("ZAP passive queue pending=%d (session-wide)", n),
        )


def assemble(args: argparse.Namespace) -> dict:
    payload = {"routes": [], "traffic": [], "alerts": [], "static": [], "predictions": [],
               "inputs": [], "warnings": [], "tools": [], "source_binding": _binding(args)}
    if args.source:
        from src.pilot.route_inventory import inventory

        result = inventory(args.source)
        payload["routes"] = result["routes"]
        payload["warnings"].extend(result["warnings"])
    for kind, filename in args.capture:
        if kind not in KINDS:
            raise ValueError(f"Unknown evidence kind: {kind}.")
        _append(payload, _read(Path(filename)), kind)
    if args.zap:
        from src.pilot.traffic_evidence import MAX_ALERT_TITLE, is_passive_zap_alert

        snapshot = collect_zap(wait=args.wait_passive_seconds)
        # A session may contain both active and passive history. Accept only
        # positively identified passive alerts from the live API into this view.
        passive_alerts = [
            {key: alert[key] for key in ("url", "method", "alert", "risk", "confidence",
                                        "sourceid", "alertRef", "cweid", "evidence") if key in alert
             and (key != "evidence" or len(str(alert[key])) <= MAX_ALERT_TITLE)}
            for alert in snapshot["alerts"] if is_passive_zap_alert(alert)
        ]
        _append(payload, json.dumps({
            "discovered_urls": snapshot["discovered_urls"], "alerts": passive_alerts,
        }).encode(), "zap")
        payload["tools"].append({
            "tool": "ZAP", "version": snapshot["version"], "status": "imported",
            "imported_at": snapshot["imported_at"], "scope": snapshot["target"],
            "passive_queue_remaining": snapshot["passive_queue_remaining"],
            "passive_wait": snapshot.get("passive_wait"), "truncated": snapshot["truncated"],
            "alerts_without_passive_provenance_excluded": len(snapshot["alerts"]) - len(passive_alerts),
            "session": "current ZAP session; stable session ID not supplied by these views",
        })
    for filename in args.static:
        raw = _read(filename)
        data = _json(raw)
        payload["tools"].append({
            "tool": data.get("tool"), "version": data.get("tool_version") or data.get("version"),
            "status": "NOT_AVAILABLE" if data.get("status") == "unavailable" else data.get("status"),
        })
        if data.get("status") in {"recorded", "accepted"}:
            payload["static"].extend(static_records(data))
        else:
            payload["warnings"].append("A static analyzer artifact did not report a complete run.")
        payload["inputs"].append({"kind": "static", "sha256": hashlib.sha256(raw).hexdigest()})
    if args.snippets:
        from src.pilot.classify import classify_snippets
        from src.pilot.model_predictor import build_predictor

        raw = _read(args.snippets)
        snippets = _json(raw).get("items")
        if not isinstance(snippets, list) or not 1 <= len(snippets) <= 500 or not all(
            isinstance(item, dict) for item in snippets
        ):
            raise ValueError("Supply 1–500 local source snippets under the items key.")
        predictor = build_predictor(device=args.device, expected_sha256=DEC10_SHA256)
        result = classify_snippets(
            snippets, model_version=predictor.model_version, checkpoint_sha256=predictor.checkpoint_sha256,
            classification_threshold=predictor.classification_threshold, predictor=predictor, batch_size=8,
        )
        payload["model"] = {**{key: value for key, value in result.items() if key != "predictions"},
                            "provenance": predictor.provenance}
        payload["predictions"] = result["predictions"]
        payload["inputs"].append({"kind": "source_snippets", "sha256": hashlib.sha256(raw).hexdigest()})
    return payload


def main(argv: list[str] | None = None) -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    submit = commands.add_parser("submit", help="Normalize local evidence and enqueue assessment.")
    submit.add_argument("--source", type=Path)
    submit.add_argument("--origin")
    submit.add_argument("--repository")
    submit.add_argument("--revision")
    submit.add_argument("--capture", nargs=2, action="append", default=[], metavar=("KIND", "FILE"))
    submit.add_argument("--static", type=Path, action="append", default=[])
    submit.add_argument("--snippets", type=Path)
    submit.add_argument("--device", choices=("cpu", "cuda"), default="cpu")
    submit.add_argument("--zap", action="store_true", help="Read pre-existing results from a loopback ZAP API.")
    submit.add_argument("--wait-passive-seconds", type=int)
    submit.add_argument("--idempotency-key", help="Reuse a stable key to retry the same normalized submission.")
    worker = commands.add_parser("worker", help="Process jobs without contacting target applications.")
    worker.add_argument("--once", action="store_true")
    health = commands.add_parser("health", help="Show the persistent worker heartbeat.")
    health.add_argument("--require-worker", action="store_true")
    save = commands.add_parser("backup", help="Copy the database to a new file and verify its integrity.")
    save.add_argument("destination", type=Path)
    restore = commands.add_parser("restore", help="Verify a snapshot and restore into a new database file.")
    restore.add_argument("snapshot", type=Path)
    restore.add_argument("destination", type=Path)
    commands.add_parser("zap-health", help="Check the configured loopback ZAP API only.")
    args = cli.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        if args.command == "submit":
            if not (args.source or args.capture or args.static or args.snippets or args.zap):
                cli.error("Supply an evidence source.")
            if args.wait_passive_seconds is not None and not args.zap:
                cli.error("--wait-passive-seconds requires --zap.")
            print(json.dumps(store().submit(assemble(args), "local-operator", idempotency_key=args.idempotency_key)))
        elif args.command == "backup":
            backup(args.destination)
            print("Assessment database backup passed SQLite integrity and foreign-key checks.")
        elif args.command == "restore":
            from src.pilot.passive_backup import snapshot

            snapshot(args.snapshot, args.destination, restoring=True)
            print("Restored assessment database to a new path; configure the console and worker to use it.")
        elif args.command == "health":
            status = worker_health(store())
            print(json.dumps(status))
            if args.require_worker and status["status"] != "online":
                raise SystemExit(1)
        elif args.command == "zap-health":
            import httpx

            from src.pilot.zap.evidence import ZAP_ORIGIN, version

            with httpx.Client(timeout=5, trust_env=False) as client:
                release = version(client, zap_url=os.getenv("WEBSEC_ZAP_API_URL", ZAP_ORIGIN),
                                  api_key=os.getenv("WEBSEC_ZAP_API_KEY", ""))
            print(json.dumps({"status": "available", "version": release}))
        else:
            run_worker(store(), once=args.once)
    except KeyboardInterrupt:
        cli.exit(130, "Interrupted. No target traffic was sent and no ZAP scan was stopped.\n")
    except (ValueError, OSError, RuntimeError, sqlite3.Error) as exc:
        cli.exit(1, f"Passive assessment failed: {exc}\n")


if __name__ == "__main__":
    main()
