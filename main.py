#!/usr/bin/env python3
"""SOC Analyst Tool -- command-line entry point.

Usage:
    python main.py init                      Initialize the database
    python main.py ingest <file> [file...]   Parse log files into the DB
    python main.py detect                     Run detection + enrichment on stored events
    python main.py run [file...]              Full pipeline: ingest -> detect -> enrich -> store
    python main.py monitor [folder]           Watch a folder and auto-run the pipeline
    python main.py export <json|csv> [path]   Write an incident report
    python main.py serve                      Launch the Flask dashboard (login protected)

If no files are given to `run`, the bundled sample logs are used.
Critical alerts trigger an email notification when SMTP is configured.
"""
import os
import sys

from config import BASE_DIR, VT_ENABLED, EMAIL_ENABLED, WATCH_DIR
from core.database import init_db, insert_event, fetch_events
from core.pipeline import detect_and_store
from ingestion import ingest_file
from reports.export import write_report

SAMPLE_FILES = [
    os.path.join(BASE_DIR, "sample_logs", "windows_events.json"),
    os.path.join(BASE_DIR, "sample_logs", "linux_syslog.json"),
]


def cmd_init():
    init_db()
    print("[+] Database initialized.")


def cmd_ingest(paths):
    """Ingest log files, store events, and return the list of normalized events."""
    init_db()
    all_events = []
    for path in paths:
        if not os.path.exists(path):
            print(f"[!] File not found: {path}")
            continue
        events = ingest_file(path)
        for ev in events:
            insert_event(ev)
        all_events.extend(events)
        print(f"[+] Ingested {len(events)} events from {os.path.basename(path)}")
    print(f"[=] Total events ingested: {len(all_events)}")
    return all_events


def _enrichment_notice():
    if VT_ENABLED:
        print("[*] Enriching IOCs via VirusTotal ...")
    else:
        print("[i] VT_API_KEY not set -- enrichment will be skipped (offline mode).")
    if not EMAIL_ENABLED:
        print("[i] Email not configured -- Critical-alert emails will be skipped.")


def cmd_detect():
    init_db()
    events = fetch_events()
    if not events:
        print("[!] No events in the database. Run 'ingest' or 'run' first.")
        return []
    print(f"[*] Running detection on {len(events)} events ...")
    _enrichment_notice()
    alerts = detect_and_store(events)
    print(f"[+] {len(alerts)} alerts raised.")
    _print_summary(alerts)
    return alerts


def cmd_run(paths):
    paths = paths or SAMPLE_FILES
    events = cmd_ingest(paths)
    if not events:
        print("[!] No events ingested -- nothing to detect.")
        return []
    print(f"[*] Running detection on {len(events)} new events ...")
    _enrichment_notice()
    alerts = detect_and_store(events)
    print(f"[+] {len(alerts)} alerts raised.")
    _print_summary(alerts)
    return alerts


def cmd_monitor(paths):
    from monitor.watcher import watch
    directory = paths[0] if paths else WATCH_DIR
    watch(directory=directory)


def cmd_export(fmt, path=None):
    if fmt not in ("json", "csv"):
        print("[!] Format must be 'json' or 'csv'.")
        return
    if not path:
        path = os.path.join(BASE_DIR, "reports", f"incident_report.{fmt}")
    write_report(path, fmt=fmt)
    print(f"[+] Report written to {path}")


def cmd_serve():
    from dashboard.app import create_app
    print("[*] Starting dashboard at http://127.0.0.1:5000 (Ctrl+C to stop)")
    print("[i] Login required -- default credentials admin / soc123 (override via env).")
    create_app().run(host="127.0.0.1", port=5000, debug=False)


def _print_summary(alerts):
    counts = {}
    for a in alerts:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1
    print("\n=== Alert Summary ===")
    for sev in ("Critical", "High", "Medium", "Low"):
        if counts.get(sev):
            print(f"  {sev:8} {counts[sev]}")
    print("=====================\n")


def main(argv):
    if not argv:
        print(__doc__)
        return
    cmd, rest = argv[0], argv[1:]
    if cmd == "init":
        cmd_init()
    elif cmd == "ingest":
        cmd_ingest(rest)
    elif cmd == "detect":
        cmd_detect()
    elif cmd == "run":
        cmd_run(rest)
    elif cmd == "monitor":
        cmd_monitor(rest)
    elif cmd == "export":
        cmd_export(rest[0] if rest else "json", rest[1] if len(rest) > 1 else None)
    elif cmd == "serve":
        cmd_serve()
    else:
        print(f"[!] Unknown command: {cmd}\n")
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
