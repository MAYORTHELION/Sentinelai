"""Real-time log monitoring.

Polls a directory for new JSON log files and automatically runs the full
pipeline (ingest -> detect -> enrich -> store -> email) when one appears.

A polling approach (vs. an OS file-watch library) keeps the tool dependency-free
and behaves consistently across Windows and Linux. Files that fail to parse
(e.g. still being written) are left unmarked and retried on the next poll.
"""
import os
import time

from config import WATCH_DIR, WATCH_INTERVAL
from core.database import init_db
from core.pipeline import run_pipeline


def _snapshot(directory):
    try:
        return {
            f for f in os.listdir(directory)
            if f.lower().endswith(".json") and os.path.isfile(os.path.join(directory, f))
        }
    except FileNotFoundError:
        return set()


def watch(directory=WATCH_DIR, interval=WATCH_INTERVAL, process_existing=False):
    """Watch `directory` for new .json files and process each one.

    process_existing=False (default) ignores files already present at startup
    and only acts on files dropped in afterward.
    """
    init_db()
    os.makedirs(directory, exist_ok=True)

    # Files already present are considered "seen" unless we're told to process them.
    seen = set() if process_existing else _snapshot(directory)

    print(f"[*] Real-time monitor watching: {directory}")
    print(f"[*] Polling every {interval}s for new *.json log files. Press Ctrl+C to stop.")
    if seen:
        print(f"[i] Ignoring {len(seen)} pre-existing file(s); drop a NEW file to trigger.")

    try:
        while True:
            new_files = sorted(_snapshot(directory) - seen)
            for name in new_files:
                path = os.path.join(directory, name)
                # Wait a beat so files still being written settle before parsing.
                if not _is_stable(path):
                    continue
                print(f"\n[+] New log file detected: {name} -- running pipeline ...")
                try:
                    alerts = run_pipeline([path])
                    crit = sum(1 for a in alerts if a.get("severity") == "Critical")
                    print(f"    -> {len(alerts)} alert(s) raised ({crit} Critical) from {name}")
                    seen.add(name)
                except Exception as exc:  # noqa: BLE001 - keep watching despite a bad file
                    print(f"    [!] Failed to process {name}: {exc} (will retry next poll)")
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[*] Real-time monitor stopped.")


def _is_stable(path, settle=0.5):
    """Return True if the file size is unchanged across a short interval."""
    try:
        size1 = os.path.getsize(path)
        time.sleep(settle)
        return os.path.getsize(path) == size1
    except OSError:
        return False
