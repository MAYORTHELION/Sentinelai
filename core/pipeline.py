"""Shared processing pipeline.

A single code path used by both the CLI (`main.py`) and the real-time folder
watcher (`monitor/watcher.py`) so detection, enrichment, storage, and email
notification behave identically regardless of how logs arrive.
"""
from datetime import datetime, timezone

from config import VT_ENABLED
from core.database import init_db, insert_event, insert_alert
from ingestion import ingest_file
from detection import run_detections
from enrichment import enrich_alerts
from notifications import notify_critical


def _now():
    return datetime.now(timezone.utc).isoformat()


def detect_and_store(events, send_email=True):
    """Run detection + enrichment on events, persist alerts, email Criticals."""
    alerts = run_detections(events)
    alerts = enrich_alerts(alerts)
    for alert in alerts:
        alert["created_at"] = _now()
        insert_alert(alert)

    if send_email:
        notify_critical(alerts)
    return alerts


def run_pipeline(paths, send_email=True):
    """Ingest the given log files, store events, then detect/enrich/store/notify.

    Detection runs only on the newly-ingested events so repeated runs over
    different files don't re-raise alerts for previously-seen records.
    """
    init_db()
    events = []
    for path in paths:
        ingested = ingest_file(path)
        for ev in ingested:
            insert_event(ev)
        events.extend(ingested)
    return detect_and_store(events, send_email=send_email)
