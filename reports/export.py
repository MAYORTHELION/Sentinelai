"""Incident export.

Builds a report from stored alerts and writes it as JSON or CSV. Both an
in-memory string form (for the Flask download endpoints) and a write-to-disk
form (for the CLI) are supported.
"""
import csv
import io
import json
from datetime import datetime, timezone

from core.database import fetch_alerts, alert_stats

CSV_COLUMNS = [
    "id", "created_at", "timestamp", "severity", "rule",
    "host", "source_ip", "description", "iocs", "worst_verdict", "status",
]


def build_report(severity=None, host=None):
    alerts = fetch_alerts(severity=severity, host=host)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "filters": {"severity": severity, "host": host},
        "summary": alert_stats(),
        "count": len(alerts),
        "alerts": alerts,
    }


def _flatten(alert: dict) -> dict:
    iocs = "; ".join(f"{i['type']}:{i['value']}" for i in alert.get("iocs", []))
    enrichment = alert.get("enrichment") or {}
    return {
        "id": alert.get("id"),
        "created_at": alert.get("created_at"),
        "timestamp": alert.get("timestamp"),
        "severity": alert.get("severity"),
        "rule": alert.get("rule"),
        "host": alert.get("host"),
        "source_ip": alert.get("source_ip"),
        "description": alert.get("description"),
        "iocs": iocs,
        "worst_verdict": enrichment.get("worst_verdict"),
        "status": alert.get("status"),
    }


def export_json(severity=None, host=None) -> str:
    """Return the report as a JSON string."""
    return json.dumps(build_report(severity, host), indent=2)


def export_csv(severity=None, host=None) -> str:
    """Return the report's alerts as a CSV string."""
    report = build_report(severity, host)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS)
    writer.writeheader()
    for alert in report["alerts"]:
        writer.writerow(_flatten(alert))
    return buf.getvalue()


def write_report(path: str, fmt: str = "json", severity=None, host=None) -> str:
    """Write a report to disk and return the path."""
    content = export_csv(severity, host) if fmt == "csv" else export_json(severity, host)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(content)
    return path
