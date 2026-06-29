"""SQLite persistence layer shared by every stage of the pipeline.

Two tables:
  * events  -- normalized log records produced by the ingestion stage
  * alerts  -- detections raised by the detection stage, optionally enriched
"""
import json
import sqlite3
from contextlib import contextmanager

from config import DB_PATH

SEVERITY_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,            -- ISO-8601 UTC
    source      TEXT NOT NULL,            -- 'windows' | 'linux'
    host        TEXT,
    event_type  TEXT,                     -- normalized event category
    user        TEXT,
    source_ip   TEXT,
    process     TEXT,
    command     TEXT,
    raw         TEXT NOT NULL             -- original record as JSON
);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,            -- when the alert was generated
    timestamp   TEXT NOT NULL,            -- event time that triggered it
    rule        TEXT NOT NULL,            -- detection rule id
    severity    TEXT NOT NULL,            -- Low | Medium | High | Critical
    host        TEXT,
    source_ip   TEXT,
    description TEXT NOT NULL,
    iocs        TEXT,                     -- JSON list of indicators
    enrichment  TEXT,                     -- JSON VirusTotal results
    status      TEXT NOT NULL DEFAULT 'open'
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
"""


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_conn() as conn:
        conn.executescript(SCHEMA)


def insert_event(event: dict) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO events
               (timestamp, source, host, event_type, user, source_ip,
                process, command, raw)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                event.get("timestamp"),
                event.get("source"),
                event.get("host"),
                event.get("event_type"),
                event.get("user"),
                event.get("source_ip"),
                event.get("process"),
                event.get("command"),
                json.dumps(event.get("raw", {})),
            ),
        )
        return cur.lastrowid


def insert_alert(alert: dict) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO alerts
               (created_at, timestamp, rule, severity, host, source_ip,
                description, iocs, enrichment, status)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                alert.get("created_at"),
                alert.get("timestamp"),
                alert.get("rule"),
                alert.get("severity"),
                alert.get("host"),
                alert.get("source_ip"),
                alert.get("description"),
                json.dumps(alert.get("iocs", [])),
                json.dumps(alert.get("enrichment", {})),
                alert.get("status", "open"),
            ),
        )
        return cur.lastrowid


def update_alert_enrichment(alert_id: int, enrichment: dict):
    with get_conn() as conn:
        conn.execute(
            "UPDATE alerts SET enrichment = ? WHERE id = ?",
            (json.dumps(enrichment), alert_id),
        )


def fetch_alerts(severity=None, host=None, status=None, order="desc"):
    query = "SELECT * FROM alerts"
    clauses, params = [], []
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if host:
        clauses.append("host = ?")
        params.append(host)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += f" ORDER BY id {'DESC' if order == 'desc' else 'ASC'}"

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()

    alerts = []
    for row in rows:
        alert = dict(row)
        alert["iocs"] = json.loads(alert.get("iocs") or "[]")
        alert["enrichment"] = json.loads(alert.get("enrichment") or "{}")
        alerts.append(alert)
    # Secondary sort by severity so Critical surfaces first within the page.
    alerts.sort(key=lambda a: SEVERITY_ORDER.get(a["severity"], -1), reverse=True)
    return alerts


def fetch_events():
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM events ORDER BY timestamp").fetchall()
    events = []
    for row in rows:
        event = dict(row)
        event["raw"] = json.loads(event.get("raw") or "{}")
        events.append(event)
    return events


def alert_stats():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity"
        ).fetchall()
    stats = {sev: 0 for sev in SEVERITY_ORDER}
    for row in rows:
        stats[row["severity"]] = row["n"]
    stats["Total"] = sum(stats.values())
    return stats
