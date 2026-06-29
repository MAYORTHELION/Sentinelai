"""Log ingestion.

Reads JSON log files (a JSON array, or newline-delimited JSON) and normalizes
each record into a common event schema regardless of whether the source is a
Windows Event Log or a Linux syslog entry.

Normalized event schema:
    timestamp   ISO-8601 string (UTC)
    source      'windows' | 'linux'
    host        machine / computer name
    event_type  one of: failed_login, successful_login, privilege_escalation,
                process_start, generic
    user        account involved
    source_ip   remote IP if present
    process     process / image name
    command     command line if present
    raw         the original record (dict)
"""
import json
from datetime import datetime, timezone

# --- Windows Security Event IDs we care about -------------------------------
WIN_FAILED_LOGON = {"4625"}
WIN_SUCCESS_LOGON = {"4624"}
WIN_PRIV_ESCALATION = {
    "4672",  # Special privileges assigned to new logon
    "4673",  # A privileged service was called
    "4728",  # Member added to a security-enabled global group
    "4732",  # Member added to a security-enabled local group (e.g. Administrators)
    "4756",  # Member added to a security-enabled universal group
}
WIN_PROCESS_START = {"4688"}  # A new process has been created

# --- Linux syslog program / message markers ---------------------------------
LINUX_FAILED_MARKERS = ("failed password", "authentication failure", "invalid user")
LINUX_SUCCESS_MARKERS = ("accepted password", "accepted publickey", "session opened")
LINUX_PRIV_MARKERS = ("sudo:", "to root", "session opened for user root", "su:")


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _parse_timestamp(value):
    """Best-effort timestamp normalization to ISO-8601 UTC."""
    if not value:
        return _now_iso()
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
    text = str(value).strip().replace("Z", "+00:00")
    for fmt in (None,):  # try ISO first
        try:
            dt = datetime.fromisoformat(text)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            break
    # Common syslog format: "Jun 29 10:15:03" (no year) -> assume current year.
    for fmt in ("%b %d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now(timezone.utc).year)
            return dt.replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return text  # give up gracefully, keep the original string


def _get(record, *keys, default=None):
    """Return the first present, non-empty value among keys (case-insensitive)."""
    lowered = {k.lower(): v for k, v in record.items()}
    for key in keys:
        val = lowered.get(key.lower())
        if val not in (None, ""):
            return val
    return default


def normalize_windows(record: dict) -> dict:
    event_id = str(_get(record, "EventID", "event_id", "Id", default=""))
    # Windows logs may nest fields under EventData.
    data = record.get("EventData") or record.get("event_data") or {}
    if isinstance(data, dict):
        merged = {**data, **record}
    else:
        merged = record

    if event_id in WIN_FAILED_LOGON:
        event_type = "failed_login"
    elif event_id in WIN_SUCCESS_LOGON:
        event_type = "successful_login"
    elif event_id in WIN_PRIV_ESCALATION:
        event_type = "privilege_escalation"
    elif event_id in WIN_PROCESS_START:
        event_type = "process_start"
    else:
        event_type = "generic"

    return {
        "timestamp": _parse_timestamp(
            _get(merged, "TimeCreated", "timestamp", "@timestamp", "time")
        ),
        "source": "windows",
        "host": _get(merged, "Computer", "host", "Hostname", "WorkstationName"),
        "event_type": event_type,
        "user": _get(merged, "TargetUserName", "SubjectUserName", "user", "Account"),
        "source_ip": _get(merged, "IpAddress", "source_ip", "src_ip", "ClientAddress"),
        "process": _get(merged, "NewProcessName", "ProcessName", "Image", "process"),
        "command": _get(merged, "CommandLine", "command", "cmdline"),
        "raw": record,
    }


def normalize_linux(record: dict) -> dict:
    message = str(_get(record, "message", "msg", "MESSAGE", default="")).lower()
    program = str(_get(record, "program", "SYSLOG_IDENTIFIER", "app", default="")).lower()

    if any(m in message for m in LINUX_FAILED_MARKERS):
        event_type = "failed_login"
    elif any(m in message for m in LINUX_SUCCESS_MARKERS):
        event_type = "successful_login"
    elif program in ("sudo", "su") or any(m in message for m in LINUX_PRIV_MARKERS):
        event_type = "privilege_escalation"
    elif _get(record, "command", "cmdline", "exe"):
        event_type = "process_start"
    else:
        event_type = "generic"

    # Try to pull a remote IP out of the message if not explicitly provided.
    source_ip = _get(record, "source_ip", "src_ip", "ip")
    if not source_ip and "from " in message:
        try:
            source_ip = message.split("from ", 1)[1].split()[0]
        except IndexError:
            source_ip = None

    return {
        "timestamp": _parse_timestamp(
            _get(record, "timestamp", "@timestamp", "time", "__REALTIME_TIMESTAMP")
        ),
        "source": "linux",
        "host": _get(record, "host", "hostname", "_HOSTNAME"),
        "event_type": event_type,
        "user": _get(record, "user", "USER", "username", "account"),
        "source_ip": source_ip,
        "process": _get(record, "program", "exe", "comm", "SYSLOG_IDENTIFIER"),
        "command": _get(record, "command", "cmdline", "msg", "message"),
        "raw": record,
    }


def detect_source(record: dict) -> str:
    """Decide whether a record is Windows or Linux."""
    explicit = _get(record, "source", "log_source", "platform")
    if explicit:
        text = str(explicit).lower()
        if "win" in text:
            return "windows"
        if "linux" in text or "syslog" in text or "unix" in text:
            return "linux"
    # Heuristics: Windows logs carry an EventID / Channel.
    if _get(record, "EventID", "event_id", "Channel", "Provider"):
        return "windows"
    return "linux"


def normalize_record(record: dict) -> dict:
    if detect_source(record) == "windows":
        return normalize_windows(record)
    return normalize_linux(record)


def _load_json(path: str):
    """Load a file that is either a JSON array or newline-delimited JSON."""
    with open(path, "r", encoding="utf-8") as fh:
        content = fh.read().strip()
    if not content:
        return []
    try:
        data = json.loads(content)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        records = []
        for line in content.splitlines():
            line = line.strip()
            if line:
                records.append(json.loads(line))
        return records


def ingest_file(path: str):
    """Parse a log file and return a list of normalized events."""
    records = _load_json(path)
    return [normalize_record(r) for r in records if isinstance(r, dict)]
