"""Threat detection rules.

Each rule consumes the list of normalized events and yields alert dicts:
    {timestamp, rule, severity, host, source_ip, description, iocs}

Implemented rules:
  R1  brute_force_login      -- > N failed logins in a sliding time window
  R2  privilege_escalation   -- privilege-escalation events
  R3  suspicious_process     -- suspicious process names / command lines
"""
import re
from collections import defaultdict
from datetime import datetime, timezone

from config import (
    FAILED_LOGIN_THRESHOLD,
    FAILED_LOGIN_WINDOW_SECONDS,
    SUSPICIOUS_PROCESSES,
    SUSPICIOUS_CMDLINE_TOKENS,
)

# Indicator-of-compromise extraction patterns.
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|biz|info|xyz|top|tk|co|edu|gov|me|sh)\b"
)
# MD5 / SHA1 / SHA256
HASH_RE = re.compile(r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b")


def _parse(ts):
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


def extract_iocs(event: dict):
    """Pull IPs, domains, and hashes out of an event's text fields."""
    blob = " ".join(
        str(event.get(f) or "")
        for f in ("source_ip", "command", "process", "user", "host")
    )
    blob += " " + str(event.get("raw", ""))
    iocs = []
    seen = set()

    def add(kind, value):
        key = (kind, value)
        if value and key not in seen:
            seen.add(key)
            iocs.append({"type": kind, "value": value})

    for ip in IP_RE.findall(blob):
        # Skip obvious private / loopback ranges for enrichment noise reduction.
        if ip.startswith(("10.", "192.168.", "127.")) or ip.startswith("172.16."):
            continue
        add("ip", ip)
    for domain in DOMAIN_RE.findall(blob):
        add("domain", domain.lower())
    for h in HASH_RE.findall(blob):
        add("hash", h.lower())
    return iocs


# --- R1: brute-force failed logins ------------------------------------------
def rule_brute_force(events):
    alerts = []
    # Group failed logins by (host, account or source_ip).
    groups = defaultdict(list)
    for ev in events:
        if ev.get("event_type") != "failed_login":
            continue
        dt = _parse(ev.get("timestamp"))
        if dt is None:
            continue
        key = (ev.get("host"), ev.get("source_ip") or ev.get("user") or "?")
        groups[key].append((dt, ev))

    window = FAILED_LOGIN_WINDOW_SECONDS
    for (host, who), items in groups.items():
        items.sort(key=lambda x: x[0])
        # Sliding window: find the PEAK number of failures within any `window`
        # seconds, so the alert reflects the full magnitude of the burst rather
        # than just the moment the threshold was first crossed.
        start = 0
        peak = 0
        peak_trigger = None
        for end in range(len(items)):
            while (items[end][0] - items[start][0]).total_seconds() > window:
                start += 1
            count = end - start + 1
            if count > peak:
                peak = count
                peak_trigger = items[end][1]

        if peak >= FAILED_LOGIN_THRESHOLD:
            # Escalate when the burst is well beyond the threshold.
            severity = "Critical" if peak >= 2 * FAILED_LOGIN_THRESHOLD else "High"
            alerts.append({
                "timestamp": peak_trigger.get("timestamp"),
                "rule": "brute_force_login",
                "severity": severity,
                "host": host,
                "source_ip": peak_trigger.get("source_ip"),
                "description": (
                    f"{peak} failed logins for '{who}' on {host} within "
                    f"{window}s (threshold {FAILED_LOGIN_THRESHOLD})."
                ),
                "iocs": extract_iocs(peak_trigger),
            })
    return alerts


# --- R2: privilege escalation -----------------------------------------------
def rule_privilege_escalation(events):
    alerts = []
    for ev in events:
        if ev.get("event_type") != "privilege_escalation":
            continue
        user = ev.get("user") or "unknown"
        to_root = "root" in str(ev.get("command", "")).lower()
        severity = "Critical" if to_root else "High"
        alerts.append({
            "timestamp": ev.get("timestamp"),
            "rule": "privilege_escalation",
            "severity": severity,
            "host": ev.get("host"),
            "source_ip": ev.get("source_ip"),
            "description": (
                f"Privilege escalation involving account '{user}' on "
                f"{ev.get('host')} ({ev.get('source')})."
            ),
            "iocs": extract_iocs(ev),
        })
    return alerts


# --- R3: suspicious process execution ---------------------------------------
def rule_suspicious_process(events):
    alerts = []
    for ev in events:
        if ev.get("event_type") not in ("process_start", "generic"):
            continue
        proc = str(ev.get("process") or "").lower()
        cmd = str(ev.get("command") or "").lower()
        proc_name = proc.replace("\\", "/").split("/")[-1]

        hit_proc = proc_name in SUSPICIOUS_PROCESSES
        hit_tokens = [t for t in SUSPICIOUS_CMDLINE_TOKENS if t in cmd]
        if not hit_proc and not hit_tokens:
            continue

        # Encoded / obfuscated command lines are the most dangerous.
        if hit_tokens:
            severity = "Critical" if len(hit_tokens) >= 2 else "High"
        else:
            severity = "Medium"

        reasons = []
        if hit_proc:
            reasons.append(f"suspicious binary '{proc_name}'")
        if hit_tokens:
            reasons.append("indicators: " + ", ".join(sorted(set(hit_tokens))))

        alerts.append({
            "timestamp": ev.get("timestamp"),
            "rule": "suspicious_process",
            "severity": severity,
            "host": ev.get("host"),
            "source_ip": ev.get("source_ip"),
            "description": (
                f"Suspicious process execution on {ev.get('host')}: "
                + "; ".join(reasons) + "."
            ),
            "iocs": extract_iocs(ev),
        })
    return alerts


RULES = [rule_brute_force, rule_privilege_escalation, rule_suspicious_process]


def run_detections(events):
    """Run every rule and return the combined list of alert dicts."""
    alerts = []
    for rule in RULES:
        alerts.extend(rule(events))
    return alerts
