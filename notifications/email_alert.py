"""Email notifications for Critical alerts.

Sends an SMTP email whenever one or more Critical-severity alerts are detected.
Configuration comes from environment variables (see config.py). If SMTP is not
configured the module no-ops gracefully so the pipeline keeps running offline.

To enable (example for Gmail with an app password):
    $env:SOC_SMTP_HOST = "smtp.gmail.com"
    $env:SOC_SMTP_USER = "you@gmail.com"
    $env:SOC_SMTP_PASSWORD = "your_app_password"
    $env:SOC_EMAIL_TO = "soc-team@example.com"
"""
import smtplib
from email.message import EmailMessage

from config import (
    SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_USE_TLS,
    EMAIL_FROM, EMAIL_TO, EMAIL_ENABLED,
)


def _build_body(alerts):
    lines = [
        "SOC ALERT: Critical-severity activity detected.",
        f"{len(alerts)} critical alert(s) require attention.",
        "=" * 60,
        "",
    ]
    for a in alerts:
        lines.append(f"[{a.get('severity')}] {a.get('rule')}")
        lines.append(f"  Time   : {a.get('timestamp')}")
        lines.append(f"  Host   : {a.get('host')}")
        lines.append(f"  Source : {a.get('source_ip') or 'n/a'}")
        lines.append(f"  Detail : {a.get('description')}")
        iocs = a.get("iocs") or []
        if iocs:
            lines.append("  IOCs   : " + ", ".join(
                f"{i['type']}:{i['value']}" for i in iocs))
        verdict = (a.get("enrichment") or {}).get("worst_verdict")
        if verdict:
            lines.append(f"  VT     : worst verdict = {verdict}")
        lines.append("")
    lines.append("-- SOC Analyst Tool")
    return "\n".join(lines)


def send_email(subject: str, body: str) -> bool:
    """Low-level send. Returns True on success, False otherwise."""
    if not EMAIL_ENABLED:
        print("[i] Email not configured (SOC_SMTP_HOST / SOC_EMAIL_TO unset) -- skipping.")
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = EMAIL_FROM
    msg["To"] = ", ".join(EMAIL_TO)
    msg.set_content(body)

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as server:
            if SMTP_USE_TLS:
                server.starttls()
            if SMTP_USER:
                server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(msg)
        print(f"[+] Email alert sent to {', '.join(EMAIL_TO)}")
        return True
    except Exception as exc:  # noqa: BLE001 - surface any SMTP failure, keep pipeline alive
        print(f"[!] Failed to send email alert: {exc}")
        return False


def notify_critical(alerts) -> bool:
    """Send a notification for a batch of Critical alerts."""
    critical = [a for a in alerts if a.get("severity") == "Critical"]
    if not critical:
        return False
    hosts = ", ".join(sorted({a.get("host") or "?" for a in critical}))
    subject = f"[SOC] {len(critical)} CRITICAL alert(s) on {hosts}"
    return send_email(subject, _build_body(critical))
