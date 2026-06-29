"""Central configuration for the SOC analyst tool.

Values can be overridden with environment variables so secrets (like the
VirusTotal API key) never have to live in source control.
"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# --- Database ---------------------------------------------------------------
DB_PATH = os.environ.get("SOC_DB_PATH", os.path.join(BASE_DIR, "soc.db"))

# --- Detection thresholds ---------------------------------------------------
# Number of failed logins from one (host, user/source) pair within the window
# that should raise a brute-force alert.
FAILED_LOGIN_THRESHOLD = int(os.environ.get("SOC_FAILED_LOGIN_THRESHOLD", "5"))
FAILED_LOGIN_WINDOW_SECONDS = int(os.environ.get("SOC_FAILED_LOGIN_WINDOW", "60"))

# Process names that are suspicious when spawned, especially by office apps or
# from temp/download directories.
SUSPICIOUS_PROCESSES = {
    "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "regsvr32.exe", "rundll32.exe", "certutil.exe", "bitsadmin.exe",
    "nc", "ncat", "netcat", "ncat.exe", "nc.exe", "bash", "sh", "python",
}
SUSPICIOUS_CMDLINE_TOKENS = {
    "-enc", "-encodedcommand", "downloadstring", "iex", "invoke-expression",
    "frombase64string", "-nop", "-noprofile", "bypass", "hidden",
    "/dev/tcp", "base64 -d", "curl", "wget", "chmod +x",
}

# --- VirusTotal -------------------------------------------------------------
VT_API_KEY = os.environ.get("VT_API_KEY", "")
VT_BASE_URL = "https://www.virustotal.com/api/v3"
VT_REQUEST_TIMEOUT = int(os.environ.get("VT_TIMEOUT", "15"))
# Skip enrichment when no key is configured (so the pipeline still runs).
VT_ENABLED = bool(VT_API_KEY)

# --- Dashboard authentication ----------------------------------------------
# Flask session signing key. Override in production via env var.
SECRET_KEY = os.environ.get("SOC_SECRET_KEY", "dev-soc-secret-change-me")
# Hardcoded credentials (fine for a lab; swap for a user store in production).
DASHBOARD_USERNAME = os.environ.get("SOC_USER", "admin")
DASHBOARD_PASSWORD = os.environ.get("SOC_PASSWORD", "soc123")

# --- Email alerting ---------------------------------------------------------
SMTP_HOST = os.environ.get("SOC_SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SOC_SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SOC_SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SOC_SMTP_PASSWORD", "")
SMTP_USE_TLS = os.environ.get("SOC_SMTP_TLS", "true").lower() == "true"
EMAIL_FROM = os.environ.get("SOC_EMAIL_FROM", SMTP_USER)
# Comma-separated list of recipients.
EMAIL_TO = [a.strip() for a in os.environ.get("SOC_EMAIL_TO", "").split(",") if a.strip()]
# Only send when an SMTP server and at least one recipient are configured.
EMAIL_ENABLED = bool(SMTP_HOST and EMAIL_TO)

# --- Real-time monitoring ---------------------------------------------------
# Folder watched for new .json log files; dropping a file here auto-runs the pipeline.
WATCH_DIR = os.environ.get("SOC_WATCH_DIR", os.path.join(BASE_DIR, "watch_dir"))
WATCH_INTERVAL = int(os.environ.get("SOC_WATCH_INTERVAL", "5"))
