# SOC Analyst Tool

A lightweight, self-contained Security Operations Center (SOC) toolkit in Python.
It ingests Windows Event Logs and Linux Syslog (JSON), runs threat-detection
rules, enriches indicators with VirusTotal, surfaces alerts in a Flask web
dashboard, and exports incident reports as JSON or CSV. Storage is SQLite.

## Features

| Stage | What it does |
|-------|--------------|
| **Ingestion** (`/ingestion`) | Parses Windows Event Logs & Linux Syslog from JSON (array or NDJSON) and normalizes them into a common event schema. |
| **Detection** (`/detection`) | Flags brute-force logins (>5 failures / 60s, sliding window), privilege escalation, and suspicious process execution. |
| **Enrichment** (`/enrichment`) | Looks up IPs, domains, and file hashes against the VirusTotal v3 API; bumps confirmed-malicious alerts to Critical. |
| **Dashboard** (`/dashboard`) | Login-protected Flask web UI with severity/host filters and severity cards. |
| **Reports** (`/reports`) | Exports alerts as JSON or CSV incident reports. |
| **Notifications** (`/notifications`) | Emails the SOC team whenever a Critical alert is detected. |
| **Monitor** (`/monitor`) | Watches a folder and auto-runs the pipeline when a new log file appears. |
| **Core** (`/core`) | Shared SQLite persistence layer + the common processing pipeline. |

## Project layout

```
soc-analyst-tool/
├── ingestion/      parser.py      -- log parsing & normalization
├── detection/      rules.py       -- detection rules + IOC extraction
├── enrichment/     virustotal.py  -- VirusTotal client
├── dashboard/      app.py + templates/dashboard.html
├── reports/        export.py      -- JSON / CSV export
├── core/           database.py    -- SQLite layer
├── sample_logs/    windows_events.json, linux_syslog.json
├── config.py       thresholds, suspicious indicators, VT settings
├── main.py         CLI entry point
└── requirements.txt
```

## Setup

```powershell
pip install -r requirements.txt
```

## Usage

```powershell
# Full pipeline on the bundled sample logs (ingest -> detect -> enrich -> store)
python main.py run

# Or point it at your own JSON logs
python main.py run path\to\logs.json

# Launch the dashboard at http://127.0.0.1:5000
python main.py serve

# Export an incident report
python main.py export json reports\incident.json
python main.py export csv  reports\incident.csv
```

Individual stages are also available: `init`, `ingest <file...>`, `detect`.

### Real-time monitoring

```powershell
# Watch the default folder (watch_dir/) and auto-run the pipeline on any new .json file
python main.py monitor

# ...or watch a custom folder
python main.py monitor C:\path\to\incoming_logs
```

Drop a JSON log file into the watched folder and the pipeline runs automatically
(ingest → detect → enrich → store → email). Pre-existing files are ignored; only
files added after the watcher starts are processed.

## Dashboard login

The dashboard requires a login. Default credentials (override via env vars):

| Setting | Env var | Default |
|---------|---------|---------|
| Username | `SOC_USER` | `admin` |
| Password | `SOC_PASSWORD` | `soc123` |
| Session key | `SOC_SECRET_KEY` | `dev-soc-secret-change-me` |

## Email alerts (Critical only)

When SMTP is configured, every Critical-severity alert triggers an email to the
SOC team. Without configuration the pipeline runs normally and email is skipped.

```powershell
$env:SOC_SMTP_HOST = "smtp.gmail.com"
$env:SOC_SMTP_PORT = "587"
$env:SOC_SMTP_USER = "you@gmail.com"
$env:SOC_SMTP_PASSWORD = "your_app_password"   # Gmail: use an App Password
$env:SOC_EMAIL_FROM = "you@gmail.com"
$env:SOC_EMAIL_TO = "soc-team@example.com,lead@example.com"
python main.py run
```

## VirusTotal enrichment

Set an API key to enable live IOC lookups (the pipeline runs fine offline
without one — enrichment is simply marked `skipped`):

```powershell
$env:VT_API_KEY = "your_api_key_here"
python main.py run
```

## Configuration

Tunable via environment variables (see `config.py`):

| Variable | Default | Purpose |
|----------|---------|---------|
| `SOC_FAILED_LOGIN_THRESHOLD` | 5 | Failed logins that trigger a brute-force alert |
| `SOC_FAILED_LOGIN_WINDOW` | 60 | Detection window in seconds |
| `SOC_DB_PATH` | `soc.db` | SQLite database path |
| `VT_API_KEY` | _(unset)_ | VirusTotal API key |

## Detection rules

1. **brute_force_login** — ≥5 failed logins for the same host/account or source
   IP within a 60-second sliding window → **High**.
2. **privilege_escalation** — Windows priv events (4672/4673/4728/4732/4756) or
   Linux `sudo`/`su` to root → **High**, **Critical** when escalating to root.
3. **suspicious_process** — known living-off-the-land binaries (powershell,
   certutil, mshta, nc, …) or obfuscated command lines (`-enc`, `IEX`,
   `/dev/tcp`, base64) → **Medium/High/Critical** by indicator count.

Any alert whose IOC is confirmed malicious by VirusTotal is escalated to **Critical**.

## Notes

- `python main.py run` *appends* to the database; delete `soc.db` to start fresh.
- The dashboard reads straight from SQLite, so refresh after re-running detection.
