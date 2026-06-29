# SentinelAI — SOC Analyst Tool

> Guidance file for Claude Code (and human contributors). Read this before making
> changes so new work matches the existing architecture and conventions.

---

## 1. What this is

**SentinelAI** is a lightweight, self-contained Security Operations Center (SOC)
analyst toolkit written in Python. It takes raw security logs, finds threats,
enriches indicators with live threat intelligence, surfaces alerts in a web
dashboard, emails the SOC team about critical incidents, and can watch a folder
to do all of this automatically in real time.

### Why it was built

Small teams and labs rarely have a full SIEM. SentinelAI provides the core SOC
workflow — **ingest → detect → enrich → alert → report** — in a single,
dependency-light codebase that runs locally with SQLite, no server
infrastructure required. It is designed to be easy to read, extend, and run
offline (every external integration degrades gracefully when unconfigured).

### Pipeline at a glance

```
log files ──▶ ingestion ──▶ detection ──▶ enrichment ──▶ storage (SQLite)
 (JSON)       normalize      rules         VirusTotal          │
                                                               ├──▶ dashboard (Flask, login-protected)
                                                               ├──▶ email alert (Critical only)
                                                               └──▶ report export (JSON / CSV)

real-time:  monitor/ watches a folder and runs the whole pipeline on each new file
```

---

## 2. Folder structure

Each stage lives in its own package with a thin `__init__.py` that re-exports the
public functions. Detection, enrichment, storage, and notification are shared by
both the CLI and the real-time watcher via `core/pipeline.py`.

```
soc-analyst-tool/
├── CLAUDE.md                  # This file
├── README.md                  # User-facing quickstart & usage
├── requirements.txt           # Runtime deps: Flask, requests (aiosmtpd is dev-only)
├── config.py                  # ALL configuration & env-var wiring (single source of truth)
├── main.py                    # CLI entry point: init/ingest/detect/run/monitor/export/serve
│
├── core/                      # Shared infrastructure
│   ├── database.py            # SQLite schema + all DB reads/writes (events, alerts tables)
│   └── pipeline.py            # run_pipeline() / detect_and_store() — the shared code path
│
├── ingestion/
│   └── parser.py              # Parse Windows Event Logs & Linux Syslog (JSON) -> normalized events
│
├── detection/
│   └── rules.py               # Detection rules + IOC extraction (IP/domain/hash regex)
│
├── enrichment/
│   └── virustotal.py          # VirusTotal v3 client, caching, verdict summarization
│
├── notifications/
│   └── email_alert.py         # SMTP email notifications for Critical alerts
│
├── monitor/
│   └── watcher.py             # Polls a folder for new .json logs, auto-runs the pipeline
│
├── dashboard/
│   ├── app.py                 # Flask app: login, dashboard, JSON API, export routes
│   └── templates/
│       ├── login.html         # Login page (session auth)
│       └── dashboard.html     # Alert dashboard UI (dark theme, severity cards, filters)
│
├── reports/
│   ├── export.py              # Build JSON/CSV incident reports from stored alerts
│   ├── incident_report.json   # Last exported report (generated artifact)
│   └── incident_report.csv    # Last exported report (generated artifact)
│
├── sample_logs/               # Demo logs that exercise every rule
│   ├── windows_events.json    # Windows Security events (4625/4624/4672/4732/4688)
│   ├── linux_syslog.json      # Linux sshd/sudo/cron syslog records
│   ├── bruteforce_win_ws07.json       # 10 failed logins -> Critical brute force
│   └── attack_scenario_web-prod-02.json # Multi-stage kill chain (brute force -> exfil)
│
├── watch_dir/                 # DEFAULT folder watched by `monitor` (drop logs here)
│   └── incoming_*.json        # Demo files dropped during live-monitor testing
│
├── smtp_sink.py               # DEV-ONLY local SMTP capture server (NOT part of the product)
├── captured_emails.txt        # DEV-ONLY output of smtp_sink.py
└── soc.db                     # SQLite database (generated at runtime; safe to delete)
```

### File responsibilities (detail)

| File | Responsibility |
|------|----------------|
| `config.py` | Every tunable value and env-var lookup. **Add new config here**, never hardcode in modules. Exposes `*_ENABLED` flags so features no-op when unconfigured. |
| `core/database.py` | Connection helper (`get_conn`), schema (`events`, `alerts`), and all queries (`insert_event`, `insert_alert`, `fetch_alerts`, `alert_stats`, etc.). |
| `core/pipeline.py` | `run_pipeline(paths)` (ingest+detect) and `detect_and_store(events)` (detect+enrich+store+email). The ONLY place the stages are chained. |
| `ingestion/parser.py` | Source detection (win/linux), timestamp normalization to ISO-8601 UTC, field mapping to the common event schema. |
| `detection/rules.py` | Three rules + `extract_iocs()`. Each rule is a pure function `events -> [alert dict]`. `RULES` list drives `run_detections()`. |
| `enrichment/virustotal.py` | `VirusTotalClient` with per-process cache; `enrich_alert()` attaches verdicts and escalates malicious IOCs to Critical. |
| `notifications/email_alert.py` | `notify_critical(alerts)` builds and sends the SMTP email; `send_email()` is the low-level sender. |
| `monitor/watcher.py` | `watch()` polling loop with file-stability check; calls `run_pipeline([path])` per new file. |
| `dashboard/app.py` | `create_app()` factory, `login_required` decorator, routes. |
| `reports/export.py` | `build_report()`, `export_json()`, `export_csv()`, `write_report()`. |
| `main.py` | Arg parsing and the `cmd_*` handlers; user-facing console output. |

---

## 3. How to run it

Install dependencies first:

```powershell
pip install -r requirements.txt
```

### Commands (via `main.py`)

| Command | What it does |
|---------|--------------|
| `python main.py init` | Create the SQLite database/schema. |
| `python main.py ingest <file...>` | Parse & store events from one or more JSON log files. |
| `python main.py detect` | Run detection + enrichment on all stored events; store/email alerts. |
| `python main.py run [file...]` | Full pipeline (ingest → detect → enrich → store → email). No files = bundled sample logs. |
| `python main.py monitor [folder]` | **Watch** a folder (default `watch_dir/`) and auto-run the pipeline on each new `.json` file. |
| `python main.py export <json\|csv> [path]` | Write an incident report. |
| `python main.py serve` | Launch the **login-protected** Flask dashboard at http://127.0.0.1:5000. |

### Typical workflows

```powershell
# One-shot analysis of the bundled demo logs
python main.py run

# View results in the browser (login: admin / soc123 by default)
python main.py serve

# Live monitoring — leave running, then drop log files into watch_dir/
python main.py monitor

# Export an incident report
python main.py export csv reports\incident.csv
```

> Note: `run`/`monitor` run detection only on the **newly ingested** events, so
> repeated runs don't re-raise old alerts. `detect` runs over everything stored.
> Delete `soc.db` to start from a clean slate.

---

## 4. Environment variables

All are optional — the tool runs offline with sensible defaults. Set them to
enable live integrations. Defined and documented in `config.py`.

### Detection thresholds
| Variable | Default | Purpose |
|----------|---------|---------|
| `SOC_DB_PATH` | `./soc.db` | SQLite database file path. |
| `SOC_FAILED_LOGIN_THRESHOLD` | `5` | Failed logins within the window that raise a brute-force alert. |
| `SOC_FAILED_LOGIN_WINDOW` | `60` | Sliding window (seconds) for the brute-force rule. |

### VirusTotal enrichment
| Variable | Default | Purpose |
|----------|---------|---------|
| `VT_API_KEY` | _(unset)_ | VirusTotal v3 API key. When set, `VT_ENABLED` flips on and IOCs are looked up live. |
| `VT_TIMEOUT` | `15` | Per-request timeout (seconds). |

### Dashboard authentication
| Variable | Default | Purpose |
|----------|---------|---------|
| `SOC_USER` | `admin` | Dashboard login username. |
| `SOC_PASSWORD` | `soc123` | Dashboard login password. |
| `SOC_SECRET_KEY` | `dev-soc-secret-change-me` | Flask session signing key. **Change in production.** |

### Email alerts (Critical severity)
| Variable | Default | Purpose |
|----------|---------|---------|
| `SOC_SMTP_HOST` | _(unset)_ | SMTP server. When set with a recipient, `EMAIL_ENABLED` flips on. |
| `SOC_SMTP_PORT` | `587` | SMTP port. |
| `SOC_SMTP_TLS` | `true` | Use STARTTLS. |
| `SOC_SMTP_USER` | _(unset)_ | SMTP username (login skipped if empty). |
| `SOC_SMTP_PASSWORD` | _(unset)_ | SMTP password / **Gmail App Password** (16 chars, no spaces). |
| `SOC_EMAIL_FROM` | = `SOC_SMTP_USER` | From address. |
| `SOC_EMAIL_TO` | _(unset)_ | Comma-separated recipient list. Required to enable email. |

### Real-time monitoring
| Variable | Default | Purpose |
|----------|---------|---------|
| `SOC_WATCH_DIR` | `./watch_dir` | Folder watched by `monitor`. |
| `SOC_WATCH_INTERVAL` | `5` | Poll interval (seconds). |

> **Secrets handling:** never paste keys/passwords into source or logs. On
> Windows, persist them with `setx VAR "value"` (user scope) so new processes
> read them from the registry. Gmail requires an **App Password** with 2-Step
> Verification enabled — a normal password will fail SMTP auth.

---

## 5. Features

### Detection rules (`detection/rules.py`)
1. **`brute_force_login`** — ≥ `THRESHOLD` failed logins for the same
   host/account/source-IP within a sliding `WINDOW`. Reports the **peak** count
   in the window; escalates to **Critical** when ≥ 2× threshold, else **High**.
2. **`privilege_escalation`** — Windows priv events (4672/4673/4728/4732/4756) or
   Linux `sudo`/`su`. **Critical** when escalating to root, else **High**.
3. **`suspicious_process`** — living-off-the-land binaries (powershell, certutil,
   mshta, rundll32, nc, …) or obfuscated command lines (`-enc`, `IEX`, `/dev/tcp`,
   base64, `curl|bash`). Severity scales with the number of indicators
   (**Medium → High → Critical**).

**IOC extraction** pulls public IPs (private/loopback filtered), domains, and
MD5/SHA1/SHA256 hashes from each event for enrichment.

### Enrichment (`enrichment/virustotal.py`)
Queries VirusTotal v3 for each IOC, summarizes `last_analysis_stats` into a
verdict (`clean` / `suspicious` / `malicious`), caches per process to respect the
rate limit, and **auto-escalates** any alert with a malicious IOC to **Critical**.
No key → results marked `skipped`, pipeline continues.

### Dashboard (`dashboard/`)
Login-protected Flask UI: severity summary cards, color-coded severity pills,
host/severity filters, IOC chips colored by VT verdict, and JSON/CSV export
buttons. Routes: `/login`, `/logout`, `/` , `/api/alerts`, `/api/stats`,
`/export/<fmt>` (all data routes require auth).

### Email alerts (`notifications/email_alert.py`)
On every detection run, Critical alerts are batched into a single SMTP email with
host, IOCs, and VT verdict. Sends only when SMTP + a recipient are configured;
failures are logged but never crash the pipeline.

### Real-time monitoring (`monitor/watcher.py`)
Dependency-free polling watcher. Ignores pre-existing files at startup, processes
only newly added `.json` files, and waits for file size to stabilize before
parsing (avoids reading half-written files). Each new file runs the full pipeline,
including email.

### Reporting (`reports/export.py`)
Builds a report (summary stats + filtered alert list) and serializes to JSON or
flattened CSV, both for CLI export and the dashboard download endpoints.

---

## 6. Coding standards

Follow the existing style when modifying or extending the code:

- **Configuration lives in `config.py`.** Add new settings there with an
  `os.environ.get(...)` default. Never hardcode secrets, paths, or thresholds in
  feature modules.
- **Graceful degradation.** Every external integration must no-op (with an
  informative `[i]` message) when unconfigured. Use a `*_ENABLED` boolean flag in
  `config.py`, mirroring `VT_ENABLED` / `EMAIL_ENABLED`.
- **One shared pipeline.** Anything that ingests/detects/enriches/stores must go
  through `core/pipeline.py`, so the CLI and the watcher stay identical. Don't
  duplicate the chain.
- **Packages stay thin.** Each stage is a package; `__init__.py` only re-exports
  the public API. Keep implementation in the named module (`parser.py`,
  `rules.py`, etc.).
- **Detection rules are pure functions:** `events -> list[alert dict]`. Register
  new rules by appending to the `RULES` list. Keep the alert dict shape
  consistent (`timestamp, rule, severity, host, source_ip, description, iocs`).
- **Severity vocabulary is fixed:** `Low | Medium | High | Critical` (see
  `SEVERITY_ORDER` in `core/database.py`). Don't introduce new levels.
- **Timestamps are ISO-8601 UTC** everywhere. Normalize on ingestion, never store
  local-time strings.
- **All DB access goes through `core/database.py`.** Don't open `sqlite3`
  connections elsewhere; add a query function instead.
- **Standard library first.** Runtime deps are only Flask + requests. Justify any
  new dependency; prefer stdlib (the watcher uses polling, not `watchdog`, for
  this reason). `aiosmtpd` is dev/test-only.
- **Comments explain *why*, not *what*.** Match the existing concise,
  module-docstring + targeted-inline-comment style.
- **Fail safe, not loud.** Integration errors (SMTP, HTTP) are caught and logged;
  they must not abort a detection run.
- **No secrets in logs or commits.** Print presence/length, never values.

---

## 7. Future features

Candidate enhancements, roughly by value:

- **More detections:** lateral movement, impossible-travel logins, data-exfil
  volume thresholds, new-service/scheduled-task persistence, MITRE ATT&CK tagging
  of each rule.
- **Additional log sources:** raw Windows EVTX, syslog over UDP/TCP, cloud logs
  (AWS CloudTrail, Azure AD, GCP), Sysmon, JSON-over-HTTP ingest endpoint.
- **More enrichment providers:** AbuseIPDB, GreyNoise, AlienVault OTX, Shodan;
  GeoIP tagging; a pluggable enrichment interface with on-disk caching + TTL.
- **Alert lifecycle:** acknowledge/assign/close from the dashboard (the `status`
  column already exists), notes, and an audit trail.
- **Notification channels:** Slack/Teams/PagerDuty webhooks alongside email;
  severity-based routing and rate-limiting/deduplication of repeat alerts.
- **Detection correlation:** group related alerts into incidents (e.g. the
  brute-force → privesc → exfil chain) instead of independent rows.
- **Hardening for production:** hashed credentials + real user store, CSRF
  protection, rate-limited login, HTTPS, move off SQLite to Postgres for
  concurrency, structured logging.
- **Packaging & ops:** Dockerfile + compose, a real CLI (argparse/click) with
  `--help`, unit tests (pytest) for parser/rules/export, CI.
- **Watcher upgrade:** optional event-driven backend (`watchdog`) and support for
  rotating/streaming log files, not just whole-file drops.

---

*Keep this file current: when you add a module, env var, command, or feature,
update the relevant section above.*
