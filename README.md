# 🛡️ Wazuh Security Operations Dashboard

[![CI](https://github.com/SrikanthBudida/wazuh-security-dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/SrikanthBudida/wazuh-security-dashboard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)

A self-hosted SOC triage dashboard for **Wazuh** alerts. It ingests `alerts.json` and **collapses duplicate alerts**, **aggregates alerts per device**, **tracks CVEs** across the fleet and **promotes high-severity alerts to incidents**. You get one screen and a Markdown incident report instead of thousands of raw log lines.

> Built from the day-to-day work of deploying Wazuh agents and investigating vulnerability alerts.
> **All data in this repository is fictional demo data.**

![Dashboard (dark)](docs/screenshots/dashboard-dark.png)

<details><summary>Light theme</summary>

![Dashboard (light)](docs/screenshots/dashboard-light.png)
</details>

## ✨ Features

| Feature | What it does |
|---|---|
| **Duplicate detection** | Each alert gets a fingerprint (`device + rule + subject`, where subject is the CVE, file path, source IP or user). Repeats inside a rolling window (default 60 min) fold into one group with an occurrence count. |
| **Device aggregation** | Alerts, unique alerts, high/critical count, CVEs and worst severity per device, ranked by risk. |
| **CVE tracking** | Every CVE seen with its affected devices and package; mark CVEs *open / mitigated / accepted*. |
| **Incidents** | Alerts at rule level ≥ 12 (configurable) automatically open an incident. Triage it as *open → investigating → resolved*. |
| **Reporting** | `GET /api/report` or `wazuh-dash report` produces a Markdown incident report. |
| **Idempotent ingest** | Re-ingesting the same file never double-counts, because alerts are keyed on Wazuh's own alert `id`. |
| **REST API** | Everything on the dashboard is available as JSON. OpenAPI docs at `/docs`. |

## 🏗️ Architecture

```mermaid
flowchart LR
    subgraph Wazuh
        M[Wazuh manager<br/>alerts.json]
    end
    M -- "upload / CLI ingest" --> I[Ingest & fingerprint<br/>ingest.py]
    I --> D[(SQLite<br/>alerts · alert_groups<br/>cves · incidents)]
    D --> A[Analytics<br/>analytics.py]
    A --> API[FastAPI REST API]
    A --> R[Markdown report]
    API --> UI[Dashboard<br/>HTML + Chart.js]
```

More detail is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## 🚀 Quick start

```bash
git clone https://github.com/SrikanthBudida/wazuh-security-dashboard.git
cd wazuh-security-dashboard
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m wazuh_dashboard.cli ingest sample_data/alerts.json   # load 1,500 demo alerts
python -m wazuh_dashboard.cli serve                            # http://127.0.0.1:8000
```

### Docker

```bash
docker compose up --build -d      # demo alerts are loaded on start
# open http://localhost:8000
```

For real use, set `LOAD_DEMO_DATA=false` in `.env`.

## 🔌 Using it with a real Wazuh manager

Wazuh writes alerts to `/var/ossec/logs/alerts/alerts.json` (one JSON object per line). Any of these work:

```bash
# one-off
python -m wazuh_dashboard.cli ingest /var/ossec/logs/alerts/alerts.json

# scheduled (cron, every 15 minutes) — ingest is idempotent, so re-reading the file is safe
*/15 * * * * cd /opt/wazuh-security-dashboard && .venv/bin/python -m wazuh_dashboard.cli ingest /var/ossec/logs/alerts/alerts.json

# or upload from the dashboard ("Ingest alerts" button) / API
curl -F "file=@alerts.json" http://localhost:8000/api/ingest
```

## ⚙️ Configuration

Copy `.env.example` to `.env`. No secrets are required.

| Variable | Default | Purpose |
|---|---|---|
| `WAZUH_DASH_DB` | `data/wazuh_dashboard.db` | SQLite path |
| `WAZUH_DASH_DEDUP_WINDOW_MIN` | `60` | Duplicate-folding window in minutes |
| `WAZUH_DASH_INCIDENT_LEVEL` | `12` | Rule level that opens an incident |
| `WAZUH_DASH_LOG_LEVEL` | `INFO` | Logging level |

## 📡 API

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/ingest` | Upload an `alerts.json` file |
| `GET` | `/api/summary` | KPI totals |
| `GET` | `/api/devices` | Per-device aggregation |
| `GET` | `/api/groups?min_occurrences=2` | Duplicate alert groups |
| `GET` | `/api/cves?status=open` | CVE tracker |
| `PATCH` | `/api/cves/{cve}` | Set CVE status |
| `GET` | `/api/incidents` | Incidents |
| `PATCH` | `/api/incidents/{id}` | Update incident status / notes |
| `GET` | `/api/timeline` | Alerts per hour |
| `GET` | `/api/report` | Markdown incident report |

## 🧪 Testing

```bash
pip install -r requirements-dev.txt
pytest -v
```

There are 17 tests. They cover parsing, duplicate folding inside and outside the window, per-device separation, idempotent re-ingest, invalid input, incident creation, CVE status changes and the API end to end. CI runs them on every push.

Generate a fresh demo dataset with `python sample_data/generate_alerts.py --count 5000`.

## 📁 Project structure

```text
wazuh-security-dashboard/
├── wazuh_dashboard/
│   ├── api.py            # FastAPI app + routes
│   ├── analytics.py      # read-side queries
│   ├── cli.py            # ingest | report | serve
│   ├── config.py         # env-based settings + logging
│   ├── db.py             # schema & connection
│   ├── ingest.py         # parsing, fingerprinting, dedup, incidents
│   ├── reports.py        # Markdown report
│   └── static/           # dashboard (HTML, CSS, vendored Chart.js)
├── sample_data/          # demo alert generator + alerts.json
├── tests/
├── docs/                 # architecture + screenshots
├── Dockerfile · docker-compose.yml
└── .github/workflows/ci.yml
```

## 🔐 Security notes

- Upload size is capped at 50 MB, and malformed lines are counted and skipped rather than crashing the import.
- All SQL is parameterised. All values rendered in the dashboard are HTML-escaped.
- There is no authentication: run it on a management network or behind a reverse proxy with SSO.
- The container runs as a non-root user.

## 📄 License

[MIT](LICENSE) © Srikanth Budida
