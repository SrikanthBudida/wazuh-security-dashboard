# Architecture

## Components

```mermaid
flowchart TB
    subgraph Sources
        F[alerts.json<br/>JSON lines]
        U[Browser upload]
    end
    subgraph App["wazuh_dashboard (Python)"]
        CLI[cli.py]
        API[api.py · FastAPI]
        ING[ingest.py]
        ANA[analytics.py]
        REP[reports.py]
    end
    DB[(SQLite)]
    F --> CLI --> ING
    U --> API --> ING
    ING --> DB
    API --> ANA --> DB
    API --> REP --> ANA
    API --> UI[static/index.html]
```

## Ingest pipeline

```mermaid
sequenceDiagram
    participant S as Source
    participant I as ingest_alerts()
    participant DB as SQLite
    S->>I: raw alert (JSON)
    I->>I: parse_alert() → ParsedAlert (ValueError → counted as invalid)
    I->>DB: wazuh_id already stored?
    alt already ingested
        I-->>S: skip (idempotent)
    else new
        I->>DB: open group with same fingerprint, last_seen ≥ ts − window?
        alt group found
            I->>DB: occurrences += 1, extend first/last seen
        else no group
            I->>DB: INSERT alert_group
            opt rule.level ≥ incident level
                I->>DB: INSERT incident
            end
        end
        I->>DB: INSERT alert (linked to group)
        opt has CVE
            I->>DB: UPSERT cves (cve, device)
        end
    end
```

All rows from one file are written in a **single transaction**: a crash part-way leaves the database unchanged.

## Data model

```mermaid
erDiagram
    ALERT_GROUPS ||--o{ ALERTS : groups
    ALERT_GROUPS ||--o| INCIDENTS : escalates
    ALERTS }o--o| CVES : references
    ALERTS { text wazuh_id UK  text ts  text rule_id  int rule_level  text agent_name  text cve  text fingerprint }
    ALERT_GROUPS { text fingerprint  text first_seen  text last_seen  int occurrences }
    INCIDENTS { int group_id UK  text severity  text status  text notes }
    CVES { text cve PK  text agent_name PK  text severity  text status }
```

## Fingerprint

```
sha256(agent_id | agent_name | rule_id | subject)[:24]
subject = CVE id → syscheck file path → source IP → user → log location
```

Choosing the most specific subject available means that, for example, 40 failed logons from the same IP against the same device fold into one group. The same rule firing for a *different* IP stays separate.

## Severity mapping

| Wazuh rule level | Severity |
|---|---|
| 15+ | critical |
| 12–14 | high |
| 7–11 | medium |
| 0–6 | low |

## Design decisions

- **SQLite.** It has no external dependency, which suits a single analyst workstation or a small VM. The schema is plain SQL, so moving to PostgreSQL only means changing `db.py`.
- **No Azure or cloud dependency.** It runs anywhere Python or Docker runs, including next to the Wazuh manager.
- **Vendored Chart.js.** The dashboard works on isolated SOC networks with no CDN access.
- **Concurrency.** Requests are serialised around the shared SQLite connection with an async lock. That's simple, correct and plenty for a team dashboard.
