"""SQLite storage layer."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    wazuh_id      TEXT UNIQUE,              -- Wazuh's own alert id; makes re-ingest idempotent
    ts            TEXT NOT NULL,            -- ISO-8601 UTC
    rule_id       TEXT NOT NULL,
    rule_level    INTEGER NOT NULL,
    rule_desc     TEXT NOT NULL,
    rule_groups   TEXT NOT NULL DEFAULT '',
    agent_id      TEXT NOT NULL,
    agent_name    TEXT NOT NULL,
    agent_ip      TEXT,
    cve           TEXT,
    cve_severity  TEXT,
    package       TEXT,
    fingerprint   TEXT NOT NULL,
    group_id      INTEGER REFERENCES alert_groups(id)
);
CREATE INDEX IF NOT EXISTS ix_alerts_fp ON alerts(fingerprint, ts);
CREATE INDEX IF NOT EXISTS ix_alerts_agent ON alerts(agent_name);

CREATE TABLE IF NOT EXISTS alert_groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    rule_id     TEXT NOT NULL,
    rule_level  INTEGER NOT NULL,
    rule_desc   TEXT NOT NULL,
    agent_name  TEXT NOT NULL,
    cve         TEXT,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS ix_groups_fp ON alert_groups(fingerprint, last_seen);

CREATE TABLE IF NOT EXISTS cves (
    cve         TEXT NOT NULL,
    agent_name  TEXT NOT NULL,
    severity    TEXT,
    package     TEXT,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',   -- open | mitigated | accepted
    PRIMARY KEY (cve, agent_name)
);

CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id    INTEGER NOT NULL UNIQUE REFERENCES alert_groups(id),
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',   -- open | investigating | resolved
    created_at  TEXT NOT NULL,
    notes       TEXT NOT NULL DEFAULT ''
);
"""


def connect(db_path: str) -> sqlite3.Connection:
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
