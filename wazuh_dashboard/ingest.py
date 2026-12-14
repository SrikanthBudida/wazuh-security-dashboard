"""Ingest Wazuh alerts (alerts.json — one JSON object per line) with duplicate detection.

Duplicate detection
-------------------
Each alert gets a *fingerprint* built from the fields that make two alerts "the same
problem": agent + rule id + the most specific subject available (CVE id, file path,
source IP or user). Alerts with the same fingerprint inside a rolling window
(default 60 min) are folded into one ``alert_group`` and its ``occurrences`` count
is incremented, so analysts triage one row instead of hundreds.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, TextIO

from .db import transaction

log = logging.getLogger(__name__)

SEVERITY_BY_LEVEL = [(15, "critical"), (12, "high"), (7, "medium"), (0, "low")]


def level_to_severity(level: int) -> str:
    for threshold, name in SEVERITY_BY_LEVEL:
        if level >= threshold:
            return name
    return "low"


@dataclass
class ParsedAlert:
    wazuh_id: str | None
    ts: datetime
    rule_id: str
    rule_level: int
    rule_desc: str
    rule_groups: list[str]
    agent_id: str
    agent_name: str
    agent_ip: str | None
    cve: str | None
    cve_severity: str | None
    package: str | None
    subject: str

    @property
    def fingerprint(self) -> str:
        raw = f"{self.agent_id}|{self.agent_name}|{self.rule_id}|{self.subject}"
        return hashlib.sha256(raw.encode()).hexdigest()[:24]


def _parse_ts(value: str) -> datetime:
    # Wazuh uses e.g. 2026-12-01T10:15:32.123+0000
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(value, fmt).astimezone(timezone.utc)
        except ValueError:
            continue
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def parse_alert(obj: dict[str, Any]) -> ParsedAlert:
    """Convert a raw Wazuh alert dict into a ParsedAlert. Raises ValueError if unusable."""
    try:
        rule = obj["rule"]
        agent = obj["agent"]
        ts = _parse_ts(obj["timestamp"])
    except (KeyError, TypeError) as exc:
        raise ValueError(f"missing required field: {exc}") from exc

    data = obj.get("data") or {}
    vuln = data.get("vulnerability") or {}
    pkg = vuln.get("package") or {}
    syscheck = obj.get("syscheck") or {}

    cve = vuln.get("cve")
    subject = (
        cve
        or syscheck.get("path")
        or data.get("srcip")
        or data.get("dstuser")
        or data.get("srcuser")
        or obj.get("location", "")
    )

    return ParsedAlert(
        wazuh_id=obj.get("id"),
        ts=ts,
        rule_id=str(rule["id"]),
        rule_level=int(rule.get("level", 0)),
        rule_desc=str(rule.get("description", "")),
        rule_groups=list(rule.get("groups", [])),
        agent_id=str(agent.get("id", "000")),
        agent_name=str(agent.get("name", "unknown")),
        agent_ip=agent.get("ip"),
        cve=cve,
        cve_severity=(vuln.get("severity") or "").lower() or None,
        package=f"{pkg.get('name')} {pkg.get('version', '')}".strip() if pkg.get("name") else None,
        subject=str(subject),
    )


@dataclass
class IngestResult:
    read: int = 0
    inserted: int = 0
    duplicates_folded: int = 0
    already_ingested: int = 0
    invalid: int = 0
    new_incidents: int = 0

    def as_dict(self) -> dict[str, int]:
        return self.__dict__.copy()


def iter_json_lines(fh: TextIO) -> Iterable[tuple[int, dict[str, Any] | None]]:
    for lineno, line in enumerate(fh, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            yield lineno, json.loads(line)
        except json.JSONDecodeError:
            log.warning("line %d: invalid JSON, skipped", lineno)
            yield lineno, None


def ingest_alerts(
    conn: sqlite3.Connection,
    alerts: Iterable[dict[str, Any] | None],
    dedup_window: timedelta = timedelta(minutes=60),
    incident_min_level: int = 12,
) -> IngestResult:
    result = IngestResult()
    with transaction(conn):
        for raw in alerts:
            result.read += 1
            if raw is None:
                result.invalid += 1
                continue
            try:
                a = parse_alert(raw)
            except ValueError as exc:
                log.warning("alert skipped: %s", exc)
                result.invalid += 1
                continue

            if a.wazuh_id and conn.execute("SELECT 1 FROM alerts WHERE wazuh_id = ?", (a.wazuh_id,)).fetchone():
                result.already_ingested += 1
                continue

            ts_iso = a.ts.isoformat()
            window_start = (a.ts - dedup_window).isoformat()
            group = conn.execute(
                "SELECT id FROM alert_groups WHERE fingerprint = ? AND last_seen >= ? ORDER BY last_seen DESC LIMIT 1",
                (a.fingerprint, window_start),
            ).fetchone()

            if group:
                group_id = group["id"]
                conn.execute(
                    "UPDATE alert_groups SET occurrences = occurrences + 1, "
                    "last_seen = MAX(last_seen, ?), first_seen = MIN(first_seen, ?) WHERE id = ?",
                    (ts_iso, ts_iso, group_id),
                )
                result.duplicates_folded += 1
            else:
                cur = conn.execute(
                    "INSERT INTO alert_groups (fingerprint, rule_id, rule_level, rule_desc, agent_name, cve, first_seen, last_seen) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (a.fingerprint, a.rule_id, a.rule_level, a.rule_desc, a.agent_name, a.cve, ts_iso, ts_iso),
                )
                group_id = cur.lastrowid
                if a.rule_level >= incident_min_level:
                    conn.execute(
                        "INSERT INTO incidents (group_id, title, severity, created_at) VALUES (?, ?, ?, ?)",
                        (group_id, f"{a.rule_desc} on {a.agent_name}", level_to_severity(a.rule_level), ts_iso),
                    )
                    result.new_incidents += 1

            conn.execute(
                "INSERT INTO alerts (wazuh_id, ts, rule_id, rule_level, rule_desc, rule_groups, agent_id, agent_name, "
                "agent_ip, cve, cve_severity, package, fingerprint, group_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    a.wazuh_id, ts_iso, a.rule_id, a.rule_level, a.rule_desc, ",".join(a.rule_groups),
                    a.agent_id, a.agent_name, a.agent_ip, a.cve, a.cve_severity, a.package, a.fingerprint, group_id,
                ),
            )
            result.inserted += 1

            if a.cve:
                conn.execute(
                    "INSERT INTO cves (cve, agent_name, severity, package, first_seen, last_seen) VALUES (?,?,?,?,?,?) "
                    "ON CONFLICT(cve, agent_name) DO UPDATE SET last_seen = MAX(last_seen, excluded.last_seen), "
                    "severity = COALESCE(excluded.severity, severity)",
                    (a.cve, a.agent_name, a.cve_severity, a.package, ts_iso, ts_iso),
                )

    log.info("ingest complete: %s", result.as_dict())
    return result
