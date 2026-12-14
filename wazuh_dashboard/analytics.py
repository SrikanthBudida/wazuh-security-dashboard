"""Read-side queries powering the dashboard and reports."""

from __future__ import annotations

import sqlite3
from typing import Any

SEVERITY_ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"


def _rows(cur: sqlite3.Cursor) -> list[dict[str, Any]]:
    return [dict(r) for r in cur.fetchall()]


def summary(conn: sqlite3.Connection) -> dict[str, Any]:
    total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    groups = conn.execute("SELECT COUNT(*) FROM alert_groups").fetchone()[0]
    return {
        "total_alerts": total,
        "unique_alerts": groups,
        "duplicates_suppressed": total - groups,
        "dedup_ratio": round((total - groups) / total, 3) if total else 0.0,
        "devices": conn.execute("SELECT COUNT(DISTINCT agent_name) FROM alerts").fetchone()[0],
        "open_cves": conn.execute("SELECT COUNT(DISTINCT cve) FROM cves WHERE status = 'open'").fetchone()[0],
        "open_incidents": conn.execute("SELECT COUNT(*) FROM incidents WHERE status != 'resolved'").fetchone()[0],
        "high_or_critical": conn.execute("SELECT COUNT(*) FROM alerts WHERE rule_level >= 12").fetchone()[0],
    }


def alerts_by_device(conn: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    return _rows(
        conn.execute(
            """
            SELECT agent_name AS device,
                   COUNT(*) AS alerts,
                   COUNT(DISTINCT group_id) AS unique_alerts,
                   MAX(rule_level) AS max_level,
                   SUM(CASE WHEN rule_level >= 12 THEN 1 ELSE 0 END) AS high_alerts,
                   COUNT(DISTINCT cve) AS cves,
                   MAX(ts) AS last_alert
            FROM alerts GROUP BY agent_name
            ORDER BY high_alerts DESC, max_level DESC, alerts DESC LIMIT ?
            """,
            (limit,),
        )
    )


def top_rules(conn: sqlite3.Connection, limit: int = 10) -> list[dict[str, Any]]:
    return _rows(
        conn.execute(
            "SELECT rule_id, rule_desc, MAX(rule_level) AS level, COUNT(*) AS alerts, COUNT(DISTINCT agent_name) AS devices "
            "FROM alerts GROUP BY rule_id ORDER BY alerts DESC LIMIT ?",
            (limit,),
        )
    )


def alert_groups(conn: sqlite3.Connection, min_occurrences: int = 1, limit: int = 100) -> list[dict[str, Any]]:
    return _rows(
        conn.execute(
            "SELECT * FROM alert_groups WHERE occurrences >= ? ORDER BY occurrences DESC, rule_level DESC LIMIT ?",
            (min_occurrences, limit),
        )
    )


def timeline(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    return _rows(
        conn.execute(
            "SELECT substr(ts, 1, 13) || ':00' AS hour, COUNT(*) AS alerts, "
            "SUM(CASE WHEN rule_level >= 12 THEN 1 ELSE 0 END) AS high "
            "FROM alerts GROUP BY hour ORDER BY hour"
        )
    )


def cves(conn: sqlite3.Connection, status: str | None = None) -> list[dict[str, Any]]:
    sql = f"""
        SELECT cve, severity, MIN(package) AS package, COUNT(*) AS affected_devices,
               GROUP_CONCAT(agent_name, ', ') AS devices, MIN(first_seen) AS first_seen,
               MAX(last_seen) AS last_seen, MIN(status) AS status
        FROM cves {"WHERE status = ?" if status else ""}
        GROUP BY cve ORDER BY {SEVERITY_ORDER}, affected_devices DESC
    """
    return _rows(conn.execute(sql, (status,) if status else ()))


def set_cve_status(conn: sqlite3.Connection, cve: str, status: str) -> int:
    if status not in {"open", "mitigated", "accepted"}:
        raise ValueError("status must be open, mitigated or accepted")
    cur = conn.execute("UPDATE cves SET status = ? WHERE cve = ?", (status, cve))
    conn.commit()
    return cur.rowcount


def incidents(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    return _rows(
        conn.execute(
            f"""
            SELECT i.id, i.title, i.severity, i.status, i.created_at, i.notes,
                   g.agent_name AS device, g.rule_id, g.occurrences, g.last_seen, g.cve
            FROM incidents i JOIN alert_groups g ON g.id = i.group_id
            ORDER BY CASE i.status WHEN 'resolved' THEN 1 ELSE 0 END, {SEVERITY_ORDER.replace('severity', 'i.severity')}, i.created_at DESC
            """
        )
    )


def update_incident(conn: sqlite3.Connection, incident_id: int, status: str | None, notes: str | None) -> bool:
    if status and status not in {"open", "investigating", "resolved"}:
        raise ValueError("status must be open, investigating or resolved")
    cur = conn.execute(
        "UPDATE incidents SET status = COALESCE(?, status), notes = COALESCE(?, notes) WHERE id = ?",
        (status, notes, incident_id),
    )
    conn.commit()
    return cur.rowcount == 1
