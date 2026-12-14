"""Markdown security incident report generator."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from . import analytics


def incident_report(conn: sqlite3.Connection) -> str:
    s = analytics.summary(conn)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Security Operations Report",
        "",
        f"_Generated {now}_",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Alerts ingested | {s['total_alerts']} |",
        f"| Unique alerts after de-duplication | {s['unique_alerts']} |",
        f"| Duplicates suppressed | {s['duplicates_suppressed']} ({s['dedup_ratio']:.0%}) |",
        f"| Devices reporting | {s['devices']} |",
        f"| Open CVEs | {s['open_cves']} |",
        f"| Open incidents | {s['open_incidents']} |",
        "",
        "## Incidents",
        "",
    ]
    incs = analytics.incidents(conn)
    if not incs:
        lines.append("No incidents.")
    else:
        lines += ["| # | Severity | Status | Device | Title | Occurrences | Last seen |", "|---|---|---|---|---|---|---|"]
        for i in incs:
            lines.append(
                f"| {i['id']} | {i['severity']} | {i['status']} | {i['device']} | {i['title']} | {i['occurrences']} | {i['last_seen'][:16]} |"
            )

    lines += ["", "## Most affected devices", "", "| Device | Alerts | Unique | High/critical | CVEs |", "|---|---|---|---|---|"]
    for d in analytics.alerts_by_device(conn, limit=10):
        lines.append(f"| {d['device']} | {d['alerts']} | {d['unique_alerts']} | {d['high_alerts']} | {d['cves']} |")

    lines += ["", "## Open vulnerabilities", "", "| CVE | Severity | Package | Affected devices |", "|---|---|---|---|"]
    for c in analytics.cves(conn, status="open")[:25]:
        lines.append(f"| {c['cve']} | {c['severity'] or '-'} | {c['package'] or '-'} | {c['affected_devices']} |")

    lines.append("")
    return "\n".join(lines)
