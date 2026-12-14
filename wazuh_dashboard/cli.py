"""Command-line interface.

    python -m wazuh_dashboard.cli ingest sample_data/alerts.json
    python -m wazuh_dashboard.cli report -o report.md
    python -m wazuh_dashboard.cli serve
"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

from .config import settings, setup_logging
from .db import connect
from .ingest import ingest_alerts, iter_json_lines
from .reports import incident_report


def main(argv: list[str] | None = None) -> int:
    setup_logging()
    p = argparse.ArgumentParser(prog="wazuh-dash", description="Wazuh Security Operations Dashboard")
    p.add_argument("--db", default=settings.db_path, help="SQLite database path")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("ingest", help="ingest a Wazuh alerts.json file (JSON lines)")
    pi.add_argument("file", type=Path)

    pr = sub.add_parser("report", help="write a Markdown incident report")
    pr.add_argument("-o", "--output", type=Path)

    ps = sub.add_parser("serve", help="run the web dashboard")
    ps.add_argument("--host", default="127.0.0.1")
    ps.add_argument("--port", type=int, default=8000)

    args = p.parse_args(argv)

    if args.cmd == "serve":
        import os

        import uvicorn

        os.environ["WAZUH_DASH_DB"] = args.db
        uvicorn.run("wazuh_dashboard.api:app", host=args.host, port=args.port)
        return 0

    conn = connect(args.db)
    if args.cmd == "ingest":
        if not args.file.exists():
            print(f"error: {args.file} not found", file=sys.stderr)
            return 1
        with args.file.open(encoding="utf-8") as fh:
            res = ingest_alerts(
                conn,
                (obj for _, obj in iter_json_lines(fh)),
                timedelta(minutes=settings.dedup_window_minutes),
                settings.incident_min_level,
            )
        print(
            f"read={res.read} inserted={res.inserted} duplicates_folded={res.duplicates_folded} "
            f"already_ingested={res.already_ingested} invalid={res.invalid} new_incidents={res.new_incidents}"
        )
    elif args.cmd == "report":
        md = incident_report(conn)
        if args.output:
            args.output.write_text(md, encoding="utf-8")
            print(f"report written to {args.output}")
        else:
            print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
