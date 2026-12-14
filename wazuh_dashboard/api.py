"""FastAPI application: REST API + dashboard."""

from __future__ import annotations

import asyncio
import io
import logging
from datetime import timedelta
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__, analytics, reports
from .config import settings, setup_logging
from .db import connect
from .ingest import ingest_alerts, iter_json_lines

setup_logging()
log = logging.getLogger(__name__)
STATIC = Path(__file__).parent / "static"


class CveUpdate(BaseModel):
    status: str


class IncidentUpdate(BaseModel):
    status: str | None = None
    notes: str | None = None


def create_app(db_path: str | None = None) -> FastAPI:
    app = FastAPI(title="Wazuh Security Operations Dashboard", version=__version__)
    conn = connect(db_path or settings.db_path)
    app.state.conn = conn

    # One SQLite connection is shared by the worker threads that run sync endpoints.
    # Serialise requests so concurrent dashboard calls can't interleave cursor reads.
    db_lock = asyncio.Lock()

    @app.middleware("http")
    async def _serialise_db(request, call_next):
        async with db_lock:
            return await call_next(request)

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.get("/api/summary")
    def get_summary() -> dict:
        return analytics.summary(conn)

    @app.get("/api/devices")
    def get_devices(limit: int = 50) -> list[dict]:
        return analytics.alerts_by_device(conn, limit)

    @app.get("/api/rules")
    def get_rules(limit: int = 10) -> list[dict]:
        return analytics.top_rules(conn, limit)

    @app.get("/api/groups")
    def get_groups(min_occurrences: int = 2, limit: int = 100) -> list[dict]:
        """Duplicate alert groups — the same problem reported repeatedly."""
        return analytics.alert_groups(conn, min_occurrences, limit)

    @app.get("/api/timeline")
    def get_timeline() -> list[dict]:
        return analytics.timeline(conn)

    @app.get("/api/cves")
    def get_cves(status: str | None = None) -> list[dict]:
        return analytics.cves(conn, status)

    @app.patch("/api/cves/{cve}")
    def patch_cve(cve: str, body: CveUpdate) -> dict:
        try:
            n = analytics.set_cve_status(conn, cve, body.status)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        if not n:
            raise HTTPException(404, "CVE not found")
        return {"cve": cve, "status": body.status, "devices_updated": n}

    @app.get("/api/incidents")
    def get_incidents() -> list[dict]:
        return analytics.incidents(conn)

    @app.patch("/api/incidents/{incident_id}")
    def patch_incident(incident_id: int, body: IncidentUpdate) -> dict:
        try:
            ok = analytics.update_incident(conn, incident_id, body.status, body.notes)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        if not ok:
            raise HTTPException(404, "incident not found")
        return {"id": incident_id, "updated": True}

    @app.post("/api/ingest")
    async def upload(file: UploadFile = File(...)) -> dict:
        """Upload a Wazuh alerts.json (JSON lines) file."""
        raw = await file.read()
        if len(raw) > 50 * 1024 * 1024:
            raise HTTPException(413, "file too large (50 MB max)")
        text = io.StringIO(raw.decode("utf-8", errors="replace"))
        result = ingest_alerts(
            conn,
            (obj for _, obj in iter_json_lines(text)),
            timedelta(minutes=settings.dedup_window_minutes),
            settings.incident_min_level,
        )
        return result.as_dict()

    @app.get("/api/report", response_class=PlainTextResponse)
    def get_report() -> str:
        return reports.incident_report(conn)

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


app = create_app()
