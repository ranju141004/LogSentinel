"""LogSentinel REST API. Auth: X-API-Key header (set LOGSENTINEL_API_KEY; DB path via LOGSENTINEL_DB)."""
from __future__ import annotations

import hmac
import os
import sys
from pathlib import Path
from typing import Literal, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

from engine import db, detector, exporter, simulator  # noqa: E402

DEFAULT_KEY = "dev-key-change-me"


def require_api_key(x_api_key: Optional[str] = Header(default=None)) -> None:
    expected = os.environ.get("LOGSENTINEL_API_KEY", DEFAULT_KEY)
    if not x_api_key or not hmac.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


def get_conn():
    conn = db.connect(os.environ.get("LOGSENTINEL_DB", "logsentinel.db"))
    try:
        yield conn
    finally:
        conn.close()


class IngestRequest(BaseModel):
    log_text: str = Field(..., max_length=5_000_000)
    year: Optional[int] = Field(default=None, ge=1990, le=2100)


class AlertUpdate(BaseModel):
    status: Optional[Literal["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]] = None
    analyst_notes: Optional[str] = Field(default=None, max_length=5000)


app = FastAPI(title="LogSentinel API", version="1.0.0")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/ingest", dependencies=[Depends(require_api_key)])
def ingest(req: IngestRequest, conn=Depends(get_conn)):
    return detector.ingest_and_detect(conn, req.log_text, year=req.year)


@app.post("/simulate", dependencies=[Depends(require_api_key)])
def simulate(conn=Depends(get_conn)):
    return detector.ingest_and_detect(conn, simulator.generate_log_text())


@app.get("/events", dependencies=[Depends(require_api_key)])
def events(q: Optional[str] = Query(None, max_length=200), src_ip: Optional[str] = None,
           log_source: Optional[str] = None, start: Optional[str] = None, end: Optional[str] = None,
           limit: int = Query(100, ge=1, le=5000), conn=Depends(get_conn)):
    try:
        s = db.iso_to_epoch(start) if start else None
        e = db.iso_to_epoch(end) if end else None
    except ValueError:
        raise HTTPException(status_code=422, detail="start/end must be ISO-8601")
    return db.query_events(conn, keyword=q, src_ip=src_ip, log_source=log_source,
                           start_epoch=s, end_epoch=e, limit=limit)


@app.get("/alerts", dependencies=[Depends(require_api_key)])
def alerts(severity: Optional[Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]] = None,
           status: Optional[Literal["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]] = None,
           limit: int = Query(100, ge=1, le=5000), conn=Depends(get_conn)):
    return db.list_alerts(conn, [severity] if severity else None, [status] if status else None, limit)


@app.patch("/alerts/{alert_id}", dependencies=[Depends(require_api_key)])
def patch_alert(alert_id: int, body: AlertUpdate, conn=Depends(get_conn)):
    if body.status is None and body.analyst_notes is None:
        raise HTTPException(status_code=422, detail="Provide status and/or analyst_notes")
    if not db.update_alert(conn, alert_id, body.status, body.analyst_notes):
        raise HTTPException(status_code=404, detail="Alert not found")
    return db.get_alert(conn, alert_id)


@app.get("/export", dependencies=[Depends(require_api_key)])
def export(kind: Literal["alerts", "timeline"] = "alerts", format: Literal["json", "csv"] = "json",
           alert_id: Optional[int] = None, conn=Depends(get_conn)):
    if kind == "alerts":
        rows = db.list_alerts(conn, limit=5000)
        body = exporter.alerts_to_json(rows) if format == "json" else exporter.alerts_to_csv(rows)
    else:
        if alert_id is None:
            raise HTTPException(status_code=422, detail="alert_id required for timeline export")
        alert = db.get_alert(conn, alert_id)
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found")
        ev = db.get_events_by_ids(conn, alert["evidence_ids"])
        body = exporter.incident_report_json(alert, ev) if format == "json" else exporter.incident_report_csv(alert, ev)
    return Response(body, media_type="application/json" if format == "json" else "text/csv",
                    headers={"Content-Disposition": f'attachment; filename="logsentinel_{kind}.{format}"',
                             "X-Content-Type-Options": "nosniff"})
