"""FastAPI app: ingestion endpoints, query API, human review, live WebSocket, dashboard."""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from .config import ROOT, SOURCES, settings
from .pipeline import Pipeline
from .rules import CATEGORIES
from .simulator import Simulator
from .store import Store
from .syslog import start_listeners

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    store = Store(settings.db_path)
    pipeline = Pipeline(store)
    sim = Simulator(pipeline, settings.simulator_rate)
    app.state.pipeline, app.state.sim = pipeline, sim
    tasks = [asyncio.create_task(pipeline.run())]
    transports = await start_listeners(pipeline, settings.syslog_ports) if settings.syslog_enabled else []
    if settings.simulator_autostart:
        sim.start()
    yield
    sim.stop()
    for t in tasks:
        t.cancel()
    for t in transports:
        t.close()
    pipeline.worker.stop()
    pipeline.flush()


app = FastAPI(title="Laya LogOps", version="0.1.0", lifespan=lifespan)

KEY_COOKIE = "logops_key"


def _key_ok(supplied: str | None) -> bool:
    return not settings.access_key or secrets.compare_digest(supplied or "", settings.access_key)


@app.middleware("http")
async def require_access_key(request: Request, call_next):
    if request.url.path == "/healthz":
        return await call_next(request)
    from_query = request.query_params.get("key")
    supplied = from_query or request.headers.get("x-api-key") or request.cookies.get(KEY_COOKIE)
    if not _key_ok(supplied):
        return JSONResponse({"detail": "access key required: open the link with ?key=..."}, 401)
    response = await call_next(request)
    if settings.access_key and from_query:
        response.set_cookie(KEY_COOKIE, from_query, httponly=True, samesite="lax",
                            secure=request.url.scheme == "https" or
                            request.headers.get("x-forwarded-proto") == "https")
    return response


def _pipe(request_or_ws) -> Pipeline:
    return request_or_ws.app.state.pipeline


# ---------------------------------------------------------------- ingestion
@app.post("/ingest/{source}")
async def ingest(source: str, request: Request):
    """Accepts a JSON object, a JSON array, NDJSON, or plain text syslog lines."""
    if source not in SOURCES:
        raise HTTPException(404, f"unknown source, use one of {SOURCES}")
    body = (await request.body()).decode("utf-8", "replace").strip()
    items: list = []
    if body.startswith("[") or body.startswith("{"):
        try:
            parsed = json.loads(body)
            items = parsed if isinstance(parsed, list) else [parsed]
        except json.JSONDecodeError:
            items = [json.loads(l) if l.strip().startswith("{") else l
                     for l in body.splitlines() if l.strip()]
    else:
        items = [l for l in body.splitlines() if l.strip()]
    pipe = _pipe(request)
    accepted = sum(1 for it in items if pipe.ingest(source, it) is not None)
    return {"accepted": accepted, "received": len(items)}


# ---------------------------------------------------------------- queries
@app.get("/api/summary")
async def summary(request: Request):
    snap = _pipe(request).snapshot()
    snap.pop("live")
    return snap


@app.get("/api/events")
async def events(request: Request, source: str | None = None, category: str | None = None,
                 min_severity: int | None = None, route: str | None = None,
                 q: str | None = None, limit: int = 200):
    pipe = _pipe(request)
    pipe.flush()
    return pipe.store.events(source, category, min_severity, route, q, limit=min(limit, 2000))


@app.get("/api/templates")
async def templates(request: Request, route: str | None = None, source: str | None = None,
                    limit: int = 200):
    pipe = _pipe(request)
    pipe.flush()
    return pipe.store.templates(route, source, min(limit, 2000))


@app.get("/api/breakdown")
async def breakdown(request: Request, minutes: int = 15):
    pipe = _pipe(request)
    pipe.flush()
    return pipe.store.breakdown(time.time() - minutes * 60)


class HumanLabel(BaseModel):
    category: str
    severity: int = Field(ge=0, le=3)
    action_required: bool


@app.post("/api/templates/{tid}/label")
async def label_template(tid: str, body: HumanLabel, request: Request):
    """Human review: confirm or correct a template. Applies to every log of that pattern."""
    if body.category not in CATEGORIES:
        raise HTTPException(422, f"category must be one of {CATEGORIES}")
    pipe = _pipe(request)
    if tid not in pipe.cache:
        raise HTTPException(404, "unknown template")
    prev = pipe.cache[tid]
    pipe.apply_label({
        "template_id": tid, "category": body.category, "severity": body.severity,
        "action_required": body.action_required, "confidence": 1.0, "route": "auto",
        "labeled_by": "human", "reason": "confirmed by operator",
        "laya_category": prev.get("laya_category"), "laya_confidence": prev.get("laya_confidence"),
        "rule_category": prev.get("rule_category"), "probabilities": {}})
    pipe.store.commit()
    return {"ok": True}


@app.get("/api/export/labels")
async def export_labels(request: Request):
    """Human-confirmed templates as training rows, ready for a Laya fine-tune."""
    rows = [t for t in _pipe(request).store.templates(limit=100000) if t["labeled_by"] == "human"]
    return [{"state": t["sample"], "labels": {"category": t["category"], "severity": t["severity"],
                                              "action_required": bool(t["action_required"])}}
            for t in rows]


# ---------------------------------------------------------------- simulator
class SimControl(BaseModel):
    running: bool | None = None
    rate: float | None = Field(default=None, ge=0, le=2000)


@app.post("/api/simulator")
async def simulator(body: SimControl, request: Request):
    sim: Simulator = request.app.state.sim
    if body.rate is not None:
        sim.rate = body.rate
    if body.running is True:
        sim.start()
    elif body.running is False:
        sim.stop()
    return {"running": sim.running, "rate": sim.rate, "incident": sim.incident_active}


@app.post("/api/simulator/incident")
async def incident(request: Request, seconds: int = 45):
    request.app.state.sim.incident(min(seconds, 600))
    return {"incident_until": request.app.state.sim.incident_until}


# ---------------------------------------------------------------- live + UI
@app.websocket("/ws")
async def ws(websocket: WebSocket):
    if not _key_ok(websocket.query_params.get("key") or websocket.cookies.get(KEY_COOKIE)):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    pipe, sim = _pipe(websocket), websocket.app.state.sim
    try:
        while True:
            snap = pipe.snapshot()
            snap["simulator"] = {"running": sim.running, "rate": sim.rate,
                                 "incident": sim.incident_active}
            await websocket.send_json(snap)
            await asyncio.sleep(1)
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        with suppress(Exception):
            await websocket.close()


@app.get("/")
async def index():
    return FileResponse(ROOT / "web" / "index.html")


@app.get("/healthz")
async def healthz(request: Request):
    return {"ok": True, "laya": _pipe(request).worker.status}
