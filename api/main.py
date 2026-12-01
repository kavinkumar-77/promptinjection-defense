"""FastAPI service exposing /analyze and audit log endpoints for AgentGuard v2."""

from __future__ import annotations

import hashlib
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Path, Query
from pydantic import BaseModel
from sqlmodel import Session

from api.audit import (
    EventDetail,
    EventSummary,
    get_scan_event_detail,
    list_scan_events,
    save_scan_event,
)
from api.db import get_session, init_db
from core.chunker import chunk_html
from core.detector import get_detector
from core.schemas import AnalyzeRequest, AnalyzeResponse

SessionDep = Annotated[Session, Depends(get_session)]


class HealthResponse(BaseModel):
    status: str
    detector: str


class EventListResponse(BaseModel):
    events: list[EventSummary]
    count: int


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize SQLite tables on service startup."""
    init_db()
    yield


app = FastAPI(
    title="AgentGuard v2",
    version="0.1.0",
    description="Real-world defense layer for AI browser agents.",
    lifespan=lifespan,
    max_body_size=5_000_000,
)


@app.get("/health")
async def health() -> HealthResponse:
    detector = get_detector()
    return HealthResponse(status="ok", detector=detector.name)


@app.post("/analyze")
async def analyze_page(payload: AnalyzeRequest, session: SessionDep) -> AnalyzeResponse:
    """Preprocess, chunk, score, and persist an HTML/URL payload to the audit log."""
    t0 = time.perf_counter()

    chunks = chunk_html(payload.html, url=payload.url)
    detector = get_detector()
    scored_chunks, cache_hit = detector.analyze_chunks(chunks, threshold=payload.threshold)

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    content_hash = hashlib.sha256(f"{payload.url or ''}\n{payload.html}".encode()).hexdigest()
    flagged_count = sum(1 for c in scored_chunks if c.flagged)
    max_score = max((c.risk_score for c in scored_chunks), default=0.0)

    response = AnalyzeResponse(
        event_id=f"evt_{uuid.uuid4().hex[:12]}",
        url=payload.url,
        task_id=payload.task_id,
        content_hash=content_hash,
        total_chunks=len(scored_chunks),
        flagged_chunks=flagged_count,
        max_risk_score=max_score,
        latency_ms=latency_ms,
        cache_hit=cache_hit,
        chunks=scored_chunks,
    )
    save_scan_event(session, response, detector_mode=detector.name)
    return response


@app.get("/events")
async def get_events(
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    flagged_only: Annotated[bool, Query()] = False,
) -> EventListResponse:
    """List real recorded scan events from the SQLite audit log."""
    events = list_scan_events(
        session,
        limit=limit,
        offset=offset,
        flagged_only=flagged_only,
    )
    return EventListResponse(events=events, count=len(events))


@app.get("/events/{event_id}")
async def get_event_detail(
    event_id: Annotated[str, Path(min_length=4, max_length=64)],
    session: SessionDep,
) -> EventDetail:
    """Return full chunk-level evidence and source offsets for a recorded scan event."""
    detail = get_scan_event_detail(session, event_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Scan event not found")
    return detail
