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
    PolicySummary,
    get_policy_record,
    get_scan_event_detail,
    list_policy_records,
    list_scan_events,
    save_policy_record,
    save_scan_event,
)
from api.db import get_session, init_db
from core.chunker import chunk_html
from core.detector import get_detector
from core.policy.compiler import compile as compile_policy
from core.policy.schema import PolicyCompileRequest, TaskPolicy
from core.schemas import AnalyzeRequest, AnalyzeResponse

SessionDep = Annotated[Session, Depends(get_session)]


class HealthResponse(BaseModel):
    status: str
    detector: str


class EventListResponse(BaseModel):
    events: list[EventSummary]
    count: int


class PolicyCompileResponse(BaseModel):
    record_id: str
    policy: TaskPolicy


class PolicyListResponse(BaseModel):
    policies: list[PolicySummary]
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


@app.post("/policy/compile")
async def compile_task_policy(
    payload: PolicyCompileRequest,
    session: SessionDep,
) -> PolicyCompileResponse:
    """Compile a clamped Task-Scoped Policy from task + optional start_url and log to SQLite."""
    policy = compile_policy(
        payload.task,
        payload.start_url,
        prefer_llm=payload.prefer_llm,
        mode=payload.mode,
    )
    record = save_policy_record(
        session,
        policy,
        task=payload.task,
        start_url=payload.start_url,
        task_id=payload.task_id,
    )
    return PolicyCompileResponse(record_id=record.id, policy=policy)


@app.get("/policies")
async def get_policies(
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PolicyListResponse:
    """List compiled task policies recorded in the SQLite audit log."""
    policies = list_policy_records(session, limit=limit, offset=offset)
    return PolicyListResponse(policies=policies, count=len(policies))


@app.get("/policies/{policy_ref}")
async def get_policy_detail(
    policy_ref: Annotated[str, Path(min_length=4, max_length=64)],
    session: SessionDep,
) -> PolicySummary:
    """Fetch a compiled policy audit record by record ID or policy ID."""
    summary = get_policy_record(session, policy_ref)
    if summary is None:
        raise HTTPException(status_code=404, detail="Policy record not found")
    return summary
