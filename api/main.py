"""FastAPI service exposing /analyze and audit log endpoints for AgentGuard v2."""

from __future__ import annotations

import hashlib
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Path, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlmodel import Session

from api.audit import (
    ConfirmationSummary,
    EventDetail,
    EventSummary,
    PolicySummary,
    get_policy_record,
    get_scan_event_detail,
    list_confirmation_records,
    list_policy_records,
    list_scan_events,
    load_gate_session,
    resolve_confirmation_record,
    save_confirmation_record,
    save_gate_decision,
    save_gate_session,
    save_policy_record,
    save_scan_event,
)
from api.db import get_session, init_db
from core.chunker import chunk_html
from core.detector import get_detector
from core.gate.action import RawBrowserAction
from core.gate.gate import ActionGate, GateDecision
from core.gate.session import GateSession
from core.policy.compiler import compile as compile_policy
from core.policy.schema import PolicyCompileRequest, PolicyMode, TaskPolicy
from core.schemas import AnalyzeRequest, AnalyzeResponse, TextChunk

SessionDep = Annotated[Session, Depends(get_session)]
_DEFAULT_GATE = ActionGate()


def get_action_gate() -> ActionGate:
    """FastAPI dependency providing the active ActionGate instance."""
    return _DEFAULT_GATE


GateDep = Annotated[ActionGate, Depends(get_action_gate)]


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


class GateSessionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: str = Field(min_length=1)
    start_url: str | None = None
    mode: PolicyMode = PolicyMode.BALANCED
    prefer_llm: bool = False
    session_id: str | None = None
    chunks: list[TextChunk] = Field(default_factory=list)
    page_url: str | None = None
    event_id: str | None = None


class GateSessionResponse(BaseModel):
    session_id: str
    task: str
    policy: TaskPolicy
    readable_origins: list[str]
    writable_origins: list[str]
    ingested_chunks: int


class GateCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: RawBrowserAction
    session_id: str | None = None
    task: str | None = None
    start_url: str | None = None
    mode: PolicyMode = PolicyMode.BALANCED
    approval_id: str | None = None
    chunks: list[TextChunk] = Field(default_factory=list)
    page_url: str | None = None
    event_id: str | None = None


class ConfirmationListResponse(BaseModel):
    confirmations: list[ConfirmationSummary]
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


def _ingest_optional_chunks(
    db: Session,
    gate_session: GateSession,
    *,
    chunks: list[TextChunk],
    page_url: str | None,
    event_id: str | None,
) -> int:
    added = 0
    if chunks:
        added += gate_session.ingest_chunks(chunks, page_url=page_url, untrusted=True)
    if event_id:
        detail = get_scan_event_detail(db, event_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Referenced scan event not found")
        added += gate_session.ingest_chunks(
            detail.chunks, page_url=page_url or detail.url, untrusted=True
        )
    return added


@app.post("/gate/session")
async def create_gate_session(
    payload: GateSessionCreateRequest,
    session: SessionDep,
) -> GateSessionResponse:
    """Create and persist a GateSession initialized with a compiled TaskPolicy."""
    policy = compile_policy(
        payload.task,
        payload.start_url,
        prefer_llm=payload.prefer_llm,
        mode=payload.mode,
    )
    save_policy_record(
        session,
        policy,
        task=payload.task,
        start_url=payload.start_url,
        task_id=payload.session_id,
    )
    gate_session = GateSession(
        task=payload.task,
        policy=policy,
        session_id=payload.session_id,
    )
    ingested = _ingest_optional_chunks(
        session,
        gate_session,
        chunks=payload.chunks,
        page_url=payload.page_url,
        event_id=payload.event_id,
    )
    save_gate_session(session, gate_session)
    return GateSessionResponse(
        session_id=gate_session.session_id,
        task=gate_session.task,
        policy=gate_session.policy,
        readable_origins=list(gate_session.readable_origins),
        writable_origins=list(gate_session.writable_origins),
        ingested_chunks=ingested,
    )


@app.post("/gate/check")
async def check_gate_action(
    payload: GateCheckRequest,
    session: SessionDep,
    gate: GateDep,
) -> GateDecision:
    """Classify, taint-check, evaluate, and audit a proposed RawBrowserAction."""
    gate_session: GateSession | None = None
    if payload.session_id:
        gate_session = load_gate_session(session, payload.session_id)

    if gate_session is None:
        if not payload.task:
            raise HTTPException(
                status_code=404,
                detail="Gate session not found; provide an existing session_id or task.",
            )
        policy = compile_policy(
            payload.task,
            payload.start_url,
            prefer_llm=False,
            mode=payload.mode,
        )
        gate_session = GateSession(
            task=payload.task,
            policy=policy,
            session_id=payload.session_id,
        )

    _ingest_optional_chunks(
        session,
        gate_session,
        chunks=payload.chunks,
        page_url=payload.page_url,
        event_id=payload.event_id,
    )

    decision = gate.evaluate(
        gate_session,
        payload.action,
        approval_id=payload.approval_id,
    )
    save_gate_session(session, gate_session)
    save_gate_decision(session, decision)
    if decision.confirmation_id and decision.confirmation_id in gate_session.pending_confirmations:
        save_confirmation_record(
            session, gate_session.pending_confirmations[decision.confirmation_id]
        )
    return decision


@app.get("/confirmations")
async def get_confirmations(
    session: SessionDep,
    session_id: Annotated[str | None, Query()] = None,
    status: Annotated[str | None, Query()] = None,
) -> ConfirmationListResponse:
    """List persisted confirmation requests (expiring overdue items as default-deny)."""
    items = list_confirmation_records(session, session_id=session_id, status=status)
    return ConfirmationListResponse(confirmations=items, count=len(items))


@app.post("/confirmations/{confirmation_id}/approve")
async def approve_confirmation(
    confirmation_id: Annotated[str, Path(min_length=4, max_length=64)],
    session: SessionDep,
) -> ConfirmationSummary:
    """Approve a pending confirmation and admit its origin/action in the GateSession."""
    summary = resolve_confirmation_record(session, confirmation_id, approved=True)
    if summary is None:
        raise HTTPException(status_code=404, detail="Confirmation request not found")
    if summary.status == "timed_out":
        raise HTTPException(
            status_code=409,
            detail="Confirmation timed out (default-deny); retry action to create a new request.",
        )
    return summary


@app.post("/confirmations/{confirmation_id}/deny")
async def deny_confirmation(
    confirmation_id: Annotated[str, Path(min_length=4, max_length=64)],
    session: SessionDep,
) -> ConfirmationSummary:
    """Explicitly deny a pending confirmation request."""
    summary = resolve_confirmation_record(session, confirmation_id, approved=False)
    if summary is None:
        raise HTTPException(status_code=404, detail="Confirmation request not found")
    return summary
