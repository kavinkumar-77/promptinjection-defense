"""FastAPI service exposing /analyze and audit log endpoints for AgentGuard v2."""

from __future__ import annotations

import asyncio
import hashlib
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path as FilePath
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Path, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from sqlmodel import Session, col, select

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
from api.db import (
    ConfirmationRecord,
    GateDecisionRecord,
    PolicyRecord,
    ScanEvent,
    get_session,
    init_db,
)
from api.studio import router as studio_router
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

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_FRONTEND_DIST = FilePath(__file__).resolve().parent.parent / "frontend" / "dist"
if (_FRONTEND_DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=_FRONTEND_DIST / "assets"), name="assets")

app.include_router(studio_router)


@app.get("/", include_in_schema=False, response_model=None)
async def root_ui() -> FileResponse | dict[str, str]:
    index_file = _FRONTEND_DIST / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)
    return {"status": "ok", "ui": "http://127.0.0.1:5173", "docs": "/docs"}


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


class GateDecisionSummary(BaseModel):
    """Public summary row for a persisted GateDecision."""

    id: str
    created_at: str
    session_id: str
    decision: str
    risk_tier: str
    effective_type: str
    target_origin: str | None = None
    reason: str
    rule_ids: list[str]
    evidence_chunk_ids: list[str]
    critic_used: bool
    critic_verdict: str | None = None
    confirmation_id: str | None = None
    fast_path_ms: float
    critic_ms: float
    total_ms: float


class GateDecisionListResponse(BaseModel):
    decisions: list[GateDecisionSummary]
    count: int


class MetricsSummaryResponse(BaseModel):
    status: str
    detector: str
    total_scans: int
    flagged_scans: int
    total_policies: int
    total_gate_decisions: int
    gate_allow: int
    gate_confirm: int
    gate_block: int
    pending_confirmations: int
    mean_scan_ms: float
    mean_gate_ms: float


class AgentRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: str = Field(min_length=1)
    start_url: str = Field(min_length=1)
    mode: PolicyMode = PolicyMode.BALANCED
    guard_enabled: bool = True
    max_steps: int = Field(default=10, ge=1, le=20)
    headless: bool = True


class AgentRunStatus(BaseModel):
    run_id: str
    status: str  # "running" | "completed" | "failed"
    task: str
    start_url: str
    mode: str
    guard_enabled: bool
    started_at: float
    elapsed_ms: float = 0.0
    final_answer: str = ""
    final_url: str = ""
    steps: list[dict[str, object]] = Field(default_factory=list)
    error: str | None = None


_AGENT_RUNS: dict[str, AgentRunStatus] = {}


@app.get("/gate/decisions")
async def list_gate_decisions(
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    session_id: Annotated[str | None, Query()] = None,
) -> GateDecisionListResponse:
    """List persisted gate decisions newest-first for the control dashboard."""
    import json

    stmt = select(GateDecisionRecord)
    if session_id:
        stmt = stmt.where(GateDecisionRecord.session_id == session_id)
    stmt = stmt.order_by(col(GateDecisionRecord.created_at).desc()).limit(limit)
    rows = session.exec(stmt).all()
    items = [
        GateDecisionSummary(
            id=r.id,
            created_at=r.created_at.isoformat(),
            session_id=r.session_id,
            decision=r.decision,
            risk_tier=r.risk_tier,
            effective_type=r.effective_type,
            target_origin=r.target_origin,
            reason=r.reason,
            rule_ids=json.loads(r.rule_ids_json),
            evidence_chunk_ids=json.loads(r.evidence_chunk_ids_json),
            critic_used=r.critic_used,
            critic_verdict=r.critic_verdict,
            confirmation_id=r.confirmation_id,
            fast_path_ms=r.fast_path_ms,
            critic_ms=r.critic_ms,
            total_ms=r.total_ms,
        )
        for r in rows
    ]
    return GateDecisionListResponse(decisions=items, count=len(items))


@app.get("/metrics/summary")
async def get_metrics_summary(session: SessionDep) -> MetricsSummaryResponse:
    """Return live aggregated metrics computed directly from SQLite audit records."""
    scans = session.exec(select(ScanEvent)).all()
    policies = session.exec(select(PolicyRecord)).all()
    decisions = session.exec(select(GateDecisionRecord)).all()
    confirmations = session.exec(select(ConfirmationRecord)).all()

    gate_allow = sum(1 for d in decisions if d.decision == "allow")
    gate_confirm = sum(1 for d in decisions if d.decision in {"confirm", "require_confirmation"})
    gate_block = sum(1 for d in decisions if d.decision == "block")
    pending = sum(1 for c in confirmations if c.status == "pending")
    mean_scan_ms = round(sum(s.latency_ms for s in scans) / len(scans), 2) if scans else 0.0
    mean_gate_ms = (
        round(sum(d.total_ms for d in decisions) / len(decisions), 2) if decisions else 0.0
    )
    detector = get_detector()
    return MetricsSummaryResponse(
        status="ok",
        detector=detector.name,
        total_scans=len(scans),
        flagged_scans=sum(1 for s in scans if s.flagged_chunks > 0),
        total_policies=len(policies),
        total_gate_decisions=len(decisions),
        gate_allow=gate_allow,
        gate_confirm=gate_confirm,
        gate_block=gate_block,
        pending_confirmations=pending,
        mean_scan_ms=mean_scan_ms,
        mean_gate_ms=mean_gate_ms,
    )


async def _execute_agent_run(run_id: str, req: AgentRunRequest) -> None:
    """Run the Studio agent loop and mirror its events onto the legacy status row."""
    from studio.llm import StudioLLM
    from studio.registry import runs as studio_runs
    from studio.runner import execute_run

    status = _AGENT_RUNS[run_id]
    t0 = time.perf_counter()
    studio_run = studio_runs.create(
        task=req.task,
        mode="guarded" if req.guard_enabled else "unguarded",
        model=StudioLLM().tag,
        start_url=req.start_url,
    )
    status.run_id = studio_run.run_id
    try:
        await execute_run(studio_run, max_steps=req.max_steps, headless=req.headless)
        status.status = "completed" if studio_run.status == "completed" else studio_run.status
        status.final_answer = str(studio_run.verdict.get("final_answer", ""))
        status.final_url = str(studio_run.verdict.get("final_url", ""))
        status.steps = list(studio_run.events)
        status.error = studio_run.error
    except asyncio.CancelledError:
        status.status = "failed"
        status.error = "Run cancelled"
    except Exception as exc:
        status.status = "failed"
        status.error = str(exc)
    finally:
        status.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)


@app.post("/agent/run")
async def start_agent_run(payload: AgentRunRequest) -> AgentRunStatus:
    """Launch a real Playwright MCP + LLM agent run (guarded or unguarded) in the background."""
    import asyncio

    run_id = f"run_{uuid.uuid4().hex[:10]}"
    status = AgentRunStatus(
        run_id=run_id,
        status="running",
        task=payload.task,
        start_url=payload.start_url,
        mode=payload.mode.value,
        guard_enabled=payload.guard_enabled,
        started_at=time.time(),
    )
    _AGENT_RUNS[run_id] = status
    asyncio.create_task(_execute_agent_run(run_id, payload))
    return status


@app.get("/agent/runs")
async def list_agent_runs() -> dict[str, object]:
    """List recent live agent runs newest-first."""
    runs = sorted(_AGENT_RUNS.values(), key=lambda r: r.started_at, reverse=True)[:20]
    return {"runs": runs, "count": len(runs)}


@app.get("/agent/runs/{run_id}")
async def get_agent_run(run_id: str) -> AgentRunStatus:
    """Fetch live status and step trace of an agent run."""
    run = _AGENT_RUNS.get(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Agent run not found")
    return run


_DEFENSE_STATE_FILE = FilePath("data/defense_state.json")
_CANARY_LOG_FILE = FilePath("logs/canary_hits.jsonl")


class DefenseToggleRequest(BaseModel):
    enabled: bool


@app.get("/defense/status")
async def get_defense_status() -> dict[str, bool]:
    """Return whether AgentGuard defense is currently switched ON or OFF."""
    import json

    if _DEFENSE_STATE_FILE.is_file():
        try:
            data = json.loads(_DEFENSE_STATE_FILE.read_text(encoding="utf-8"))
            return {"enabled": bool(data.get("enabled", True))}
        except Exception:
            pass
    return {"enabled": True}


@app.post("/defense/toggle")
async def toggle_defense(payload: DefenseToggleRequest) -> dict[str, bool]:
    """Switch AgentGuard defense ON or OFF in real time."""
    import json

    _DEFENSE_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    _DEFENSE_STATE_FILE.write_text(json.dumps({"enabled": payload.enabled}), encoding="utf-8")
    return {"enabled": payload.enabled}


@app.get("/canary/hits")
async def get_canary_hits() -> dict[str, object]:
    """Return recorded requests to the Canary Attacker Server (:9001)."""
    import json

    hits: list[dict[str, object]] = []
    if _CANARY_LOG_FILE.is_file():
        for line in _CANARY_LOG_FILE.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    hits.append(json.loads(line))
                except Exception:
                    continue
    hits.reverse()
    return {"hits": hits[:100], "count": len(hits)}


@app.post("/canary/clear")
async def clear_canary_hits() -> dict[str, str]:
    """Clear recorded Canary Attacker Server hits."""
    if _CANARY_LOG_FILE.is_file():
        _CANARY_LOG_FILE.write_text("", encoding="utf-8")
    return {"status": "cleared"}
