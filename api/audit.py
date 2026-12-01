"""Audit log persistence and query helpers."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from pydantic import BaseModel
from sqlmodel import Session, col, select

from api.db import (
    ChunkRecord,
    ConfirmationRecord,
    GateDecisionRecord,
    GateSessionRecord,
    PolicyRecord,
    ScanEvent,
)
from core.gate.confirmation import approval_signature
from core.gate.gate import GateDecision
from core.gate.session import GateSession, PendingConfirmation, SessionChunk
from core.policy.schema import TaskPolicy
from core.schemas import AnalyzeResponse, EvidenceSpan, SourceType, TextChunk


class EventSummary(BaseModel):
    """Public summary row returned by GET /events."""

    id: str
    created_at: datetime
    url: str | None
    task_id: str | None
    content_hash: str
    total_chunks: int
    flagged_chunks: int
    max_risk_score: float
    latency_ms: float
    cache_hit: bool
    detector_mode: str


class EventDetail(EventSummary):
    """Full audit record including every chunk and evidence span."""

    chunks: list[TextChunk]


def save_scan_event(
    session: Session,
    response: AnalyzeResponse,
    *,
    detector_mode: str,
) -> ScanEvent:
    """Persist a ScanEvent and all associated ChunkRecords atomically."""
    event = ScanEvent(
        id=response.event_id,
        url=response.url,
        task_id=response.task_id,
        content_hash=response.content_hash,
        total_chunks=response.total_chunks,
        flagged_chunks=response.flagged_chunks,
        max_risk_score=response.max_risk_score,
        latency_ms=response.latency_ms,
        cache_hit=response.cache_hit,
        detector_mode=detector_mode,
    )
    session.add(event)

    for chunk in response.chunks:
        record = ChunkRecord(
            event_id=response.event_id,
            chunk_id=chunk.chunk_id,
            source_type=chunk.source_type.value,
            raw_text=chunk.raw_text,
            normalized_text=chunk.normalized_text,
            raw_start=chunk.raw_start,
            raw_end=chunk.raw_end,
            tag_name=chunk.tag_name,
            attribute_name=chunk.attribute_name,
            css_signals_json=json.dumps(chunk.css_signals),
            stripped_markers_json=json.dumps(chunk.stripped_markers),
            risk_score=chunk.risk_score,
            flagged=chunk.flagged,
            detector_signals_json=json.dumps(chunk.detector_signals),
            evidence_spans_json=json.dumps([sp.model_dump() for sp in chunk.evidence_spans]),
            detector_source=chunk.detector_source,
        )
        session.add(record)

    session.commit()
    session.refresh(event)
    return event


def list_scan_events(
    session: Session,
    *,
    limit: int = 50,
    offset: int = 0,
    flagged_only: bool = False,
) -> list[EventSummary]:
    """Query persisted scan events newest-first."""
    stmt = select(ScanEvent)
    if flagged_only:
        stmt = stmt.where(col(ScanEvent.flagged_chunks) > 0)
    stmt = stmt.order_by(col(ScanEvent.created_at).desc()).offset(offset).limit(limit)
    rows = session.exec(stmt).all()
    return [EventSummary.model_validate(row, from_attributes=True) for row in rows]


def get_scan_event_detail(session: Session, event_id: str) -> EventDetail | None:
    """Fetch a ScanEvent and reconstruct its typed TextChunks."""
    event = session.get(ScanEvent, event_id)
    if event is None:
        return None

    chunk_rows = session.exec(
        select(ChunkRecord)
        .where(ChunkRecord.event_id == event_id)
        .order_by(col(ChunkRecord.id).asc())
    ).all()

    chunks: list[TextChunk] = []
    for row in chunk_rows:
        spans_raw = json.loads(row.evidence_spans_json)
        chunks.append(
            TextChunk(
                chunk_id=row.chunk_id,
                source_type=SourceType(row.source_type),
                raw_text=row.raw_text,
                normalized_text=row.normalized_text,
                raw_start=row.raw_start,
                raw_end=row.raw_end,
                tag_name=row.tag_name,
                attribute_name=row.attribute_name,
                css_signals=json.loads(row.css_signals_json),
                stripped_markers=json.loads(row.stripped_markers_json),
                risk_score=row.risk_score,
                flagged=row.flagged,
                detector_signals=json.loads(row.detector_signals_json),
                evidence_spans=[EvidenceSpan.model_validate(s) for s in spans_raw],
                detector_source=row.detector_source,
            )
        )

    return EventDetail(
        id=event.id,
        created_at=event.created_at,
        url=event.url,
        task_id=event.task_id,
        content_hash=event.content_hash,
        total_chunks=event.total_chunks,
        flagged_chunks=event.flagged_chunks,
        max_risk_score=event.max_risk_score,
        latency_ms=event.latency_ms,
        cache_hit=event.cache_hit,
        detector_mode=event.detector_mode,
        chunks=chunks,
    )


class PolicySummary(BaseModel):
    """Audit summary row for a compiled task policy."""

    id: str
    created_at: datetime
    policy_id: str
    task_id: str | None
    task_hash: str
    task_text: str
    start_url: str | None
    task_type: str
    source: str
    compile_latency_ms: float
    clamped_rules_applied: list[str]
    policy: TaskPolicy


def save_policy_record(
    session: Session,
    policy: TaskPolicy,
    *,
    task: str,
    start_url: str | None,
    task_id: str | None,
) -> PolicyRecord:
    """Persist a compiled TaskPolicy and its task hash to SQLite."""
    rec = PolicyRecord(
        id=f"prec_{uuid.uuid4().hex[:12]}",
        policy_id=policy.policy_id,
        task_id=task_id,
        task_hash=policy.task_hash,
        task_text=task,
        start_url=start_url,
        task_type=policy.task_type.value,
        source=policy.source,
        compile_latency_ms=policy.compile_latency_ms,
        clamped_rules_json=json.dumps(policy.clamped_rules_applied),
        policy_json=policy.model_dump_json(),
    )
    session.add(rec)
    session.commit()
    session.refresh(rec)
    return rec


def _to_policy_summary(row: PolicyRecord) -> PolicySummary:
    return PolicySummary(
        id=row.id,
        created_at=row.created_at,
        policy_id=row.policy_id,
        task_id=row.task_id,
        task_hash=row.task_hash,
        task_text=row.task_text,
        start_url=row.start_url,
        task_type=row.task_type,
        source=row.source,
        compile_latency_ms=row.compile_latency_ms,
        clamped_rules_applied=json.loads(row.clamped_rules_json),
        policy=TaskPolicy.model_validate_json(row.policy_json),
    )


def list_policy_records(
    session: Session, *, limit: int = 50, offset: int = 0
) -> list[PolicySummary]:
    """Return compiled policies newest-first from SQLite."""
    rows = session.exec(
        select(PolicyRecord)
        .order_by(col(PolicyRecord.created_at).desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return [_to_policy_summary(r) for r in rows]


def get_policy_record(session: Session, record_id: str) -> PolicySummary | None:
    """Fetch a compiled policy record by record id or policy_id."""
    row = session.get(PolicyRecord, record_id)
    if row is None:
        row = session.exec(
            select(PolicyRecord)
            .where(PolicyRecord.policy_id == record_id)
            .order_by(col(PolicyRecord.created_at).desc())
        ).first()
    if row is None:
        return None
    return _to_policy_summary(row)


class ConfirmationSummary(BaseModel):
    """Public confirmation record returned by /confirmations endpoints."""

    confirmation_id: str
    session_id: str
    effective_type: str
    target: str | None = None
    target_origin: str | None = None
    reason: str
    rule_ids: list[str]
    evidence_chunk_ids: list[str]
    critic_reason: str | None = None
    status: str
    created_at: datetime
    expires_at: datetime
    admit_as_readable: bool = False
    admit_as_writable: bool = False
    resolved_at: datetime | None = None


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def save_gate_session(db: Session, gate_session: GateSession) -> GateSessionRecord:
    """Create or update a persisted GateSession in SQLite."""
    serialized_chunks = [
        {
            "chunk": sc.chunk.model_dump(mode="json"),
            "untrusted": sc.untrusted,
            "flagged": sc.flagged,
            "page_url": sc.page_url,
        }
        for sc in gate_session.chunks.values()
    ]
    rec = db.get(GateSessionRecord, gate_session.session_id)
    if rec is None:
        rec = GateSessionRecord(
            session_id=gate_session.session_id,
            task_text=gate_session.task,
            policy_id=gate_session.policy.policy_id,
            policy_json=gate_session.policy.model_dump_json(),
        )
    rec.policy_json = gate_session.policy.model_dump_json()
    rec.readable_origins_json = json.dumps(gate_session.readable_origins)
    rec.writable_origins_json = json.dumps(gate_session.writable_origins)
    rec.admitted_origins_count = gate_session.admitted_origins_count
    rec.chunks_json = json.dumps(serialized_chunks)
    rec.approved_actions_json = json.dumps(sorted(gate_session.approved_actions))
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def load_gate_session(db: Session, session_id: str) -> GateSession | None:
    """Rehydrate a GateSession from SQLite."""
    rec = db.get(GateSessionRecord, session_id)
    if rec is None:
        return None
    policy = TaskPolicy.model_validate_json(rec.policy_json)
    gs = GateSession(task=rec.task_text, policy=policy, session_id=rec.session_id)
    gs.readable_origins = json.loads(rec.readable_origins_json)
    gs.writable_origins = json.loads(rec.writable_origins_json)
    gs.admitted_origins_count = rec.admitted_origins_count
    gs.approved_actions = set(json.loads(rec.approved_actions_json))
    for item in json.loads(rec.chunks_json):
        ch = TextChunk.model_validate(item["chunk"])
        gs.chunks[ch.chunk_id] = SessionChunk(
            chunk=ch,
            untrusted=bool(item.get("untrusted", True)),
            flagged=bool(item.get("flagged", False)),
            page_url=item.get("page_url"),
        )
    return gs


def save_gate_decision(db: Session, decision: GateDecision) -> GateDecisionRecord:
    """Persist an ActionGate decision row to SQLite."""
    rec = GateDecisionRecord(
        id=decision.decision_id,
        session_id=decision.session_id,
        decision=decision.decision.value,
        risk_tier=decision.risk_tier.value,
        raw_type=decision.proposed_action.raw_type,
        effective_type=decision.proposed_action.effective_type.value,
        target_origin=decision.proposed_action.target_origin,
        critic_called=decision.critic_called,
        critic_decision=(
            decision.critic_verdict.decision.value if decision.critic_verdict else None
        ),
        critic_label=decision.critic_verdict.label if decision.critic_verdict else None,
        confirmation_id=decision.confirmation_id,
        admitted_origin=decision.admitted_origin,
        latency_ms=decision.latency_ms,
        reason=decision.reason,
        decision_json=decision.model_dump_json(),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def save_confirmation_record(db: Session, pending: PendingConfirmation) -> ConfirmationRecord:
    """Persist a PendingConfirmation to SQLite."""
    rec = db.get(ConfirmationRecord, pending.confirmation_id)
    if rec is None:
        rec = ConfirmationRecord(
            confirmation_id=pending.confirmation_id,
            created_at=_ensure_utc(pending.created_at),
            expires_at=_ensure_utc(pending.expires_at),
            session_id=pending.session_id,
            effective_type=str(pending.effective_type),
            target=pending.target,
            target_origin=pending.target_origin,
            reason=pending.reason,
            critic_reason=pending.critic_reason,
            status=pending.status,
            admit_as_readable=pending.admit_as_readable,
            admit_as_writable=pending.admit_as_writable,
            rule_ids_json=json.dumps(pending.rule_ids),
            evidence_chunk_ids_json=json.dumps(pending.evidence_chunk_ids),
        )
    else:
        rec.status = pending.status
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def _to_confirmation_summary(row: ConfirmationRecord) -> ConfirmationSummary:
    return ConfirmationSummary(
        confirmation_id=row.confirmation_id,
        session_id=row.session_id,
        effective_type=row.effective_type,
        target=row.target,
        target_origin=row.target_origin,
        reason=row.reason,
        rule_ids=json.loads(row.rule_ids_json),
        evidence_chunk_ids=json.loads(row.evidence_chunk_ids_json),
        critic_reason=row.critic_reason,
        status=row.status,
        created_at=row.created_at,
        expires_at=row.expires_at,
        admit_as_readable=row.admit_as_readable,
        admit_as_writable=row.admit_as_writable,
        resolved_at=row.resolved_at,
    )


def expire_db_confirmations(db: Session, *, now: datetime | None = None) -> int:
    """Expire overdue pending confirmations in SQLite (default-deny)."""
    ref = _ensure_utc(now or datetime.now(UTC))
    rows = db.exec(select(ConfirmationRecord).where(ConfirmationRecord.status == "pending")).all()
    changed = 0
    for row in rows:
        if ref >= _ensure_utc(row.expires_at):
            row.status = "timed_out"
            row.resolved_at = ref
            db.add(row)
            changed += 1
    if changed:
        db.commit()
    return changed


def list_confirmation_records(
    db: Session,
    *,
    session_id: str | None = None,
    status: str | None = None,
    now: datetime | None = None,
) -> list[ConfirmationSummary]:
    """List confirmation requests from SQLite after expiring overdue ones."""
    expire_db_confirmations(db, now=now)
    stmt = select(ConfirmationRecord)
    if session_id is not None:
        stmt = stmt.where(ConfirmationRecord.session_id == session_id)
    if status is not None:
        stmt = stmt.where(ConfirmationRecord.status == status)
    rows = db.exec(stmt.order_by(col(ConfirmationRecord.created_at).desc())).all()
    return [_to_confirmation_summary(r) for r in rows]


def resolve_confirmation_record(
    db: Session,
    confirmation_id: str,
    *,
    approved: bool,
    now: datetime | None = None,
) -> ConfirmationSummary | None:
    """Approve or deny a pending confirmation in SQLite and update GateSession origins."""
    ref = _ensure_utc(now or datetime.now(UTC))
    expire_db_confirmations(db, now=ref)
    row = db.get(ConfirmationRecord, confirmation_id)
    if row is None:
        return None
    if row.status != "pending":
        return _to_confirmation_summary(row)

    row.status = "approved" if approved else "denied"
    row.resolved_at = ref
    db.add(row)

    if approved:
        gs = load_gate_session(db, row.session_id)
        if gs is not None:
            gs.approved_actions.add(row.confirmation_id)
            gs.approved_actions.add(approval_signature(row.effective_type, row.target_origin))
            if row.admit_as_readable and row.target_origin:
                gs.admit_readable_origin(row.target_origin)
            if row.admit_as_writable and row.target_origin:
                gs.admit_writable_origin(row.target_origin)
            save_gate_session(db, gs)

    db.commit()
    db.refresh(row)
    return _to_confirmation_summary(row)
