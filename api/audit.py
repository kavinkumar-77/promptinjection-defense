"""Audit log persistence and query helpers."""

from __future__ import annotations

import json
import uuid
from datetime import datetime

from pydantic import BaseModel
from sqlmodel import Session, col, select

from api.db import ChunkRecord, PolicyRecord, ScanEvent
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
