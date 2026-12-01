"""Audit log persistence and query helpers."""

from __future__ import annotations

import json
from datetime import datetime

from pydantic import BaseModel
from sqlmodel import Session, col, select

from api.db import ChunkRecord, ScanEvent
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
