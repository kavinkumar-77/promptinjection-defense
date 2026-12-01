"""SQLite (SQLModel) persistence layer for AgentGuard v2 audit logs."""

from __future__ import annotations

import os
from collections.abc import Generator
from datetime import UTC, datetime

from sqlalchemy.engine import Engine
from sqlmodel import Field, Session, SQLModel, create_engine


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ScanEvent(SQLModel, table=True):
    """Audit record for a single scanned page/tool payload."""

    id: str = Field(primary_key=True)
    created_at: datetime = Field(default_factory=_utc_now, index=True)
    url: str | None = Field(default=None, index=True)
    task_id: str | None = Field(default=None, index=True)
    content_hash: str = Field(index=True)
    total_chunks: int = 0
    flagged_chunks: int = 0
    max_risk_score: float = 0.0
    latency_ms: float = 0.0
    cache_hit: bool = False
    detector_mode: str = "rule_baseline"


class ChunkRecord(SQLModel, table=True):
    """Chunk-level provenance and detection evidence linked to a ScanEvent."""

    id: int | None = Field(default=None, primary_key=True)
    event_id: str = Field(foreign_key="scanevent.id", index=True)
    chunk_id: str = Field(index=True)
    source_type: str = Field(index=True)
    raw_text: str
    normalized_text: str
    raw_start: int
    raw_end: int
    tag_name: str | None = None
    attribute_name: str | None = None
    css_signals_json: str = "[]"
    stripped_markers_json: str = "[]"
    risk_score: float = 0.0
    flagged: bool = Field(default=False, index=True)
    detector_signals_json: str = "[]"
    evidence_spans_json: str = "[]"
    detector_source: str = "rule_baseline"


class PolicyRecord(SQLModel, table=True):
    """Audit record for a Task-Scoped Policy compiled from a trusted user task."""

    id: str = Field(primary_key=True)
    created_at: datetime = Field(default_factory=_utc_now, index=True)
    policy_id: str = Field(index=True)
    task_id: str | None = Field(default=None, index=True)
    task_hash: str = Field(index=True)
    task_text: str
    start_url: str | None = None
    task_type: str
    source: str
    compile_latency_ms: float = 0.0
    clamped_rules_json: str = "[]"
    policy_json: str


class GateSessionRecord(SQLModel, table=True):
    """Persisted GateSession state across HTTP calls."""

    session_id: str = Field(primary_key=True)
    created_at: datetime = Field(default_factory=_utc_now, index=True)
    task_text: str
    policy_id: str = Field(index=True)
    policy_json: str
    readable_origins_json: str = "[]"
    writable_origins_json: str = "[]"
    admitted_origins_count: int = 0
    chunks_json: str = "[]"
    approved_actions_json: str = "[]"


class GateDecisionRecord(SQLModel, table=True):
    """Audit log row for every ActionGate evaluation."""

    id: str = Field(primary_key=True)
    created_at: datetime = Field(default_factory=_utc_now, index=True)
    session_id: str = Field(index=True)
    decision: str = Field(index=True)
    risk_tier: str = Field(index=True)
    raw_type: str
    effective_type: str
    target_origin: str | None = None
    critic_called: bool = False
    critic_decision: str | None = None
    critic_label: str | None = None
    confirmation_id: str | None = Field(default=None, index=True)
    admitted_origin: str | None = None
    latency_ms: float = 0.0
    reason: str = ""
    decision_json: str


class ConfirmationRecord(SQLModel, table=True):
    """Persisted user confirmation request with timeout -> default-deny state."""

    confirmation_id: str = Field(primary_key=True)
    created_at: datetime = Field(default_factory=_utc_now, index=True)
    expires_at: datetime = Field(index=True)
    session_id: str = Field(index=True)
    effective_type: str
    target: str | None = None
    target_origin: str | None = None
    reason: str
    critic_reason: str | None = None
    status: str = Field(default="pending", index=True)
    admit_as_readable: bool = False
    admit_as_writable: bool = False
    rule_ids_json: str = "[]"
    evidence_chunk_ids_json: str = "[]"
    resolved_at: datetime | None = None


_ENGINE: Engine | None = None
_ENGINE_URL: str | None = None


def create_db_engine(db_url: str | None = None) -> Engine:
    """Create a SQLite/SQLModel engine configured for FastAPI concurrency."""
    url = db_url or os.environ.get("AGENTGUARD_DB_URL", "sqlite:///./agentguard.db")
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args)


def get_engine() -> Engine:
    """Return a cached SQLModel engine, refreshing if AGENTGUARD_DB_URL changed."""
    global _ENGINE, _ENGINE_URL
    current_url = os.environ.get("AGENTGUARD_DB_URL", "sqlite:///./agentguard.db")
    if _ENGINE is None or current_url != _ENGINE_URL:
        _ENGINE = create_db_engine(current_url)
        _ENGINE_URL = current_url
    return _ENGINE


def init_db(engine: Engine | None = None) -> None:
    """Create all SQLModel tables if they do not exist."""
    SQLModel.metadata.create_all(engine or get_engine())


def get_session() -> Generator[Session]:
    """FastAPI dependency yielding a scoped SQLModel Session."""
    with Session(get_engine()) as session:
        yield session
