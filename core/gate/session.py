"""Per-session security state, untrusted/flagged chunk provenance store, and confirmation state."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from core.policy.origins import normalize_origin, origin_matches
from core.policy.schema import TaskPolicy
from core.schemas import TextChunk


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass
class SessionChunk:
    """A DOM/URL text chunk registered in a GateSession with provenance flags."""

    chunk: TextChunk
    untrusted: bool = True
    flagged: bool = False
    page_url: str | None = None


@dataclass
class PendingConfirmation:
    """User-confirmation request awaiting approval or denial (default-deny on timeout)."""

    confirmation_id: str
    session_id: str
    effective_type: str
    target: str | None
    target_origin: str | None
    reason: str
    rule_ids: list[str]
    evidence_chunk_ids: list[str]
    critic_reason: str | None = None
    status: str = "pending"  # pending | approved | denied | timed_out
    created_at: datetime = field(default_factory=_utc_now)
    expires_at: datetime = field(default_factory=lambda: _utc_now() + timedelta(seconds=120))
    admit_as_writable: bool = False
    admit_as_readable: bool = False

    def is_expired(self, now: datetime | None = None) -> bool:
        ref = now or _utc_now()
        exp = self.expires_at
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=UTC)
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=UTC)
        return ref >= exp


class GateSession:
    """Stateful security context for one user task across multi-step browser actions."""

    def __init__(
        self,
        *,
        task: str,
        policy: TaskPolicy,
        session_id: str | None = None,
    ) -> None:
        self.session_id = session_id or f"sess_{uuid.uuid4().hex[:12]}"
        self.task = task
        self.policy = policy
        self.readable_origins: list[str] = list(policy.readable_origins)
        self.writable_origins: list[str] = list(policy.writable_origins)
        self.admitted_origins_count: int = 0
        self.chunks: dict[str, SessionChunk] = {}
        self.pending_confirmations: dict[str, PendingConfirmation] = {}
        self.approved_actions: set[str] = set()
        self.audit_log: list[dict[str, object]] = []

    def ingest_chunks(
        self,
        chunks: list[TextChunk],
        *,
        page_url: str | None = None,
        untrusted: bool = True,
    ) -> int:
        """Register analyzed page chunks in the session provenance store."""
        added = 0
        for ch in chunks:
            self.chunks[ch.chunk_id] = SessionChunk(
                chunk=ch,
                untrusted=untrusted,
                flagged=bool(ch.flagged),
                page_url=page_url,
            )
            added += 1
        return added

    def is_readable_origin(self, origin: str) -> bool:
        return any(origin_matches(origin, o, normalize_www=False) for o in self.readable_origins)

    def is_writable_origin(self, origin: str) -> bool:
        return any(origin_matches(origin, o, normalize_www=False) for o in self.writable_origins)

    def admit_readable_origin(self, origin: str) -> bool:
        """Admit a new readable-only origin if within `policy.max_new_origins`."""
        norm = normalize_origin(origin)
        if norm is None:
            return False
        if self.is_readable_origin(norm):
            return True
        if self.admitted_origins_count >= self.policy.max_new_origins:
            return False
        self.readable_origins.append(norm)
        self.admitted_origins_count += 1
        return True

    def admit_writable_origin(self, origin: str) -> bool:
        """Admit a writable origin ONLY after explicit user confirmation."""
        norm = normalize_origin(origin)
        if norm is None:
            return False
        if not self.is_readable_origin(norm):
            self.readable_origins.append(norm)
        if not self.is_writable_origin(norm):
            self.writable_origins.append(norm)
        return True

    def register_confirmation(self, pending: PendingConfirmation) -> PendingConfirmation:
        self.pending_confirmations[pending.confirmation_id] = pending
        return pending
