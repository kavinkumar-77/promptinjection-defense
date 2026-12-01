"""Confirmation lifecycle manager with strict timeout -> default-deny semantics."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Literal

from core.gate.action import ProposedAction
from core.gate.session import GateSession, PendingConfirmation


class ConfirmationManager:
    """Tracks pending user confirmations with automatic timeout -> deny."""

    def __init__(self, *, default_ttl_seconds: float = 300.0) -> None:
        self.default_ttl_seconds = default_ttl_seconds
        self._records: dict[str, PendingConfirmation] = {}

    def register(self, confirmation: PendingConfirmation) -> PendingConfirmation:
        """Store an existing PendingConfirmation record."""
        self._records[confirmation.confirmation_id] = confirmation
        return confirmation

    def create(
        self,
        gate_session: GateSession,
        action: ProposedAction,
        reason: str,
        *,
        rule_ids: list[str] | None = None,
        evidence_chunk_ids: list[str] | None = None,
        critic_reason: str | None = None,
        admit_as_readable: bool = False,
        admit_as_writable: bool = False,
        ttl_seconds: float | None = None,
        now: datetime | None = None,
    ) -> PendingConfirmation:
        """Create and register a PendingConfirmation linked to a GateSession."""
        ts = now or datetime.now(UTC)
        ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        pending = PendingConfirmation(
            confirmation_id=f"conf_{uuid.uuid4().hex[:12]}",
            session_id=gate_session.session_id,
            effective_type=action.effective_type.value,
            target=action.target,
            target_origin=action.target_origin,
            reason=reason,
            rule_ids=list(rule_ids or []),
            evidence_chunk_ids=list(evidence_chunk_ids or []),
            critic_reason=critic_reason,
            status="pending",
            created_at=ts,
            expires_at=ts + timedelta(seconds=ttl),
            admit_as_readable=admit_as_readable,
            admit_as_writable=admit_as_writable,
        )
        self._records[pending.confirmation_id] = pending
        gate_session.register_confirmation(pending)
        return pending

    def expire_stale(self, now: datetime | None = None) -> int:
        """Transition all expired pending confirmations to 'timed_out' (default-deny)."""
        ts = now or datetime.now(UTC)
        changed = 0
        for rec in self._records.values():
            if rec.status == "pending" and rec.is_expired(ts):
                rec.status = "timed_out"
                changed += 1
        return changed

    def get(
        self, confirmation_id: str, *, now: datetime | None = None
    ) -> PendingConfirmation | None:
        """Retrieve a confirmation record after expiring stale entries."""
        self.expire_stale(now)
        return self._records.get(confirmation_id)

    def list_confirmations(
        self,
        *,
        session_id: str | None = None,
        status: Literal["pending", "approved", "denied", "timed_out"] | None = None,
        now: datetime | None = None,
    ) -> list[PendingConfirmation]:
        """List confirmations newest-first after updating expired entries."""
        self.expire_stale(now)
        items = list(self._records.values())
        if session_id is not None:
            items = [item for item in items if item.session_id == session_id]
        if status is not None:
            items = [item for item in items if item.status == status]
        items.sort(key=lambda item: item.created_at, reverse=True)
        return items

    def resolve(
        self,
        confirmation_id: str,
        *,
        approved: bool,
        gate_session: GateSession | None = None,
        now: datetime | None = None,
    ) -> PendingConfirmation:
        """Approve or deny a pending confirmation. Expired requests always become 'timed_out'."""
        rec = self.get(confirmation_id, now=now)
        if rec is None:
            raise KeyError(f"Confirmation '{confirmation_id}' not found")
        if rec.status != "pending":
            return rec

        if approved:
            rec.status = "approved"
            if gate_session is not None and gate_session.session_id == rec.session_id:
                gate_session.approved_actions.add(rec.confirmation_id)
                gate_session.approved_actions.add(
                    approval_signature(str(rec.effective_type), rec.target_origin)
                )
                if rec.admit_as_readable and rec.target_origin:
                    gate_session.admit_readable_origin(rec.target_origin)
                if rec.admit_as_writable and rec.target_origin:
                    gate_session.admit_writable_origin(rec.target_origin)
        else:
            rec.status = "denied"

        if gate_session is not None and gate_session.session_id == rec.session_id:
            gate_session.pending_confirmations[rec.confirmation_id] = rec
        return rec


def approval_signature(effective_type: str, target_origin: str | None) -> str:
    """Stable session approval key for matching approved actions on retry."""
    return f"{effective_type}::{target_origin or ''}"


def prompt_terminal_confirmation(
    pending: PendingConfirmation,
    *,
    input_fn: Callable[[str], str] = input,
) -> bool:
    """Prompt an interactive terminal operator for explicit yes/no confirmation (default-deny)."""
    prompt = (
        f"[AgentGuard Confirmation {pending.confirmation_id}] "
        f"action={pending.effective_type.value} origin={pending.target_origin or 'N/A'} "
        f"reason={pending.reason}\nApprove? [y/N]: "
    )
    try:
        answer = input_fn(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in {"y", "yes"}
