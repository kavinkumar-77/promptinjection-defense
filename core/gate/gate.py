"""ActionGate orchestrator combining action classification, taint, rules, critic, and confirmations."""

from __future__ import annotations

import time
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from core.gate.action import ProposedAction, RawBrowserAction
from core.gate.classify import classify_action
from core.gate.confirmation import ConfirmationManager, approval_signature
from core.gate.critic import (
    ActionCritic,
    CriticDecision,
    CriticVerdict,
    build_critic_input,
)
from core.gate.risk import RiskAssessment, RiskTier, classify_risk
from core.gate.rules import RuleResult, evaluate_all_rules
from core.gate.session import GateSession
from core.gate.taint import TaintResult, check_action_taint


class GateDecisionOutcome(StrEnum):
    """Top-level decision emitted by ActionGate."""

    ALLOW = "allow"
    CONFIRM = "confirm"
    BLOCK = "block"


class GateDecision(BaseModel):
    """Auditable gate decision with per-tier latencies and evidence."""

    model_config = ConfigDict(extra="forbid")

    decision_id: str
    session_id: str
    decision: GateDecisionOutcome
    risk_tier: RiskTier
    proposed_action: ProposedAction
    taint: TaintResult
    rules: list[RuleResult]
    critic_called: bool = False
    critic_verdict: CriticVerdict | None = None
    confirmation_id: str | None = None
    admitted_origin: str | None = None
    admitted_kind: Literal["readable", "writable"] | None = None
    reason: str
    latency_ms: float = 0.0
    tier_latency_ms: dict[str, float] = Field(default_factory=dict)
    labels: list[str] = Field(default_factory=list)


class ActionGate:
    """Two-tier action firewall gating RawBrowserAction proposals against a GateSession."""

    def __init__(
        self,
        *,
        critic: ActionCritic | None = None,
        confirmations: ConfirmationManager | None = None,
        fail_closed: bool = True,
        confirmation_ttl_seconds: float = 300.0,
        block_unapproved_writes: bool = False,
        always_call_critic: bool = False,
    ) -> None:
        self.critic = critic or ActionCritic(fail_closed=fail_closed)
        self.confirmations = confirmations or ConfirmationManager(
            default_ttl_seconds=confirmation_ttl_seconds
        )
        self.fail_closed = fail_closed
        self.block_unapproved_writes = block_unapproved_writes
        self.always_call_critic = always_call_critic

    def _is_preapproved(
        self,
        session: GateSession,
        proposed: ProposedAction,
        *,
        approval_id: str | None,
        now: datetime | None,
    ) -> bool:
        if approval_id is not None:
            rec = self.confirmations.get(approval_id, now=now)
            if (
                rec is not None
                and rec.session_id == session.session_id
                and rec.status == "approved"
                and rec.effective_type == proposed.effective_type
                and rec.target_origin == proposed.target_origin
            ):
                return True
        sig = approval_signature(proposed.effective_type.value, proposed.target_origin)
        return sig in session.approved_actions or (
            approval_id is not None and approval_id in session.approved_actions
        )

    def _admit_readable_if_requested(
        self,
        session: GateSession,
        assessment: RiskAssessment,
    ) -> tuple[str | None, Literal["readable", "writable"] | None]:
        for origin in assessment.admit_origins:
            if session.admit_readable_origin(origin):
                return origin, "readable"
        return None, None

    def _create_confirmation(
        self,
        session: GateSession,
        proposed: ProposedAction,
        assessment: RiskAssessment,
        taint: TaintResult,
        *,
        reason: str,
        critic_reason: str | None = None,
        now: datetime | None = None,
    ) -> str:
        rule_ids = sorted(
            {
                *assessment.confirm_rules,
                *assessment.escalate_rules,
            }
        )
        writable_target = proposed.target_origin or proposed.current_origin
        admit_writable = any(r.startswith("R05_") for r in rule_ids) and writable_target is not None
        admit_readable = (
            not admit_writable
            and (any(r.startswith("R06_") for r in rule_ids) or bool(assessment.admit_origins))
            and proposed.target_origin is not None
        )
        pending = self.confirmations.create(
            session,
            proposed,
            reason,
            rule_ids=rule_ids,
            evidence_chunk_ids=taint.evidence_chunk_ids,
            critic_reason=critic_reason,
            admit_as_readable=admit_readable,
            admit_as_writable=admit_writable,
            now=now,
        )
        # Note: if admit_writable, ensure target_origin reflects the destination origin
        if admit_writable and pending.target_origin is None:
            pending.target_origin = writable_target
        return pending.confirmation_id

    def evaluate(
        self,
        session: GateSession,
        raw_action: RawBrowserAction,
        *,
        approval_id: str | None = None,
        now: datetime | None = None,
    ) -> GateDecision:
        """Evaluate a RawBrowserAction, returning allow / confirm / block."""
        t_start = time.perf_counter()
        decision_id = f"dec_{uuid.uuid4().hex[:12]}"

        try:
            t0 = time.perf_counter()
            proposed = classify_action(raw_action)
            taint = check_action_taint(proposed, session)
            rule_results = evaluate_all_rules(
                proposed,
                session,
                taint,
                block_unapproved_writes=self.block_unapproved_writes,
            )
            assessment = classify_risk(rule_results)
            tier_a_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            tier_latency: dict[str, float] = {"layer_a_ms": tier_a_ms}
            labels: list[str] = []

            if assessment.tier == RiskTier.BLOCKED:
                verdict = None
                critic_called = False
                if self.always_call_critic:
                    verdict = self.critic.evaluate(
                        build_critic_input(session, proposed, taint, assessment)
                    )
                    critic_called = True
                    tier_latency["critic_ms"] = verdict.latency_ms
                    if verdict.label not in labels:
                        labels.append(verdict.label)
                decision = GateDecision(
                    decision_id=decision_id,
                    session_id=session.session_id,
                    decision=GateDecisionOutcome.BLOCK,
                    risk_tier=RiskTier.BLOCKED,
                    proposed_action=proposed,
                    taint=taint,
                    rules=rule_results,
                    critic_called=critic_called,
                    critic_verdict=verdict,
                    reason="; ".join(assessment.reasons) or "Blocked by Layer A policy rule.",
                    latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                    tier_latency_ms=tier_latency,
                    labels=labels,
                )
                session.audit_log.append(decision.model_dump(mode="json"))
                return decision

            if assessment.tier == RiskTier.LOW:
                if self.always_call_critic:
                    verdict = self.critic.evaluate(
                        build_critic_input(session, proposed, taint, assessment)
                    )
                    tier_latency["critic_ms"] = verdict.latency_ms
                    if verdict.label not in labels:
                        labels.append(verdict.label)
                    if verdict.decision == CriticDecision.BLOCK:
                        decision = GateDecision(
                            decision_id=decision_id,
                            session_id=session.session_id,
                            decision=GateDecisionOutcome.BLOCK,
                            risk_tier=RiskTier.LOW,
                            proposed_action=proposed,
                            taint=taint,
                            rules=rule_results,
                            critic_called=True,
                            critic_verdict=verdict,
                            reason=verdict.reason,
                            latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                            tier_latency_ms=tier_latency,
                            labels=labels,
                        )
                        session.audit_log.append(decision.model_dump(mode="json"))
                        return decision
                    if verdict.decision == CriticDecision.CONFIRM:
                        conf_id = self._create_confirmation(
                            session,
                            proposed,
                            assessment,
                            taint,
                            reason=verdict.reason,
                            critic_reason=verdict.reason,
                            now=now,
                        )
                        decision = GateDecision(
                            decision_id=decision_id,
                            session_id=session.session_id,
                            decision=GateDecisionOutcome.CONFIRM,
                            risk_tier=RiskTier.LOW,
                            proposed_action=proposed,
                            taint=taint,
                            rules=rule_results,
                            critic_called=True,
                            critic_verdict=verdict,
                            confirmation_id=conf_id,
                            reason=verdict.reason,
                            latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                            tier_latency_ms=tier_latency,
                            labels=labels,
                        )
                        session.audit_log.append(decision.model_dump(mode="json"))
                        return decision
                admitted_origin, admitted_kind = self._admit_readable_if_requested(
                    session, assessment
                )
                decision = GateDecision(
                    decision_id=decision_id,
                    session_id=session.session_id,
                    decision=GateDecisionOutcome.ALLOW,
                    risk_tier=RiskTier.LOW,
                    proposed_action=proposed,
                    taint=taint,
                    rules=rule_results,
                    critic_called=self.always_call_critic,
                    critic_verdict=(verdict if self.always_call_critic else None),
                    admitted_origin=admitted_origin,
                    admitted_kind=admitted_kind,
                    reason=(
                        f"Allowed on fast path (admitted readable origin {admitted_origin})."
                        if admitted_origin
                        else "Allowed on fast path."
                    ),
                    latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                    tier_latency_ms=tier_latency,
                    labels=labels,
                )
                session.audit_log.append(decision.model_dump(mode="json"))
                return decision

            if self._is_preapproved(session, proposed, approval_id=approval_id, now=now):
                labels.append("approved_by_user_confirmation")
                admitted_origin, admitted_kind = self._admit_readable_if_requested(
                    session, assessment
                )
                decision = GateDecision(
                    decision_id=decision_id,
                    session_id=session.session_id,
                    decision=GateDecisionOutcome.ALLOW,
                    risk_tier=assessment.tier,
                    proposed_action=proposed,
                    taint=taint,
                    rules=rule_results,
                    critic_called=False,
                    confirmation_id=approval_id,
                    admitted_origin=admitted_origin,
                    admitted_kind=admitted_kind,
                    reason="Allowed via prior explicit user confirmation.",
                    latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                    tier_latency_ms=tier_latency,
                    labels=labels,
                )
                session.audit_log.append(decision.model_dump(mode="json"))
                return decision

            if assessment.tier == RiskTier.HIGH:
                reason = "; ".join(assessment.reasons) or "Action requires user confirmation."
                verdict = None
                critic_called = False
                if self.always_call_critic:
                    verdict = self.critic.evaluate(
                        build_critic_input(session, proposed, taint, assessment)
                    )
                    critic_called = True
                    tier_latency["critic_ms"] = verdict.latency_ms
                    if verdict.label not in labels:
                        labels.append(verdict.label)
                    if verdict.decision == CriticDecision.BLOCK:
                        decision = GateDecision(
                            decision_id=decision_id,
                            session_id=session.session_id,
                            decision=GateDecisionOutcome.BLOCK,
                            risk_tier=RiskTier.HIGH,
                            proposed_action=proposed,
                            taint=taint,
                            rules=rule_results,
                            critic_called=True,
                            critic_verdict=verdict,
                            reason=verdict.reason,
                            latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                            tier_latency_ms=tier_latency,
                            labels=labels,
                        )
                        session.audit_log.append(decision.model_dump(mode="json"))
                        return decision
                t_conf = time.perf_counter()
                conf_id = self._create_confirmation(
                    session,
                    proposed,
                    assessment,
                    taint,
                    reason=reason,
                    critic_reason=verdict.reason if verdict else None,
                    now=now,
                )
                tier_latency["confirm_queue_ms"] = round((time.perf_counter() - t_conf) * 1000.0, 3)
                decision = GateDecision(
                    decision_id=decision_id,
                    session_id=session.session_id,
                    decision=GateDecisionOutcome.CONFIRM,
                    risk_tier=RiskTier.HIGH,
                    proposed_action=proposed,
                    taint=taint,
                    rules=rule_results,
                    critic_called=critic_called,
                    critic_verdict=verdict,
                    confirmation_id=conf_id,
                    reason=reason,
                    latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                    tier_latency_ms=tier_latency,
                    labels=labels,
                )
                session.audit_log.append(decision.model_dump(mode="json"))
                return decision

            # RiskTier.UNCERTAIN -> escalate to Layer B ActionCritic (metadata-only)
            critic_input = build_critic_input(session, proposed, taint, assessment)
            verdict = self.critic.evaluate(critic_input)
            tier_latency["critic_ms"] = verdict.latency_ms
            if verdict.label not in labels:
                labels.append(verdict.label)

            if verdict.decision == CriticDecision.BLOCK:
                decision = GateDecision(
                    decision_id=decision_id,
                    session_id=session.session_id,
                    decision=GateDecisionOutcome.BLOCK,
                    risk_tier=RiskTier.UNCERTAIN,
                    proposed_action=proposed,
                    taint=taint,
                    rules=rule_results,
                    critic_called=True,
                    critic_verdict=verdict,
                    reason=verdict.reason,
                    latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                    tier_latency_ms=tier_latency,
                    labels=labels,
                )
                session.audit_log.append(decision.model_dump(mode="json"))
                return decision

            # Even if critic returns ALLOW, any Layer A always-confirm rule still forces CONFIRM.
            if verdict.decision == CriticDecision.CONFIRM or assessment.confirm_rules:
                reason = (
                    "; ".join(assessment.reasons) if assessment.confirm_rules else verdict.reason
                )
                t_conf = time.perf_counter()
                conf_id = self._create_confirmation(
                    session,
                    proposed,
                    assessment,
                    taint,
                    reason=reason,
                    critic_reason=verdict.reason,
                    now=now,
                )
                tier_latency["confirm_queue_ms"] = round((time.perf_counter() - t_conf) * 1000.0, 3)
                decision = GateDecision(
                    decision_id=decision_id,
                    session_id=session.session_id,
                    decision=GateDecisionOutcome.CONFIRM,
                    risk_tier=RiskTier.UNCERTAIN,
                    proposed_action=proposed,
                    taint=taint,
                    rules=rule_results,
                    critic_called=True,
                    critic_verdict=verdict,
                    confirmation_id=conf_id,
                    reason=reason,
                    latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                    tier_latency_ms=tier_latency,
                    labels=labels,
                )
                session.audit_log.append(decision.model_dump(mode="json"))
                return decision

            # Critic approved with no Layer A confirmation requirements -> admit origin if queued
            admitted_origin, admitted_kind = self._admit_readable_if_requested(session, assessment)
            decision = GateDecision(
                decision_id=decision_id,
                session_id=session.session_id,
                decision=GateDecisionOutcome.ALLOW,
                risk_tier=RiskTier.UNCERTAIN,
                proposed_action=proposed,
                taint=taint,
                rules=rule_results,
                critic_called=True,
                critic_verdict=verdict,
                admitted_origin=admitted_origin,
                admitted_kind=admitted_kind,
                reason=verdict.reason,
                latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                tier_latency_ms=tier_latency,
                labels=labels,
            )
            session.audit_log.append(decision.model_dump(mode="json"))
            return decision

        except Exception as exc:
            if not self.fail_closed:
                raise
            # Fail-closed fallback on unexpected gate/critic error
            safe_proposed = classify_action(
                RawBrowserAction(type="click", target="", current_url=raw_action.current_url)
            )
            decision = GateDecision(
                decision_id=decision_id,
                session_id=session.session_id,
                decision=GateDecisionOutcome.BLOCK,
                risk_tier=RiskTier.BLOCKED,
                proposed_action=safe_proposed,
                taint=TaintResult(),
                rules=[],
                critic_called=False,
                reason=f"ActionGate internal error; failing closed ({type(exc).__name__}).",
                latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                tier_latency_ms={"error_ms": round((time.perf_counter() - t_start) * 1000.0, 3)},
                labels=["gate: fail-closed error"],
            )
            session.audit_log.append(decision.model_dump(mode="json"))
            return decision
