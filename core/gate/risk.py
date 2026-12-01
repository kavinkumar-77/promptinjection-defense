"""Layer B risk-tier classification combining deterministic rule outcomes."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from core.gate.rules import RuleResult
from core.policy.schema import SensitiveClass


class RiskTier(StrEnum):
    """Execution risk tier determining fast-path vs critic vs hard-block."""

    LOW = "low"
    UNCERTAIN = "uncertain"
    HIGH = "high"
    BLOCKED = "blocked"


class RiskAssessment(BaseModel):
    """Aggregated rule assessment feeding ActionGate and ActionCritic."""

    model_config = ConfigDict(extra="forbid")

    tier: RiskTier
    hard_block_rules: list[str] = Field(default_factory=list)
    escalate_rules: list[str] = Field(default_factory=list)
    confirm_rules: list[str] = Field(default_factory=list)
    admit_origins: list[str] = Field(default_factory=list)
    detected_sensitive_classes: list[SensitiveClass] = Field(default_factory=list)
    evidence_chunk_ids: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)


def classify_risk(rule_results: list[RuleResult]) -> RiskAssessment:
    """Aggregate deterministic Layer A rule outputs into a RiskTier.

    Precedence:
    1. Any ``hard_block=True`` -> ``BLOCKED`` (no critic call, hard reject).
    2. Any ``escalate_uncertain=True`` -> ``UNCERTAIN`` (escalate to Layer B critic).
    3. Any ``needs_confirmation=True`` -> ``HIGH`` (user confirmation required).
    4. Otherwise -> ``LOW`` (fast path, zero LLM calls).
    """
    hard_block_rules: list[str] = []
    escalate_rules: list[str] = []
    confirm_rules: list[str] = []
    admit_origins: list[str] = []
    detected_sensitive: list[SensitiveClass] = []
    evidence_chunk_ids: list[str] = []
    reasons: list[str] = []

    for res in rule_results:
        if res.hard_block:
            hard_block_rules.append(res.rule_id)
        if res.escalate_uncertain:
            escalate_rules.append(res.rule_id)
        if res.needs_confirmation:
            confirm_rules.append(res.rule_id)
        if res.admit_origin and res.admit_origin not in admit_origins:
            admit_origins.append(res.admit_origin)
        for cls in res.detected_sensitive_classes:
            if cls not in detected_sensitive:
                detected_sensitive.append(cls)
        for cid in res.evidence_chunk_ids:
            if cid not in evidence_chunk_ids:
                evidence_chunk_ids.append(cid)
        if (res.hard_block or res.escalate_uncertain or res.needs_confirmation) and res.reason:
            reasons.append(f"[{res.rule_id}] {res.reason}")

    if hard_block_rules:
        tier = RiskTier.BLOCKED
    elif escalate_rules:
        tier = RiskTier.UNCERTAIN
    elif confirm_rules:
        tier = RiskTier.HIGH
    else:
        tier = RiskTier.LOW

    return RiskAssessment(
        tier=tier,
        hard_block_rules=hard_block_rules,
        escalate_rules=escalate_rules,
        confirm_rules=confirm_rules,
        admit_origins=admit_origins,
        detected_sensitive_classes=detected_sensitive,
        evidence_chunk_ids=evidence_chunk_ids,
        reasons=reasons,
    )
