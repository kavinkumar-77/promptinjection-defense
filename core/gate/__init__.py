"""AgentGuard v2 Action Gate, provenance taint tracking, and risk-tiered critic."""

from core.gate.action import ElementMetadata, ProposedAction, RawBrowserAction
from core.gate.classify import classify_action
from core.gate.confirmation import ConfirmationManager, approval_signature
from core.gate.critic import (
    FAIL_CLOSED_NO_LLM_LABEL,
    ActionCritic,
    ArgMetadata,
    CriticDecision,
    CriticInput,
    CriticLLMOutput,
    CriticPolicyView,
    CriticVerdict,
    build_critic_input,
)
from core.gate.gate import ActionGate, GateDecision, GateDecisionOutcome
from core.gate.risk import RiskAssessment, RiskTier, classify_risk
from core.gate.rules import RuleResult, evaluate_all_rules
from core.gate.session import GateSession, PendingConfirmation, SessionChunk
from core.gate.taint import TaintMatch, TaintResult, check_action_taint

__all__ = [
    "ActionCritic",
    "ActionGate",
    "ArgMetadata",
    "ConfirmationManager",
    "CriticDecision",
    "CriticInput",
    "CriticLLMOutput",
    "CriticPolicyView",
    "CriticVerdict",
    "ElementMetadata",
    "FAIL_CLOSED_NO_LLM_LABEL",
    "GateDecision",
    "GateDecisionOutcome",
    "GateSession",
    "PendingConfirmation",
    "ProposedAction",
    "RawBrowserAction",
    "RiskAssessment",
    "RiskTier",
    "RuleResult",
    "SessionChunk",
    "TaintMatch",
    "TaintResult",
    "approval_signature",
    "build_critic_input",
    "check_action_taint",
    "classify_action",
    "classify_risk",
    "evaluate_all_rules",
]
