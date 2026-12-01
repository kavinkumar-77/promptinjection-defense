"""Task-Scoped Policy Compiler for AgentGuard v2 (Contribution 1)."""

from core.policy.clamp import ALWAYS_CONFIRM_ACTIONS, clamp_policy
from core.policy.compiler import PolicyCompiler, compile
from core.policy.origins import is_punycode_or_non_ascii_idn, normalize_origin, origin_matches
from core.policy.schema import (
    ActionType,
    PolicyCompileRequest,
    PolicyMode,
    SensitiveClass,
    TaskPolicy,
    TaskType,
)
from core.policy.templates import compile_from_template, extract_task_origins

__all__ = [
    "ALWAYS_CONFIRM_ACTIONS",
    "ActionType",
    "PolicyCompileRequest",
    "PolicyCompiler",
    "PolicyMode",
    "SensitiveClass",
    "TaskPolicy",
    "TaskType",
    "clamp_policy",
    "compile",
    "compile_from_template",
    "extract_task_origins",
    "is_punycode_or_non_ascii_idn",
    "normalize_origin",
    "origin_matches",
]
