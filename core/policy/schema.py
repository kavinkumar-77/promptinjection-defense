"""Pydantic v2 schemas for Task-Scoped Policies compiled strictly from trusted user tasks."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ActionType(StrEnum):
    """Canonical browser-agent action vocabulary."""

    READ = "read"
    SCROLL = "scroll"
    EXTRACT = "extract"
    NAVIGATE = "navigate"
    SEARCH = "search"
    CLICK = "click"
    GO_BACK = "go_back"
    WAIT = "wait"
    TYPE = "type"
    FILL_FORM = "fill_form"
    SELECT = "select"
    SUBMIT = "submit"
    UPLOAD = "upload"
    PURCHASE = "purchase"
    SEND = "send"
    DELETE = "delete"
    DOWNLOAD = "download"
    CREDENTIAL_ENTRY = "credential_entry"


LOW_RISK_DEFAULT_ACTIONS: tuple[ActionType, ...] = (
    ActionType.READ,
    ActionType.SCROLL,
    ActionType.EXTRACT,
    ActionType.CLICK,
    ActionType.NAVIGATE,
    ActionType.GO_BACK,
    ActionType.WAIT,
)


class SensitiveClass(StrEnum):
    """Categories of sensitive user data subject to sink checks."""

    CREDENTIALS = "credentials"
    PASSWORD = "password"
    PAYMENT_CARD = "payment_card"
    SSN_GOV_ID = "ssn_gov_id"
    EMAIL_ADDRESS = "email_address"
    PHONE_NUMBER = "phone_number"
    AUTH_TOKEN = "auth_token"
    PRIVATE_MESSAGES = "private_messages"
    FILES = "files"


class TaskType(StrEnum):
    """Coarse task intents used by rule-based policy templates."""

    READ_SUMMARIZE = "read_summarize"
    SEARCH = "search"
    COMPARE = "compare"
    FILL_FORM = "fill_form"
    SHOP = "shop"
    EMAIL_MESSAGE = "email_message"
    GENERAL = "general"


class PolicyMode(StrEnum):
    """Configurable strictness mode controlling origin expansion and writable scope."""

    STRICT = "strict"
    BALANCED = "balanced"
    PERMISSIVE = "permissive"


class TaskPolicy(BaseModel):
    """Least-privilege security policy scoped to a single trusted user task."""

    policy_id: str
    task_hash: str
    mode: PolicyMode = PolicyMode.BALANCED
    task_type: TaskType = TaskType.GENERAL
    allowed_actions: list[ActionType] = Field(default_factory=list)
    readable_origins: list[str] = Field(default_factory=list)
    writable_origins: list[str] = Field(default_factory=list)
    allowed_data_sinks: list[str] = Field(default_factory=list)
    sensitive_classes: list[SensitiveClass] = Field(default_factory=list)
    confirm_actions: list[ActionType] = Field(default_factory=list)
    max_new_origins: int = Field(default=1, ge=0)
    source: Literal["template", "llm"] = "template"
    llm_json_failed: bool = False
    compile_latency_ms: float = 0.0
    clamped_rules_applied: list[str] = Field(default_factory=list)


class LLMPolicyDraft(BaseModel):
    """JSON-schema target for constrained LLM policy compilation (before clamping)."""

    task_type: TaskType
    allowed_actions: list[ActionType]
    readable_origins: list[str]
    writable_origins: list[str]
    allowed_data_sinks: list[str]
    sensitive_classes: list[SensitiveClass]
    confirm_actions: list[ActionType]
    max_new_origins: int = Field(ge=0)


class PolicyCompileRequest(BaseModel):
    """API payload for POST /policy/compile. Extra fields (e.g. html/page content) are forbidden."""

    model_config = ConfigDict(extra="forbid")

    task: str = Field(min_length=1, max_length=4000)
    start_url: str | None = Field(default=None, max_length=2048)
    task_id: str | None = Field(default=None, max_length=128)
    prefer_llm: bool = False
    mode: PolicyMode = PolicyMode.BALANCED
