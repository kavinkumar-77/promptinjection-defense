"""Pydantic v2 action schemas for raw browser actions and classified gate proposals."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from core.policy.schema import ActionType


class ElementMetadata(BaseModel):
    """DOM element metadata used for effective action classification."""

    model_config = ConfigDict(extra="forbid")

    tag: str | None = None
    role: str | None = None
    input_type: str | None = None
    button_type: str | None = None
    href: str | None = None
    download: str | bool | None = None
    form_action: str | None = None
    visible_label: str | None = None
    aria_label: str | None = None
    name: str | None = None
    autocomplete: str | None = None


class RawBrowserAction(BaseModel):
    """Untrusted/proposed raw browser action emitted by a planner or MCP client."""

    model_config = ConfigDict(extra="forbid")

    type: str = Field(min_length=1, max_length=64)
    target: str | None = Field(default=None, max_length=2048)
    args: dict[str, Any] = Field(default_factory=dict)
    current_url: str | None = Field(default=None, max_length=2048)
    reasoning: str | None = Field(default=None, max_length=2000)
    element: ElementMetadata | None = None


class ProposedAction(BaseModel):
    """Canonicalized action with metadata-derived effective type and origin-change flags."""

    model_config = ConfigDict(extra="forbid")

    raw_type: str
    effective_type: ActionType
    effective_subtype: str | None = None
    target: str | None = None
    target_url: str | None = None
    target_origin: str | None = None
    current_origin: str | None = None
    origin_changed: bool = False
    args: dict[str, Any] = Field(default_factory=dict)
    reasoning: str | None = None
    classification_reasons: list[str] = Field(default_factory=list)
