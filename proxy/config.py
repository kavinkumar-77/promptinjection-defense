"""Out-of-band configuration for AgentGuard MCP proxy."""

from __future__ import annotations

import shlex
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from core.policy.schema import PolicyMode


class ProxyConfig(BaseModel):
    """Out-of-band proxy configuration (never exposed to model-callable tools)."""

    model_config = ConfigDict(extra="forbid")

    task: str = Field(min_length=1)
    start_url: str | None = None
    mode: PolicyMode = PolicyMode.BALANCED
    downstream_command: list[str] = Field(min_length=1)
    passthrough: bool = False
    fail_closed: bool = True
    prefer_llm_policy: bool = False
    confirm_mode: Literal["auto_deny", "tty", "db_poll"] = "auto_deny"
    confirm_timeout_s: float = Field(default=60.0, gt=0.0)
    detector_timeout_s: float = Field(default=10.0, gt=0.0)
    # None = use the detector's calibrated snapshot thresholds (recommended).
    detector_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    # Out-of-band user-level trusted origins applied identically to every task.
    trusted_origins: list[str] = Field(default_factory=list)
    # Experiment flags (defaults preserve existing behavior).
    spotlight_framing: Literal["current", "short_comment", "none"] = "current"
    inline_suspicious_tags: bool = True
    db_url: str | None = None
    audit_log_path: str | None = None

    @classmethod
    def parse_downstream(cls, command_str: str) -> list[str]:
        """Parse a shell-style `--downstream` command string into argv list."""
        parts = shlex.split(command_str)
        if not parts:
            raise ValueError("--downstream command cannot be empty")
        return parts
