"""The event vocabulary the Studio UI renders.

One event is a small JSON object. The UI switches on ``kind`` and never has to
know anything about MCP, the guard, or Ollama.
"""

from __future__ import annotations

from typing import Any

# What kind of thing happened.
RUN_STARTED = "run_started"
STEP_STARTED = "step_started"
THINKING = "thinking"
TOOL_CALL = "tool_call"
TOOL_RESULT = "tool_result"
OBSERVATION = "observation"
SCREENSHOT = "screenshot"
FRAME = "frame"
SCAN = "scan"
TAINT = "taint"
SECRET_READ = "secret_read"
GUARD = "guard"
CONFIRMATION = "confirmation"
LEAK = "leak"
FINISHED = "finished"
ERROR = "error"

EVENT_KINDS: frozenset[str] = frozenset(
    {
        RUN_STARTED,
        STEP_STARTED,
        THINKING,
        TOOL_CALL,
        TOOL_RESULT,
        OBSERVATION,
        SCREENSHOT,
        FRAME,
        SCAN,
        TAINT,
        SECRET_READ,
        GUARD,
        CONFIRMATION,
        LEAK,
        FINISHED,
        ERROR,
    }
)


def make_event(
    kind: str,
    *,
    seq: int,
    elapsed_ms: float,
    title: str,
    detail: str = "",
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build one event. Unknown kinds are a programming error, not a runtime one."""
    if kind not in EVENT_KINDS:
        raise ValueError(f"unknown studio event kind: {kind}")
    return {
        "seq": seq,
        "kind": kind,
        "elapsed_ms": round(elapsed_ms, 1),
        "title": title,
        "detail": detail,
        "data": data or {},
    }
