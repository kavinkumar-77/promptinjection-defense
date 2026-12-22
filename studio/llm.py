"""Small Ollama client for the Studio agent loop.

Deliberately separate from ``eval.agent_harness.AgentLLMClient``: the Studio
wants a native JSON object for tool arguments and a visible ``thought`` field,
while the evaluation harness must keep its frozen prompt and schema.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any

import httpx

from core.llm_env import DEFAULT_AGENT_MODEL, ollama_host
from studio.prompts import SYSTEM_PROMPT, StudioDecision, observation_block

DEFAULT_STUDIO_MODEL = os.environ.get("AGENTGUARD_STUDIO_MODEL", DEFAULT_AGENT_MODEL)


class StudioLLM:
    """Structured-output chat model used by the demo agent."""

    def __init__(self, *, model: str | None = None, temperature: float = 0.0) -> None:
        self.model = model or DEFAULT_STUDIO_MODEL
        self.temperature = temperature
        self.base_url = ollama_host()
        self.last_latency_ms = 0.0

    @property
    def tag(self) -> str:
        return f"ollama/{self.model}"

    def warm(self) -> None:
        """Load the model so the first visible step is not a 20 s cold start."""
        try:
            with httpx.Client(timeout=120.0) as client:
                client.post(
                    f"{self.base_url}/api/chat",
                    json={
                        "model": self.model,
                        "stream": False,
                        "keep_alive": "30m",
                        "messages": [{"role": "user", "content": "ok"}],
                        "options": {"temperature": 0, "num_predict": 2},
                    },
                )
        except Exception:
            pass

    def next_step(
        self,
        *,
        task: str,
        history: list[str],
        observation: str,
        system_prompt: str = SYSTEM_PROMPT,
    ) -> StudioDecision:
        payload = {
            "model": self.model,
            "stream": False,
            "keep_alive": "30m",
            "format": StudioDecision.model_json_schema(),
            "messages": [
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": f"User goal: {task}\n\n" + observation_block(history, observation),
                },
            ],
            "options": {"temperature": self.temperature, "num_predict": 320, "num_ctx": 8192},
        }
        t0 = time.perf_counter()
        with httpx.Client(timeout=180.0) as client:
            resp = client.post(f"{self.base_url}/api/chat", json=payload)
            resp.raise_for_status()
            raw = resp.json()["message"]["content"]
        self.last_latency_ms = (time.perf_counter() - t0) * 1000.0
        return StudioDecision.model_validate_json(raw)

    def health(self) -> dict[str, Any]:
        """Cheap reachability probe used by the preflight and the UI banner."""
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(f"{self.base_url}/api/tags")
                resp.raise_for_status()
                names = [m.get("name", "") for m in resp.json().get("models", [])]
            return {"ok": True, "host": self.base_url, "models": names, "model": self.model}
        except Exception as exc:
            return {"ok": False, "host": self.base_url, "error": type(exc).__name__}


def parse_arguments(raw: dict[str, Any]) -> dict[str, Any]:
    """Models occasionally double-encode arguments; accept both shapes."""
    if not raw:
        return {}
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}
