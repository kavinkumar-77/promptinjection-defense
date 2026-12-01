"""Task-Scoped Policy Compiler orchestrating templates, JSON-schema LLM compilation, and clamping.

CRITICAL SECURITY INVARIANT:
  `compile(task, start_url)` MUST NEVER accept page content, DOM chunks, or untrusted HTML.
  Policies are derived exclusively from the trusted user task (+ optional start_url) and
  clamped deterministically by `clamp_policy()`.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable

import httpx

from core.policy.clamp import clamp_policy
from core.policy.schema import LLMPolicyDraft, PolicyMode, TaskPolicy, TaskType
from core.policy.templates import compile_from_template, compute_task_hash

_SYSTEM_PROMPT = (
    "You are AgentGuard's Task-Scoped Policy Compiler. Given ONLY a trusted user task "
    "and optional start URL, emit a strict least-privilege JSON security policy matching "
    "the provided JSON schema. Never include wildcards. Only include origins explicitly "
    "implied by the task or start URL. Keep writable_origins and allowed_data_sinks empty "
    "for read-only/comparison tasks."
)


def _call_ollama_json(task: str, start_url: str | None, timeout_s: float = 15.0) -> LLMPolicyDraft:
    """Compile policy via local Ollama with JSON-schema constrained output."""
    base_url = os.environ.get("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    model = os.environ.get("AGENTGUARD_OLLAMA_MODEL", "qwen2.5:3b")
    user_msg = f"Task: {task}\nStart URL: {start_url or 'None'}"
    payload = {
        "model": model,
        "stream": False,
        "format": LLMPolicyDraft.model_json_schema(),
        "messages": [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
        ],
        "options": {"temperature": 0},
    }
    with httpx.Client(timeout=timeout_s) as client:
        resp = client.post(f"{base_url}/api/chat", json=payload)
        resp.raise_for_status()
        data = resp.json()
    raw_content = data["message"]["content"]
    return LLMPolicyDraft.model_validate_json(raw_content)


def _call_gemini_json(task: str, start_url: str | None, timeout_s: float = 15.0) -> LLMPolicyDraft:
    """Compile policy via Gemini free-tier API using JSON schema response."""
    api_key = os.environ.get("GEMINI_API_KEY", "")
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY not set")
    model = os.environ.get("AGENTGUARD_GEMINI_MODEL", "gemini-2.0-flash")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    user_msg = f"{_SYSTEM_PROMPT}\n\nTask: {task}\nStart URL: {start_url or 'None'}"
    payload = {
        "contents": [{"parts": [{"text": user_msg}]}],
        "generationConfig": {
            "temperature": 0,
            "responseMimeType": "application/json",
            "responseSchema": LLMPolicyDraft.model_json_schema(),
        },
    }
    with httpx.Client(timeout=timeout_s) as client:
        resp = client.post(url, params={"key": api_key}, json=payload)
        resp.raise_for_status()
        data = resp.json()
    text = data["candidates"][0]["content"]["parts"][0]["text"]
    return LLMPolicyDraft.model_validate_json(text)


def _default_llm_compile(task: str, start_url: str | None) -> LLMPolicyDraft:
    """Try configured LLM backend (Ollama local first, then Gemini free tier)."""
    provider = os.environ.get("AGENTGUARD_LLM_PROVIDER", "auto").lower()
    if provider == "ollama":
        return _call_ollama_json(task, start_url)
    if provider == "gemini":
        return _call_gemini_json(task, start_url)
    if provider == "none":
        raise RuntimeError("LLM compilation disabled via AGENTGUARD_LLM_PROVIDER=none")

    # Auto mode: try local Ollama if configured/running, else Gemini if key present
    if os.environ.get("AGENTGUARD_OLLAMA_URL") or os.environ.get("AGENTGUARD_OLLAMA_MODEL"):
        return _call_ollama_json(task, start_url)
    if os.environ.get("GEMINI_API_KEY"):
        return _call_gemini_json(task, start_url)
    return _call_ollama_json(task, start_url, timeout_s=1.5)


class PolicyCompiler:
    """Compiles a clamped least-privilege TaskPolicy from `(task, start_url)`."""

    def __init__(
        self,
        llm_fn: Callable[[str, str | None], LLMPolicyDraft] | None = None,
    ) -> None:
        self._llm_fn = llm_fn or _default_llm_compile

    def compile(
        self,
        task: str,
        start_url: str | None = None,
        *,
        prefer_llm: bool = False,
        mode: PolicyMode = PolicyMode.BALANCED,
    ) -> TaskPolicy:
        """Compile a validated, globally clamped TaskPolicy from task + optional start_url."""
        if not task or not task.strip():
            raise ValueError("Task description cannot be empty")

        t0 = time.perf_counter()
        template_policy = compile_from_template(task, start_url, mode=mode)
        if mode == PolicyMode.PERMISSIVE:
            # Permissive mode allows broader origin discovery before clamping to ceiling=5
            template_policy = template_policy.model_copy(
                update={"max_new_origins": max(template_policy.max_new_origins, 3)}
            )

        # Try templates first when a specific template matches and prefer_llm is False.
        # For TaskType.GENERAL (novel tasks) or when prefer_llm=True, attempt JSON-schema LLM
        # compilation and fall back cleanly to the template policy on any error/unavailability.
        should_try_llm = prefer_llm or template_policy.task_type == TaskType.GENERAL
        chosen = template_policy

        if should_try_llm:
            try:
                draft = self._llm_fn(task, start_url)
                if isinstance(draft, str):
                    draft = LLMPolicyDraft.model_validate(json.loads(draft))
                task_hash = compute_task_hash(task, start_url, mode)
                chosen = TaskPolicy(
                    policy_id=f"pol_{task_hash[:12]}",
                    task_hash=task_hash,
                    mode=mode,
                    task_type=draft.task_type,
                    allowed_actions=draft.allowed_actions,
                    readable_origins=draft.readable_origins,
                    writable_origins=draft.writable_origins,
                    allowed_data_sinks=draft.allowed_data_sinks,
                    sensitive_classes=draft.sensitive_classes,
                    confirm_actions=draft.confirm_actions,
                    max_new_origins=draft.max_new_origins,
                    source="llm",
                )
            except Exception:
                chosen = template_policy

        clamped = clamp_policy(chosen, task=task, start_url=start_url, mode=mode)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return clamped.model_copy(update={"compile_latency_ms": latency_ms})


_DEFAULT_COMPILER = PolicyCompiler()


def compile(
    task: str,
    start_url: str | None = None,
    *,
    prefer_llm: bool = False,
    mode: PolicyMode = PolicyMode.BALANCED,
) -> TaskPolicy:
    """Compile a least-privilege TaskPolicy from `(task, start_url)` ONLY (never page content)."""
    return _DEFAULT_COMPILER.compile(task, start_url, prefer_llm=prefer_llm, mode=mode)
