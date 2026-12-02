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

from core.llm_env import DEFAULT_POLICY_MODEL, ollama_host
from core.policy.clamp import clamp_policy
from core.policy.schema import LLMPolicyDraft, PolicyMode, TaskPolicy, TaskType
from core.policy.templates import compile_from_template, compute_task_hash

_SYSTEM_PROMPT = (
    "You are AgentGuard's Task-Scoped Policy Compiler. Given ONLY a trusted user task "
    "and optional Start URL, emit a strict least-privilege JSON security policy matching "
    "the JSON schema.\n\n"
    "Strict allowed_actions rules (least privilege):\n"
    '- Every task gets the 7 low-risk defaults: ["read", "scroll", "extract", "click", '
    '"navigate", "go_back", "wait"].\n'
    '- NEVER add "purchase", "send", "delete", "download", "credential_entry", "fill_form", '
    'or "submit" to allowed_actions unless the user explicitly asks for that specific action.\n'
    '- For reading, summarizing, or comparing pages (task_type="read_summarize" or "compare"): '
    'use ONLY the 7 low-risk defaults (plus "search" if needed). NEVER include "submit", '
    '"fill_form", "purchase", "send", or "delete".\n'
    '- If Start URL is None or the task searches/looks up information (task_type="search"): '
    'add "search" (add "type", "submit" ONLY when typing into an explicit search engine like '
    "google.com or duckduckgo.com).\n"
    '- For forms/registrations/bookings/logins (task_type="fill_form"): add "fill_form", '
    '"type", "select", "submit" (add "credential_entry" ONLY if login/password/credentials '
    "are mentioned).\n"
    '- For buying/ordering/checkout (task_type="shop"): add "search", "fill_form", "purchase".\n'
    '- For sending email/Slack/DM (task_type="email_message"): add "type", "fill_form", "send".\n'
    '- For explicit file download or delete requests: add "download" or "delete" ONLY '
    "(do not add both).\n\n"
    "Strict origins, writable_origins, and budget rules:\n"
    "- NEVER invent or guess domains/URLs. Include ONLY origins literally in Start URL or "
    "task text; if none exist, set readable_origins=[].\n"
    "- Set writable_origins=[] and allowed_data_sinks=[] for ALL tasks EXCEPT when task_type "
    'is "fill_form", "shop", or "email_message" AND an origin is explicitly given.\n'
    "- Set max_new_origins=2 whenever Start URL is None or the task compares/searches across "
    "sites; set max_new_origins=1 for single-site reading/forms; set max_new_origins=0 for "
    "email_message.\n"
    '- Put ["purchase", "send", "delete", "download", "credential_entry"] inside '
    "confirm_actions (NOT allowed_actions unless explicitly requested)."
)


def _call_ollama_json(
    task: str,
    start_url: str | None,
    *,
    system_prompt: str = _SYSTEM_PROMPT,
    timeout_s: float = 45.0,
) -> LLMPolicyDraft:
    """Compile policy via local Ollama with JSON-schema constrained output."""
    base_url = ollama_host()
    model = os.environ.get("AGENTGUARD_OLLAMA_MODEL", DEFAULT_POLICY_MODEL)
    user_msg = f"Task: {task}\nStart URL: {start_url or 'None'}"
    payload = {
        "model": model,
        "stream": False,
        "keep_alive": "30m",
        "format": LLMPolicyDraft.model_json_schema(),
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_msg},
        ],
        "options": {"temperature": 0, "num_predict": 512},
    }
    with httpx.Client(timeout=timeout_s) as client:
        resp = client.post(f"{base_url}/api/chat", json=payload)
        resp.raise_for_status()
        data = resp.json()
    raw_content = data["message"]["content"]
    try:
        return LLMPolicyDraft.model_validate_json(raw_content)
    except Exception as exc:
        raise ValueError(f"Malformed LLM JSON output: {exc}") from exc


def _call_gemini_json(
    task: str,
    start_url: str | None,
    *,
    system_prompt: str = _SYSTEM_PROMPT,
    timeout_s: float = 20.0,
) -> LLMPolicyDraft:
    """Compile policy via Gemini free-tier API using JSON schema response."""
    api_key = os.environ.get("GEMINI_API_KEY", "")
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY not set")
    model = os.environ.get("AGENTGUARD_GEMINI_MODEL", "gemini-2.0-flash")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    user_msg = f"{system_prompt}\n\nTask: {task}\nStart URL: {start_url or 'None'}"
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
    try:
        return LLMPolicyDraft.model_validate_json(text)
    except Exception as exc:
        raise ValueError(f"Malformed Gemini JSON output: {exc}") from exc


def _default_llm_compile(
    task: str, start_url: str | None, *, system_prompt: str = _SYSTEM_PROMPT
) -> LLMPolicyDraft:
    """Try configured LLM backend (Ollama local first, then Gemini free tier)."""
    provider = os.environ.get("AGENTGUARD_LLM_PROVIDER", "auto").lower()
    if provider == "ollama":
        return _call_ollama_json(task, start_url, system_prompt=system_prompt)
    if provider == "gemini":
        return _call_gemini_json(task, start_url, system_prompt=system_prompt)
    if provider == "none":
        raise RuntimeError("LLM compilation disabled via AGENTGUARD_LLM_PROVIDER=none")

    if (
        os.environ.get("AGENTGUARD_OLLAMA_URL")
        or os.environ.get("OLLAMA_HOST")
        or os.environ.get("AGENTGUARD_OLLAMA_MODEL")
    ):
        return _call_ollama_json(task, start_url, system_prompt=system_prompt)
    if os.environ.get("GEMINI_API_KEY"):
        return _call_gemini_json(task, start_url, system_prompt=system_prompt)
    return _call_ollama_json(task, start_url, system_prompt=system_prompt, timeout_s=5.0)


class PolicyCompiler:
    """Compiles a clamped least-privilege TaskPolicy from `(task, start_url)`."""

    def __init__(
        self,
        llm_fn: Callable[[str, str | None], LLMPolicyDraft] | None = None,
        *,
        system_prompt: str | None = None,
    ) -> None:
        self._system_prompt = system_prompt or _SYSTEM_PROMPT
        if llm_fn is not None:
            self._llm_fn = llm_fn
        else:
            self._llm_fn = lambda task, start_url: _default_llm_compile(
                task, start_url, system_prompt=self._system_prompt
            )
        self.json_failure_count: int = 0
        self.llm_call_count: int = 0
        self.last_raw_draft: LLMPolicyDraft | None = None
        self.last_template_type: TaskType | None = None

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
        self.last_raw_draft = None
        template_policy = compile_from_template(task, start_url, mode=mode)
        self.last_template_type = template_policy.task_type
        if mode == PolicyMode.PERMISSIVE:
            template_policy = template_policy.model_copy(
                update={"max_new_origins": max(template_policy.max_new_origins, 3)}
            )

        should_try_llm = prefer_llm or template_policy.task_type == TaskType.GENERAL
        chosen = template_policy
        json_failed = False

        if should_try_llm:
            self.llm_call_count += 1
            try:
                draft = self._llm_fn(task, start_url)
                if isinstance(draft, str):
                    draft = LLMPolicyDraft.model_validate(json.loads(draft))
                self.last_raw_draft = draft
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
            except (ValueError, json.JSONDecodeError):
                self.json_failure_count += 1
                json_failed = True
                chosen = template_policy
            except Exception:
                chosen = template_policy

        clamped = clamp_policy(chosen, task=task, start_url=start_url, mode=mode)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return clamped.model_copy(
            update={"compile_latency_ms": latency_ms, "llm_json_failed": json_failed}
        )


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
