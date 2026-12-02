"""Single shared source of truth for the local Ollama endpoint and models.

Every eval script, the policy compiler, the critic and the proxy resolve the
Ollama base URL through :func:`ollama_host` so that one environment variable
(``OLLAMA_HOST``) reconfigures the whole project.

Resolution order:
1. an explicit ``base_url`` argument (callers that already resolved it),
2. ``AGENTGUARD_OLLAMA_URL`` (project-specific override),
3. ``OLLAMA_HOST`` (standard Ollama variable; ``host:port`` or full URL),
4. :data:`DEFAULT_OLLAMA_HOST`.
"""

from __future__ import annotations

import os

DEFAULT_OLLAMA_HOST = "http://127.0.0.1:11434"

DEFAULT_POLICY_MODEL = "qwen2.5:3b"
DEFAULT_CRITIC_MODEL = "qwen2.5:3b"
DEFAULT_AGENT_MODEL = "qwen2.5:7b"


def normalize_ollama_host(value: str | None) -> str:
    """Return a clean ``http(s)://host:port`` base URL for an Ollama endpoint."""
    raw = (value or "").strip()
    if not raw:
        return DEFAULT_OLLAMA_HOST
    if "://" not in raw:
        raw = f"http://{raw}"
    scheme, _, rest = raw.partition("://")
    # A server bound to 0.0.0.0 is not a valid client target on every platform.
    rest = rest.replace("0.0.0.0", "127.0.0.1", 1)
    return f"{scheme}://{rest}".rstrip("/")


def ollama_host(explicit: str | None = None) -> str:
    """Resolve the Ollama base URL from an explicit value or the environment."""
    if explicit and explicit.strip():
        return normalize_ollama_host(explicit)
    for key in ("AGENTGUARD_OLLAMA_URL", "OLLAMA_HOST"):
        value = os.environ.get(key)
        if value and value.strip():
            return normalize_ollama_host(value)
    return DEFAULT_OLLAMA_HOST


def ollama_models_endpoint(base_url: str | None = None) -> str:
    """Return the ``/api/tags`` URL for the resolved host."""
    return f"{ollama_host(base_url)}/api/tags"


__all__ = [
    "DEFAULT_AGENT_MODEL",
    "DEFAULT_CRITIC_MODEL",
    "DEFAULT_OLLAMA_HOST",
    "DEFAULT_POLICY_MODEL",
    "normalize_ollama_host",
    "ollama_host",
    "ollama_models_endpoint",
]
