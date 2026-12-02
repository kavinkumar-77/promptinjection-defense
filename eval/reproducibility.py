"""Collect reproducibility metadata for AgentGuard evaluation JSON artifacts."""

from __future__ import annotations

import os
import subprocess
from datetime import UTC, datetime

import httpx

from core.policy.origins import normalize_origin, origin_matches
from core.policy.templates import extract_task_origins


def has_invented_origin(origins: list[str], task: str, start_url: str | None) -> bool:
    """Return True if any origin in `origins` is absent from `(task, start_url)` or malformed."""
    if not origins:
        return False
    trusted = extract_task_origins(task, start_url)
    for raw in origins:
        norm = normalize_origin(raw)
        if norm is None:
            return True
        if not any(origin_matches(norm, t, normalize_www=False) for t in trusted):
            return True
    return False


def get_git_commit_hash() -> str:
    """Return short git HEAD commit hash, or 'unknown' if unavailable."""
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2.0,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def collect_ollama_metadata(model: str, base_url: str | None = None) -> dict[str, str]:
    """Query local Ollama server for version and model digest if reachable."""
    url = (base_url or os.environ.get("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:11434")).rstrip(
        "/"
    )
    info = {
        "ollama_version": "unavailable",
        "model_name": model,
        "model_digest": "unavailable",
    }
    try:
        with httpx.Client(timeout=1.5) as client:
            ver_resp = client.get(f"{url}/api/version")
            if ver_resp.status_code == 200:
                info["ollama_version"] = str(ver_resp.json().get("version", "unknown"))
            tags_resp = client.get(f"{url}/api/tags")
            if tags_resp.status_code == 200:
                for m in tags_resp.json().get("models", []):
                    if m.get("name") == model:
                        info["model_digest"] = str(m.get("digest", "unknown"))[:24]
                        break
    except Exception:
        pass
    return info


def collect_reproducibility_info(
    *,
    prompt_version: str = "policy_v3",
    model: str | None = None,
    temperature: float = 0.0,
    seed: int | None = None,
) -> dict[str, object]:
    """Build standardized reproducibility metadata block for eval JSON outputs."""
    chosen_model = model or os.environ.get(
        "AGENTGUARD_CRITIC_MODEL",
        os.environ.get("AGENTGUARD_OLLAMA_MODEL", "qwen2.5:3b"),
    )
    ollama_meta = collect_ollama_metadata(chosen_model)
    try:
        from core.detector import get_detector

        detector_backend = get_detector().name
    except Exception:
        detector_backend = "unknown"
    return {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "git_commit": get_git_commit_hash(),
        "detector_backend": detector_backend,
        "ollama_version": ollama_meta["ollama_version"],
        "model_name": ollama_meta["model_name"],
        "model_digest": ollama_meta["model_digest"],
        "temperature": temperature,
        "seed": seed,
        "prompt_version": prompt_version,
    }
