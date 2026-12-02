"""Unit tests for the single shared Ollama endpoint resolver."""

from __future__ import annotations

import subprocess
from pathlib import Path

from core.llm_env import (
    DEFAULT_OLLAMA_HOST,
    normalize_ollama_host,
    ollama_host,
    ollama_models_endpoint,
)


def test_default_host_when_environment_is_empty(monkeypatch):
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    monkeypatch.delenv("AGENTGUARD_OLLAMA_URL", raising=False)
    assert ollama_host() == DEFAULT_OLLAMA_HOST
    assert ollama_host() == "http://127.0.0.1:11434"


def test_ollama_host_accepts_host_port_and_strips_scheme_less_value(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_OLLAMA_URL", raising=False)
    monkeypatch.setenv("OLLAMA_HOST", "127.0.0.1:11435")
    assert ollama_host() == "http://127.0.0.1:11435"


def test_ollama_host_normalizes_full_url_and_trailing_slash(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_OLLAMA_URL", raising=False)
    monkeypatch.setenv("OLLAMA_HOST", "https://gpu-box.local:11434/")
    assert ollama_host() == "https://gpu-box.local:11434"


def test_bind_all_address_is_mapped_to_loopback(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_OLLAMA_URL", raising=False)
    monkeypatch.setenv("OLLAMA_HOST", "0.0.0.0:11435")
    assert ollama_host() == "http://127.0.0.1:11435"


def test_explicit_project_override_wins(monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:11435")
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", "localhost:9999")
    assert ollama_host() == "http://localhost:9999"


def test_explicit_argument_wins_over_environment(monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:11435")
    assert ollama_host("http://127.0.0.1:11434") == "http://127.0.0.1:11434"


def test_blank_explicit_argument_falls_back_to_environment(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_OLLAMA_URL", raising=False)
    monkeypatch.setenv("OLLAMA_HOST", "127.0.0.1:11435")
    assert ollama_host("  ") == "http://127.0.0.1:11435"


def test_normalize_empty_value_returns_default():
    assert normalize_ollama_host(None) == DEFAULT_OLLAMA_HOST
    assert normalize_ollama_host("   ") == DEFAULT_OLLAMA_HOST


def test_models_endpoint_uses_resolved_host(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_OLLAMA_URL", raising=False)
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:11435")
    assert ollama_models_endpoint() == "http://127.0.0.1:11435/api/tags"


def test_check_env_script_is_valid_bash():
    script = Path(__file__).resolve().parents[1] / "scripts" / "check_env.sh"
    assert script.exists()
    result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
