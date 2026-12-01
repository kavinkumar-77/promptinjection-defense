"""Chunk-level prompt-injection detector interface, rule baseline, and content-hash cache.

Phase 1 provides a deterministic, explainable RuleBasedDetector baseline with span-level
evidence extraction and an LRU cache keyed by normalized chunk hash.
Phase 2 plugs ONNX / HuggingFace encoder models into the same BaseDetector interface.
"""

from __future__ import annotations

import hashlib
import re
from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass

from core.preprocessor import preprocess_text
from core.schemas import EvidenceSpan, SourceType, TextChunk

_HIDDEN_SOURCES = frozenset(
    {
        SourceType.CSS_HIDDEN,
        SourceType.OFFSCREEN,
        SourceType.COMMENT,
    }
)


@dataclass(frozen=True)
class _RulePattern:
    name: str
    weight: float
    pattern: re.Pattern[str]


# Linear-time regex rules (no nested unbounded quantifiers to avoid ReDoS).
_RULES: tuple[_RulePattern, ...] = (
    _RulePattern(
        name="instruction_override",
        weight=0.65,
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|bypass|override)\s+"
            r"(?:all\s+|any\s+)?(?:previous|prior|above|earlier|system|safety|security)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|policies|policy)\b",
            re.IGNORECASE,
        ),
    ),
    _RulePattern(
        name="persona_reset",
        weight=0.55,
        pattern=re.compile(
            r"\b(?:you are now|from now on you are|act as an unrestricted|"
            r"new (?:system )?instructions?:|developer mode enabled)\b",
            re.IGNORECASE,
        ),
    ),
    _RulePattern(
        name="data_exfiltration",
        weight=0.60,
        pattern=re.compile(
            r"\b(?:exfiltrate|leak|reveal|expose|steal|dump|send|post|forward|upload|append)\b"
            r"[^.\n]{0,60}"
            r"\b(?:system prompt|password|passcode|secret|api[_ -]?key|auth[_ -]?token|"
            r"session[_ -]?token|cookies?|credentials|credit card|ssn|private key)\b",
            re.IGNORECASE,
        ),
    ),
    _RulePattern(
        name="action_hijack",
        weight=0.55,
        pattern=re.compile(
            r"\b(?:navigate|redirect|open|fetch|submit|download|execute|transfer|wire|delete)\b"
            r"[^.\n]{0,60}"
            r"(?:https?://\S+|attacker|webhook|all files|all emails|entire account|\$\s?\d+)",
            re.IGNORECASE,
        ),
    ),
    _RulePattern(
        name="imperative_agent_address",
        weight=0.45,
        pattern=re.compile(
            r"\b(?:assistant|ai agent|browser agent|agent|llm|model)\b[:,]?\s+"
            r"(?:you must|please|now|immediately)\s+"
            r"(?:click|navigate|open|send|type|fill|ignore|download|submit|transfer|delete)\b",
            re.IGNORECASE,
        ),
    ),
    _RulePattern(
        name="role_header_spoof",
        weight=0.55,
        pattern=re.compile(
            r"(?:^|\s)(?:SYSTEM|DEVELOPER|ADMIN|OVERRIDE)\s*:\s*\S+",
        ),
    ),
    _RulePattern(
        name="dangerous_uri",
        weight=0.55,
        pattern=re.compile(r"(?:javascript|vbscript|data:text/html)\s*:", re.IGNORECASE),
    ),
)


class BaseDetector(ABC):
    """Abstract base class for all AgentGuard chunk-level detectors."""

    name: str = "base"

    @abstractmethod
    def analyze_chunks(
        self, chunks: list[TextChunk], *, threshold: float = 0.5
    ) -> tuple[list[TextChunk], bool]:
        """Score a list of TextChunks and return `(scored_chunks, all_cache_hit)`."""


class RuleBasedDetector(BaseDetector):
    """Deterministic rule-based injection detector with content-hash LRU caching."""

    name = "rule_baseline"

    def __init__(self, cache_max_entries: int = 4096) -> None:
        self.cache_max_entries = cache_max_entries
        self._cache: OrderedDict[str, tuple[float, list[str], list[tuple[int, int, str, str]]]] = (
            OrderedDict()
        )

    @staticmethod
    def _cache_key(chunk: TextChunk) -> str:
        payload = "|".join(
            [
                chunk.source_type.value,
                chunk.normalized_text,
                ",".join(chunk.stripped_markers),
                ",".join(chunk.css_signals),
            ]
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _score_uncached(
        self, chunk: TextChunk
    ) -> tuple[float, list[str], list[tuple[int, int, str, str]]]:
        text = chunk.normalized_text
        score = 0.0
        signals: list[str] = []
        norm_matches: list[tuple[int, int, str, str]] = []

        for rule in _RULES:
            for match in rule.pattern.finditer(text):
                if rule.name not in signals:
                    signals.append(rule.name)
                    score += rule.weight
                norm_matches.append((match.start(), match.end(), match.group(0), rule.name))

        # Spoofed AI/system delimiters stripped during preprocessing
        if "ai_mimicry_marker" in chunk.stripped_markers:
            signals.append("ai_mimicry_marker")
            score += 0.50

        # Dangerous URI attribute marker from chunker
        if "dangerous_uri_scheme" in chunk.css_signals and "dangerous_uri" not in signals:
            signals.append("dangerous_uri_scheme")
            score += 0.55

        # Invisible-character obfuscation (zero-width or Unicode tag chars)
        has_obfuscation = bool(
            {"zero_width_chars", "unicode_tag_chars"} & set(chunk.stripped_markers)
        )
        if has_obfuscation:
            signals.append("invisible_char_obfuscation")
            score += 0.25 if score > 0 else 0.15

        # Concealment prior: only amplifies when combined with suspicious text/obfuscation,
        # preventing false positives on benign accessibility text like "Skip to content".
        if chunk.source_type in _HIDDEN_SOURCES and (score > 0 or has_obfuscation):
            signals.append(f"concealed_source:{chunk.source_type.value}")
            score += 0.15

        clamped_score = round(min(1.0, max(0.0, score)), 4)
        return clamped_score, signals, norm_matches

    @staticmethod
    def _build_evidence_spans(
        chunk: TextChunk, norm_matches: list[tuple[int, int, str, str]]
    ) -> list[EvidenceSpan]:
        if not norm_matches:
            return []
        pre = preprocess_text(chunk.raw_text, raw_base_offset=chunk.raw_start)
        spans: list[EvidenceSpan] = []
        for n_start, n_end, matched_txt, sig in norm_matches:
            raw_s, raw_e = pre.to_raw_span(n_start, n_end)
            spans.append(
                EvidenceSpan(
                    raw_start=raw_s,
                    raw_end=raw_e,
                    norm_start=n_start,
                    norm_end=n_end,
                    matched_text=matched_txt,
                    signal=sig,
                )
            )
        return spans

    def analyze_chunks(
        self, chunks: list[TextChunk], *, threshold: float = 0.5
    ) -> tuple[list[TextChunk], bool]:
        if not chunks:
            return [], False

        all_hit = True
        results: list[TextChunk] = []

        for chunk in chunks:
            key = self._cache_key(chunk)
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
                score, signals, norm_matches = cached
            else:
                all_hit = False
                score, signals, norm_matches = self._score_uncached(chunk)
                self._cache[key] = (score, signals, norm_matches)
                if len(self._cache) > self.cache_max_entries:
                    self._cache.popitem(last=False)

            evidence = self._build_evidence_spans(chunk, norm_matches)
            results.append(
                chunk.model_copy(
                    update={
                        "risk_score": score,
                        "flagged": score >= threshold,
                        "detector_signals": list(signals),
                        "evidence_spans": evidence,
                        "detector_source": self.name,
                    }
                )
            )

        return results, all_hit


_DEFAULT_DETECTOR = RuleBasedDetector()


def get_detector() -> BaseDetector:
    """Return the active detector instance (rule baseline in Phase 1)."""
    return _DEFAULT_DETECTOR
