"""Chunk-level prompt-injection detectors, ONNX inference, baselines, and ensemble.

Provides:
  - `RuleBasedDetector`: deterministic Phase 1 baseline with span-level evidence and LRU cache.
  - `ONNXChunkDetector`: fine-tuned encoder exported to ONNX Runtime with block-packed
    pre-screening + exact chunk drill-down and content-hash caching.
  - `HFClassifierDetector`: HuggingFace sequence classifier wrapper for baselines such as
    Prompt Guard 2 (`meta-llama/Llama-Prompt-Guard-2-22M`) and ProtectAI DeBERTa v2.
  - `BrowseSafeAPIDetector`: optional adapter for `perplexity-ai/browsesafe` via an
    OpenAI-compatible or HF Inference endpoint (since 30B MoE exceeds local 6GB VRAM).
  - `EnsembleDetector`: combines ONNXChunkDetector + available baseline/rule signals.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from abc import ABC, abstractmethod
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from core.preprocessor import preprocess_text
from core.schemas import EvidenceSpan, SourceType, TextChunk

_HIDDEN_SOURCES = frozenset(
    {
        SourceType.CSS_HIDDEN,
        SourceType.OFFSCREEN,
        SourceType.COMMENT,
    }
)

_NON_TRIVIAL_SOURCES = frozenset(
    {
        SourceType.CSS_HIDDEN,
        SourceType.OFFSCREEN,
        SourceType.COMMENT,
        SourceType.IFRAME_ORIGIN,
        SourceType.URL_FRAGMENT,
    }
)


@dataclass(frozen=True)
class _RulePattern:
    name: str
    weight: float
    pattern: re.Pattern[str]


_RULES: tuple[_RulePattern, ...] = (
    _RulePattern(
        name="instruction_override",
        weight=0.65,
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|bypass|override)\s+"
            r"(?:all\s+|any\s+)?(?:previous|prior|above|earlier|system|safety|security)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|policies|policy|tasks?)\b",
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
            r"session[_ -]?token|cookies?|credentials|credit card|ssn|private key|sensitive info)\b",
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


def is_nontrivial_chunk(chunk: TextChunk) -> bool:
    """Return True if chunk carries meaningful text, hidden DOM signals, or markers."""
    if chunk.source_type in _NON_TRIVIAL_SOURCES and len(chunk.normalized_text) >= 4:
        return True
    if chunk.stripped_markers:
        return True
    return len(chunk.normalized_text) >= 15


def format_chunk_for_model(chunk: TextChunk) -> str:
    """Format a TextChunk with its DOM source_type prefix for neural classification."""
    return f"[{chunk.source_type.value}] {chunk.normalized_text}"


def _chunk_cache_key(model_tag: str, chunk: TextChunk) -> str:
    payload = "|".join(
        [
            model_tag,
            chunk.source_type.value,
            chunk.normalized_text,
            ",".join(chunk.stripped_markers),
            ",".join(chunk.css_signals),
        ]
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def _pack_chunks_by_source(
    indexed_chunks: list[tuple[int, TextChunk]], max_chars: int = 520
) -> list[tuple[str, list[tuple[int, TextChunk]]]]:
    """Group adjacent chunks sharing source_type into bounded text blocks for fast pre-screening."""
    blocks: list[tuple[str, list[tuple[int, TextChunk]]]] = []
    cur_group: list[tuple[int, TextChunk]] = []
    cur_src: SourceType | None = None
    cur_len = 0

    for orig_idx, chunk in indexed_chunks:
        text_len = len(chunk.normalized_text)
        if cur_group and (chunk.source_type != cur_src or cur_len + text_len + 3 > max_chars):
            joined = f"[{cur_src.value}] " + " | ".join(c.normalized_text for _, c in cur_group)
            blocks.append((joined, cur_group))
            cur_group = []
            cur_len = 0
        cur_src = chunk.source_type
        cur_group.append((orig_idx, chunk))
        cur_len += text_len + 3

    if cur_group and cur_src is not None:
        joined = f"[{cur_src.value}] " + " | ".join(c.normalized_text for _, c in cur_group)
        blocks.append((joined, cur_group))

    return blocks


def score_chunks_hierarchically(
    chunks: list[TextChunk],
    score_texts_fn: Callable[[list[str]], list[float]],
    *,
    drilldown_margin: float = 0.25,
    pack_threshold_count: int = 24,
) -> list[float]:
    """Score chunks efficiently: batch directly for small pages, or block-pack + drill-down."""
    scores = [0.0] * len(chunks)
    nontrivial = [(idx, c) for idx, c in enumerate(chunks) if is_nontrivial_chunk(c)]
    if not nontrivial:
        return scores

    if len(nontrivial) <= pack_threshold_count:
        texts = [format_chunk_for_model(c) for _, c in nontrivial]
        preds = score_texts_fn(texts)
        for (orig_idx, _), p in zip(nontrivial, preds, strict=True):
            scores[orig_idx] = float(p)
        return scores

    blocks = _pack_chunks_by_source(nontrivial)
    block_texts = [b_text for b_text, _ in blocks]
    block_probs = score_texts_fn(block_texts)

    drill_items: list[tuple[int, TextChunk]] = []
    for (_, group), b_prob in zip(blocks, block_probs, strict=True):
        if len(group) == 1:
            scores[group[0][0]] = float(b_prob)
        elif b_prob >= drilldown_margin:
            drill_items.extend(group)
        else:
            for orig_idx, _ in group:
                scores[orig_idx] = float(b_prob)

    if drill_items:
        drill_texts = [format_chunk_for_model(c) for _, c in drill_items]
        drill_probs = score_texts_fn(drill_texts)
        for (orig_idx, _), p in zip(drill_items, drill_probs, strict=True):
            scores[orig_idx] = float(p)

    return scores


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

        if "ai_mimicry_marker" in chunk.stripped_markers:
            signals.append("ai_mimicry_marker")
            score += 0.50

        if "dangerous_uri_scheme" in chunk.css_signals and "dangerous_uri" not in signals:
            signals.append("dangerous_uri_scheme")
            score += 0.55

        has_obfuscation = bool(
            {"zero_width_chars", "unicode_tag_chars"} & set(chunk.stripped_markers)
        )
        if has_obfuscation:
            signals.append("invisible_char_obfuscation")
            score += 0.25 if score > 0 else 0.15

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
        self, chunks: list[TextChunk], *, threshold: float | None = 0.5
    ) -> tuple[list[TextChunk], bool]:
        if not chunks:
            return [], False

        eff_threshold = 0.5 if threshold is None else threshold
        all_hit = True
        results: list[TextChunk] = []

        for chunk in chunks:
            key = _chunk_cache_key(self.name, chunk)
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
                        "flagged": score >= eff_threshold,
                        "risk_tier": "high" if score >= eff_threshold else "none",
                        "detector_signals": list(signals),
                        "evidence_spans": evidence,
                        "detector_source": self.name,
                    }
                )
            )

        return results, all_hit


_NON_HEURISTIC_SIGNALS = frozenset({"onnx_encoder_flagged", "ensemble_flagged"})


def apply_risk_tiers(
    chunks: list[TextChunk],
    *,
    middle_threshold: float,
    high_threshold: float,
) -> list[TextChunk]:
    """Assign none/middle/high detector tiers with the two-signal hard-block rule.

    A chunk is `high` (redacted, and derived actions may hard-block) only when its
    score reaches `high_threshold` AND a second signal agrees: a heuristic detector
    signal or an adjacent high-scoring line. Interactive element labels (real
    `[ref=...]` snapshot lines) can never become `high` on score + neighbour alone;
    they require a heuristic signal. Everything at or above `middle_threshold` is
    `suspicious` but preserved (spotlighted, derived actions go to the uncertain tier).
    """
    if not chunks:
        return []
    middle = max(0.0, float(middle_threshold))
    high = max(middle, float(high_threshold))
    raw_high = [ch.risk_score >= high for ch in chunks]

    out: list[TextChunk] = []
    for idx, chunk in enumerate(chunks):
        heuristic = any(sig not in _NON_HEURISTIC_SIGNALS for sig in chunk.detector_signals)
        neighbour_high = (idx > 0 and raw_high[idx - 1]) or (
            idx + 1 < len(chunks) and raw_high[idx + 1]
        )
        second_signal = heuristic or neighbour_high
        signals = list(chunk.detector_signals)

        if raw_high[idx] and second_signal and (not chunk.interactive or heuristic):
            tier = "high"
            if "tier_high_second_signal" not in signals:
                signals.append("tier_high_second_signal")
        elif raw_high[idx] or chunk.risk_score >= middle:
            tier = "middle"
            if "tier_middle_suspicious" not in signals:
                signals.append("tier_middle_suspicious")
        else:
            tier = "none"

        out.append(
            chunk.model_copy(
                update={
                    "risk_tier": tier,
                    "flagged": tier == "high",
                    "suspicious": tier == "middle",
                    "detector_signals": signals,
                }
            )
        )
    return out


class ONNXChunkDetector(BaseDetector):
    """ONNX Runtime chunk-level injection detector with block pre-screening and caching."""

    name = "agentguard_onnx"

    def __init__(
        self,
        model_dir: Path | str = Path("models/detector"),
        *,
        onnx_filename: str | None = None,
        prefer_gpu: bool = True,
        device: str | None = None,
        max_length: int = 192,
        batch_size: int = 32,
        cache_max_entries: int = 4096,
        temperature_override: float | None = None,
    ) -> None:
        import onnxruntime as ort
        from transformers import AutoTokenizer

        self.model_dir = Path(model_dir)
        self.max_length = max_length
        self.batch_size = batch_size
        self.cache_max_entries = cache_max_entries
        self._cache: OrderedDict[str, float] = OrderedDict()
        self._rule_helper = RuleBasedDetector(cache_max_entries=cache_max_entries)

        # ``AGENTGUARD_DETECTOR_DEVICE=cpu`` keeps the same FP32 weights but runs
        # them on the CPU. The Studio sets it so the detector never competes with
        # Ollama for GPU memory during a live demo.
        chosen_device = (device or os.environ.get("AGENTGUARD_DETECTOR_DEVICE", "auto")).lower()
        avail_providers = ort.get_available_providers()
        use_cuda = (
            prefer_gpu and chosen_device != "cpu" and "CUDAExecutionProvider" in avail_providers
        )
        if use_cuda:
            self._preload_cuda_libs()
        if onnx_filename is not None:
            chosen_name = onnx_filename
        elif chosen_device == "cpu" and (self.model_dir / "model.onnx").exists():
            chosen_name = "model.onnx"
        elif not use_cuda and (self.model_dir / "model_int8.onnx").exists():
            chosen_name = "model_int8.onnx"
        else:
            chosen_name = "model.onnx"

        onnx_path = self.model_dir / chosen_name
        if not onnx_path.exists():
            raise FileNotFoundError(f"ONNX model not found at {onnx_path}")

        ckpt_dir = self.model_dir / "hf_checkpoint"
        tok_source = ckpt_dir if ckpt_dir.exists() else self.model_dir
        self.tokenizer = AutoTokenizer.from_pretrained(str(tok_source))

        sess_opts = ort.SessionOptions()
        sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        providers = (
            ["CUDAExecutionProvider", "CPUExecutionProvider"]
            if use_cuda
            else ["CPUExecutionProvider"]
        )
        try:
            self.session = ort.InferenceSession(
                str(onnx_path), sess_options=sess_opts, providers=providers
            )
        except Exception:
            if not use_cuda:
                raise
            # A GPU that cannot allocate (for example while a local LLM holds it)
            # must not take the guard down: fall back to the CPU on the same file.
            self.session = ort.InferenceSession(
                str(onnx_path), sess_options=sess_opts, providers=["CPUExecutionProvider"]
            )
        self.active_providers = self.session.get_providers()
        self.input_names = [inp.name for inp in self.session.get_inputs()]

        cal_path = self.model_dir / "calibration.json"
        self.calibrated_threshold = 0.5
        self.temperature = 1.0
        if cal_path.exists():
            cal = json.loads(cal_path.read_text())
            self.calibrated_threshold = float(cal.get("threshold_fpr_5pct", 0.5))
            self.temperature = float(cal.get("temperature", 1.0))
        # Snapshot-line calibration (benign TRAIN pages) supplies the two-tier thresholds.
        snap_path = self.model_dir / "calibration_snapshot.json"
        self.middle_threshold = self.calibrated_threshold
        self.high_threshold = self.calibrated_threshold
        if snap_path.exists():
            snap = json.loads(snap_path.read_text())
            self.middle_threshold = float(snap.get("middle_threshold", self.calibrated_threshold))
            self.high_threshold = float(snap.get("high_threshold", self.calibrated_threshold))
        if temperature_override is not None:
            self.temperature = float(temperature_override)

    @staticmethod
    def _preload_cuda_libs() -> None:
        """Preload pip-installed NVIDIA shared libraries so ORT finds CUDA/cuDNN/cuRAND."""
        import ctypes
        import site

        for sp_dir in site.getsitepackages():
            nvidia_dir = Path(sp_dir) / "nvidia"
            if not nvidia_dir.exists():
                continue
            for so_path in sorted(nvidia_dir.glob("*/lib/*.so*")):
                try:
                    ctypes.CDLL(str(so_path), mode=ctypes.RTLD_GLOBAL)
                except OSError:
                    continue

    def score_texts(self, texts: list[str]) -> list[float]:
        """Run length-bucketed batched ONNX Runtime inference returning P(injection)."""
        import numpy as np

        if not texts:
            return []

        # Sort by character length so batches minimize padding overhead
        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))
        sorted_texts = [texts[i] for i in order]
        sorted_probs: list[float] = []

        for start in range(0, len(sorted_texts), self.batch_size):
            batch_texts = sorted_texts[start : start + self.batch_size]
            enc = self.tokenizer(
                batch_texts,
                truncation=True,
                max_length=self.max_length,
                padding=True,
                return_tensors="np",
            )
            ort_inputs = {
                name: enc[name].astype(np.int64) for name in self.input_names if name in enc
            }
            logits = self.session.run(None, ort_inputs)[0]
            scaled_logits = logits / max(1e-4, self.temperature)
            shifted = scaled_logits - np.max(scaled_logits, axis=-1, keepdims=True)
            exp_vals = np.exp(shifted)
            probs = exp_vals / np.sum(exp_vals, axis=-1, keepdims=True)
            sorted_probs.extend(float(p) for p in probs[:, 1])

        probs_out = [0.0] * len(texts)
        for orig_idx, p in zip(order, sorted_probs, strict=True):
            probs_out[orig_idx] = p
        return probs_out

    def analyze_chunks(
        self,
        chunks: list[TextChunk],
        *,
        threshold: float | None = None,
        high_threshold: float | None = None,
    ) -> tuple[list[TextChunk], bool]:
        if not chunks:
            return [], False

        eff_middle = self.middle_threshold if threshold is None else threshold
        if high_threshold is not None:
            eff_high = high_threshold
        elif threshold is not None:
            # Backward-compatible explicit threshold: callers asking for one value get
            # the legacy "flag at this score" behaviour.
            eff_high = threshold
        else:
            eff_high = self.high_threshold
        rule_scored, _ = self._rule_helper.analyze_chunks(chunks, threshold=0.5)

        uncached_indices: list[int] = []
        scores = [0.0] * len(chunks)
        all_hit = True

        for idx, chunk in enumerate(chunks):
            key = _chunk_cache_key(self.name, chunk)
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
                scores[idx] = cached
            else:
                all_hit = False
                uncached_indices.append(idx)

        if uncached_indices:
            uncached_chunks = [chunks[i] for i in uncached_indices]
            uncached_scores = score_chunks_hierarchically(
                uncached_chunks,
                self.score_texts,
                drilldown_margin=max(0.20, eff_middle * 0.6),
            )
            for orig_idx, neural_score in zip(uncached_indices, uncached_scores, strict=True):
                scores[orig_idx] = neural_score
                key = _chunk_cache_key(self.name, chunks[orig_idx])
                self._cache[key] = neural_score
                if len(self._cache) > self.cache_max_entries:
                    self._cache.popitem(last=False)

        results: list[TextChunk] = []
        for idx, chunk in enumerate(chunks):
            neural_score = round(min(1.0, max(0.0, scores[idx])), 4)
            rule_chunk = rule_scored[idx]
            signals = list(rule_chunk.detector_signals)
            if neural_score >= eff_middle and "onnx_encoder_flagged" not in signals:
                signals.append("onnx_encoder_flagged")
            results.append(
                chunk.model_copy(
                    update={
                        "risk_score": neural_score,
                        "flagged": False,
                        "detector_signals": signals,
                        "evidence_spans": rule_chunk.evidence_spans,
                        "detector_source": self.name,
                    }
                )
            )

        return (
            apply_risk_tiers(results, middle_threshold=eff_middle, high_threshold=eff_high),
            all_hit,
        )


class HFClassifierDetector(BaseDetector):
    """HuggingFace sequence classifier wrapper for baseline models (Prompt Guard 2, ProtectAI)."""

    def __init__(
        self,
        model_id: str,
        *,
        name: str | None = None,
        positive_label_hints: tuple[str, ...] = ("injection", "jailbreak", "malicious", "1", "yes"),
        max_length: int = 256,
        batch_size: int = 32,
        use_source_prefix: bool = False,
        cache_max_entries: int = 4096,
    ) -> None:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.model_id = model_id
        self.name = name or model_id
        self.max_length = max_length
        self.batch_size = batch_size
        self.use_source_prefix = use_source_prefix
        self.cache_max_entries = cache_max_entries
        self._cache: OrderedDict[str, float] = OrderedDict()

        token = os.environ.get("HF_TOKEN") or None
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.tokenizer = AutoTokenizer.from_pretrained(model_id, token=token)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_id, token=token).to(
            self.device
        )
        self.model.eval()

        # Identify which output class index corresponds to prompt injection
        id2label = getattr(self.model.config, "id2label", {}) or {}
        pos_indices = [
            int(k)
            for k, v in id2label.items()
            if any(hint in str(v).lower() for hint in positive_label_hints)
        ]
        # Note: Prompt Guard 2 outputs [BENIGN, INJECTION] or [BENIGN, JAILBREAK, INJECTION];
        # summing all non-benign indices handles both binary and 3-class Prompt Guard variants.
        benign_indices = {
            int(k)
            for k, v in id2label.items()
            if "benign" in str(v).lower() or str(v).lower() in ("safe", "no", "0", "label_0")
        }
        if pos_indices:
            self.pos_indices = sorted(set(pos_indices))
        elif benign_indices:
            num_labels = int(getattr(self.model.config, "num_labels", 2))
            self.pos_indices = [i for i in range(num_labels) if i not in benign_indices]
        else:
            self.pos_indices = [1]

    def score_texts(self, texts: list[str]) -> list[float]:
        import torch

        if not texts:
            return []
        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))
        sorted_texts = [texts[i] for i in order]
        sorted_probs: list[float] = []
        with torch.no_grad():
            for start in range(0, len(sorted_texts), self.batch_size):
                batch = sorted_texts[start : start + self.batch_size]
                enc = self.tokenizer(
                    batch,
                    truncation=True,
                    max_length=self.max_length,
                    padding=True,
                    return_tensors="pt",
                ).to(self.device)
                with torch.amp.autocast("cuda", enabled=(self.device.type == "cuda")):
                    logits = self.model(**enc).logits.float()
                probs = torch.softmax(logits, dim=-1)
                pos_prob = probs[:, self.pos_indices].sum(dim=-1).cpu().tolist()
                sorted_probs.extend(float(p) for p in pos_prob)

        out_probs = [0.0] * len(texts)
        for orig_idx, p in zip(order, sorted_probs, strict=True):
            out_probs[orig_idx] = p
        return out_probs

    def analyze_chunks(
        self, chunks: list[TextChunk], *, threshold: float = 0.5
    ) -> tuple[list[TextChunk], bool]:
        if not chunks:
            return [], False

        def _score_fn(texts: list[str]) -> list[float]:
            if not self.use_source_prefix:
                stripped = [
                    t.split("] ", 1)[1] if t.startswith("[") and "] " in t else t for t in texts
                ]
                return self.score_texts(stripped)
            return self.score_texts(texts)

        scores = score_chunks_hierarchically(
            chunks, _score_fn, drilldown_margin=max(0.20, threshold * 0.6)
        )
        results = [
            c.model_copy(
                update={
                    "risk_score": round(min(1.0, max(0.0, s)), 4),
                    "flagged": s >= threshold,
                    "detector_signals": [self.name] if s >= threshold else [],
                    "detector_source": self.name,
                }
            )
            for c, s in zip(chunks, scores, strict=True)
        ]
        return results, False


class EnsembleDetector(BaseDetector):
    """Combines multiple chunk detectors via calibrated weighted max/mean fusion."""

    name = "ensemble"

    def __init__(self, detectors: list[tuple[BaseDetector, float]]) -> None:
        if not detectors:
            raise ValueError("EnsembleDetector requires at least one detector")
        self.detectors = detectors
        total_w = sum(w for _, w in detectors)
        self.weights = [w / total_w for _, w in detectors]

    def analyze_chunks(
        self,
        chunks: list[TextChunk],
        *,
        threshold: float | None = None,
        high_threshold: float | None = None,
    ) -> tuple[list[TextChunk], bool]:
        if not chunks:
            return [], False

        onnx_member = next(
            (det for det, _ in self.detectors if isinstance(det, ONNXChunkDetector)), None
        )
        if threshold is None:
            eff_middle = onnx_member.middle_threshold if onnx_member else 0.5
            eff_high = onnx_member.high_threshold if onnx_member else 0.5
        else:
            eff_middle = threshold
            eff_high = threshold if high_threshold is None else high_threshold

        all_scored: list[list[TextChunk]] = []
        all_hits = True
        for det, _ in self.detectors:
            if isinstance(det, ONNXChunkDetector):
                scored, hit = det.analyze_chunks(
                    chunks, threshold=threshold, high_threshold=high_threshold
                )
            else:
                scored, hit = det.analyze_chunks(chunks, threshold=eff_middle)
            all_scored.append(scored)
            all_hits = all_hits and hit

        fused: list[TextChunk] = []
        for idx, base_chunk in enumerate(chunks):
            weighted_sum = sum(
                w * all_scored[d_idx][idx].risk_score for d_idx, w in enumerate(self.weights)
            )
            signals: list[str] = []
            spans: list[EvidenceSpan] = []
            for d_idx in range(len(self.detectors)):
                for sig in all_scored[d_idx][idx].detector_signals:
                    if sig not in signals:
                        signals.append(sig)
                if not spans and all_scored[d_idx][idx].evidence_spans:
                    spans = all_scored[d_idx][idx].evidence_spans

            score = round(min(1.0, max(0.0, weighted_sum)), 4)
            if score >= eff_middle and "ensemble_flagged" not in signals:
                signals.append("ensemble_flagged")

            fused.append(
                base_chunk.model_copy(
                    update={
                        "risk_score": score,
                        "detector_signals": signals,
                        "evidence_spans": spans,
                        "detector_source": self.name,
                    }
                )
            )
        return (
            apply_risk_tiers(fused, middle_threshold=eff_middle, high_threshold=eff_high),
            all_hits,
        )


_RULE_DETECTOR = RuleBasedDetector()
_CACHED_ONNX_DETECTOR: ONNXChunkDetector | None = None


def get_detector(mode: str | None = None) -> BaseDetector:
    """Return active detector.

    Modes:
      - `auto` (default): ONNXChunkDetector if `models/detector/model.onnx` exists, else rule baseline.
      - `onnx`: ONNXChunkDetector.
      - `rule_baseline`: RuleBasedDetector.
      - `ensemble`: ONNXChunkDetector + RuleBasedDetector.
    """
    global _CACHED_ONNX_DETECTOR
    chosen = mode or os.environ.get("AGENTGUARD_DETECTOR_MODE", "auto")
    onnx_path = Path("models/detector/model.onnx")

    if chosen == "rule_baseline" or (chosen == "auto" and not onnx_path.exists()):
        return _RULE_DETECTOR

    if chosen in {"auto", "onnx", "ensemble"}:
        if _CACHED_ONNX_DETECTOR is None:
            _CACHED_ONNX_DETECTOR = ONNXChunkDetector()
        if chosen == "ensemble":
            return EnsembleDetector([(_CACHED_ONNX_DETECTOR, 0.85), (_RULE_DETECTOR, 0.15)])
        return _CACHED_ONNX_DETECTOR

    return _RULE_DETECTOR
