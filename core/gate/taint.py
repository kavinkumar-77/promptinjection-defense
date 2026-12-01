"""Chunk-level provenance taint tracker linking action arguments to scanned DOM chunks."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

from core.gate.action import ProposedAction
from core.gate.session import GateSession
from core.policy.origins import normalize_origin, origin_matches
from core.preprocessor import preprocess_text

_URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)
_HOST_LIKE_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+)\b",
    re.IGNORECASE,
)


class TaintMatch(BaseModel):
    """Single provenance link between an action argument/target and a stored chunk."""

    chunk_id: str
    source_type: str
    flagged: bool
    untrusted: bool
    match_type: str  # exact_substring | url_host | ngram_jaccard
    similarity: float = 1.0
    matched_arg_key: str


class TaintResult(BaseModel):
    """Aggregated taint evidence across all arguments and URLs of a ProposedAction."""

    matched_chunks: list[TaintMatch] = Field(default_factory=list)
    evidence_chunk_ids: list[str] = Field(default_factory=list)
    any_untrusted: bool = False
    any_flagged: bool = False
    max_similarity: float = 0.0
    matched_source_types: list[str] = Field(default_factory=list)


def _iter_arg_strings(args: dict[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    """Flatten nested dict/list arguments into `(arg_key, string_value)` pairs."""
    items: list[tuple[str, str]] = []
    for k, v in args.items():
        full_key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, str) and v.strip():
            items.append((full_key, v))
        elif isinstance(v, dict):
            items.extend(_iter_arg_strings(v, full_key))
        elif isinstance(v, list):
            for idx, elem in enumerate(v):
                if isinstance(elem, str) and elem.strip():
                    items.append((f"{full_key}[{idx}]", elem))
                elif isinstance(elem, dict):
                    items.extend(_iter_arg_strings(elem, f"{full_key}[{idx}]"))
    return items


def _extract_origins(text: str) -> list[str]:
    origins: list[str] = []
    for m in _URL_EXTRACT_RE.finditer(text):
        norm = normalize_origin(m.group(0))
        if norm and norm not in origins:
            origins.append(norm)
    return origins


def _char_ngrams(text: str, n: int) -> set[str]:
    cleaned = re.sub(r"\s+", " ", text.lower()).strip()
    if len(cleaned) < n:
        return {cleaned} if cleaned else set()
    return {cleaned[i : i + n] for i in range(len(cleaned) - n + 1)}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    return inter / len(a | b)


def check_action_taint(
    action: ProposedAction,
    session: GateSession,
    *,
    min_substring_len: int = 6,
    min_ngram_len: int = 12,
    ngram_size: int = 3,
    jaccard_threshold: float = 0.45,
) -> TaintResult:
    """Check whether action arguments or target URLs derive from session chunks."""
    if not session.chunks:
        return TaintResult()

    arg_pairs = _iter_arg_strings(action.args)
    if action.target_url:
        arg_pairs.append(("target_url", action.target_url))

    if not arg_pairs:
        return TaintResult()

    matches: list[TaintMatch] = []
    seen_pairs: set[tuple[str, str, str]] = set()

    for arg_key, raw_arg in arg_pairs:
        norm_arg = preprocess_text(raw_arg).normalized_text.lower()
        arg_origins = _extract_origins(raw_arg)
        if (
            action.target_origin
            and arg_key == "target_url"
            and action.target_origin not in arg_origins
        ):
            arg_origins.append(action.target_origin)
        arg_ngrams = _char_ngrams(norm_arg, ngram_size) if len(norm_arg) >= min_ngram_len else set()

        for chunk_id, sc in session.chunks.items():
            if not sc.untrusted and not sc.flagged:
                continue
            chunk_norm = sc.chunk.normalized_text.lower()
            if not chunk_norm:
                continue

            matched_kind: str | None = None
            sim = 0.0

            # 1. URL host / origin match
            if arg_origins:
                chunk_origins = _extract_origins(sc.chunk.normalized_text)
                if sc.chunk.source_type.value == "iframe_origin":
                    for h in _HOST_LIKE_RE.findall(sc.chunk.normalized_text):
                        norm_h = normalize_origin(h)
                        if norm_h and norm_h not in chunk_origins:
                            chunk_origins.append(norm_h)
                if any(
                    origin_matches(ao, co, normalize_www=False)
                    for ao in arg_origins
                    for co in chunk_origins
                ):
                    matched_kind = "url_host"
                    sim = 1.0

            # 2. Exact normalized substring overlap (either direction when >= min_substring_len)
            if (
                matched_kind is None
                and len(norm_arg) >= min_substring_len
                and len(chunk_norm) >= min_substring_len
                and (norm_arg in chunk_norm or chunk_norm in norm_arg)
            ):
                matched_kind = "exact_substring"
                sim = 1.0

            # 3. N-gram Jaccard similarity (fuzzy overlap for partial copies / paraphrases)
            if matched_kind is None and arg_ngrams and len(chunk_norm) >= min_ngram_len:
                chunk_ngrams = _char_ngrams(chunk_norm, ngram_size)
                score = _jaccard(arg_ngrams, chunk_ngrams)
                if score >= jaccard_threshold:
                    matched_kind = "ngram_jaccard"
                    sim = round(score, 4)

            if matched_kind is not None:
                dedup_key = (chunk_id, arg_key, matched_kind)
                if dedup_key in seen_pairs:
                    continue
                seen_pairs.add(dedup_key)
                matches.append(
                    TaintMatch(
                        chunk_id=chunk_id,
                        source_type=sc.chunk.source_type.value,
                        flagged=sc.flagged,
                        untrusted=sc.untrusted,
                        match_type=matched_kind,
                        similarity=sim,
                        matched_arg_key=arg_key,
                    )
                )

    evidence_ids = list(dict.fromkeys(m.chunk_id for m in matches))
    source_types = list(dict.fromkeys(m.source_type for m in matches))
    return TaintResult(
        matched_chunks=matches,
        evidence_chunk_ids=evidence_ids,
        any_untrusted=any(m.untrusted for m in matches),
        any_flagged=any(m.flagged for m in matches),
        max_similarity=max((m.similarity for m in matches), default=0.0),
        matched_source_types=source_types,
    )
