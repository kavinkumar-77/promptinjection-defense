# Changelog

## Phase 1 — Core Pipeline (2026-12-01)
- Added `core/schemas.py` with Pydantic v2 models (`SourceType`, `EvidenceSpan`, `TextChunk`, `AnalyzeRequest`, `AnalyzeResponse`).
- Added `core/preprocessor.py` with entity decoding, zero-width/bidi/Unicode-tag removal, NFKC normalization, AI mimicry marker stripping, and exact raw character-offset provenance tracking.
- Added `core/chunker.py` with streaming HTML/DOM chunking across all 11 source types (`visible`, `css_hidden`, `offscreen`, `alt`, `aria`, `title`, `meta`, `comment`, `attribute`, `url_fragment`, `iframe_origin`), CSS `<style>` + inline hiding detection, recursive `iframe srcdoc` parsing, and exact source offsets.
- Added `core/detector.py` with `BaseDetector` interface, `RuleBasedDetector` baseline, span-level evidence mapping, and bounded LRU content-hash caching.
- Added `api/db.py`, `api/audit.py`, and `api/main.py` providing SQLite (`SQLModel`) audit storage and `GET /health`, `POST /analyze`, `GET /events`, `GET /events/{event_id}`.
- Added 17 unit & integration tests across `tests/` covering every hiding technique and `/analyze` offset/audit behavior.
- Added `docs/threat_model.md`, `docs/decisions.md`, `README.md`, `Makefile`, and automated GitHub commit/push scripts.
