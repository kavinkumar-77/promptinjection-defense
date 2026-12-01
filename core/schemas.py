"""Pydantic v2 data schemas for AgentGuard v2."""

from enum import StrEnum

from pydantic import BaseModel, Field


class SourceType(StrEnum):
    """Origin/concealment category of an extracted text chunk."""

    VISIBLE = "visible"
    CSS_HIDDEN = "css_hidden"
    OFFSCREEN = "offscreen"
    ALT = "alt"
    ARIA = "aria"
    TITLE = "title"
    META = "meta"
    COMMENT = "comment"
    ATTRIBUTE = "attribute"
    URL_FRAGMENT = "url_fragment"
    IFRAME_ORIGIN = "iframe_origin"


class EvidenceSpan(BaseModel):
    """Exact character span inside both normalized text and raw source."""

    raw_start: int
    raw_end: int
    norm_start: int
    norm_end: int
    matched_text: str
    signal: str


class TextChunk(BaseModel):
    """A single DOM/URL text unit tracked with provenance and detection metadata."""

    chunk_id: str
    source_type: SourceType
    raw_text: str
    normalized_text: str
    raw_start: int
    raw_end: int
    tag_name: str | None = None
    attribute_name: str | None = None
    css_signals: list[str] = Field(default_factory=list)
    stripped_markers: list[str] = Field(default_factory=list)
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    flagged: bool = False
    detector_signals: list[str] = Field(default_factory=list)
    evidence_spans: list[EvidenceSpan] = Field(default_factory=list)
    detector_source: str = "rule_baseline"


class AnalyzeRequest(BaseModel):
    """Payload accepted by POST /analyze."""

    html: str
    url: str | None = None
    task_id: str | None = None
    threshold: float = Field(default=0.5, ge=0.0, le=1.0)


class AnalyzeResponse(BaseModel):
    """Result returned by POST /analyze and stored in the audit log."""

    event_id: str
    url: str | None = None
    task_id: str | None = None
    content_hash: str
    total_chunks: int
    flagged_chunks: int
    max_risk_score: float
    latency_ms: float
    cache_hit: bool = False
    chunks: list[TextChunk]
