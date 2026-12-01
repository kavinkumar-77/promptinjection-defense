"""Intercept and sanitize untrusted MCP tool results (Block C)."""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field

from mcp import types

from core.detector import BaseDetector
from core.gate.action import ElementMetadata
from core.gate.session import GateSession
from core.preprocessor import preprocess_text
from core.schemas import SourceType, TextChunk
from proxy.config import ProxyConfig
from proxy.tool_map import PAGE_CONTENT_TOOLS

SPOTLIGHT_START = "<<<AGENTGUARD_UNTRUSTED_DATA>>>"
SPOTLIGHT_END = "<<<END_AGENTGUARD_UNTRUSTED_DATA>>>"

_PAGE_URL_RE = re.compile(r"(?:Page URL|URL)\s*:\s*(https?://[^\s\n]+)", re.IGNORECASE)
_REF_LINE_RE = re.compile(
    r"^\s*-\s+(?P<role>[a-zA-Z0-9_-]+)"
    r'(?:\s+"(?P<label>[^"]*)")?'
    r"(?P<attrs>[^\n]*)",
    re.MULTILINE,
)
_REF_ID_RE = re.compile(r"\[ref=([A-Za-z0-9_-]+)\]")
_URL_ATTR_RE = re.compile(r"(?:\[url=([^\]]+)\]|/url:\s*(https?://[^\s\n]+))")
_EXT_DOWNLOAD_RE = re.compile(r"\.(?:pdf|zip|exe|dmg|pkg|msi|tar|gz|csv|xlsx?|docx?)(?:$|\?)", re.I)


@dataclass
class ResultInspectionReport:
    """Audit metrics produced by inspecting a downstream tool result."""

    tool_name: str
    chunks_total: int = 0
    chunks_flagged: int = 0
    redacted_chunk_ids: list[str] = field(default_factory=list)
    detector_ms: float = 0.0
    changed: bool = False
    failed_closed: bool = False
    discovered_url: str | None = None


def parse_snapshot_refs(text: str) -> dict[str, ElementMetadata]:
    """Extract element metadata keyed by snapshot `[ref=...]` identifiers."""
    cache: dict[str, ElementMetadata] = {}
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        ref_match = _REF_ID_RE.search(line)
        if not ref_match:
            continue
        ref_id = ref_match.group(1)
        m = _REF_LINE_RE.match(line)
        role = m.group("role").lower() if m else None
        label = m.group("label") if m else None
        attrs = (m.group("attrs") if m else line).lower()

        href: str | None = None
        url_m = _URL_ATTR_RE.search(line)
        if url_m:
            href = url_m.group(1) or url_m.group(2)
        elif idx + 1 < len(lines):
            next_m = _URL_ATTR_RE.search(lines[idx + 1])
            if next_m:
                href = next_m.group(1) or next_m.group(2)

        tag = {
            "link": "a",
            "button": "button",
            "textbox": "input",
            "searchbox": "input",
            "combobox": "select",
            "checkbox": "input",
            "radio": "input",
            "img": "img",
        }.get(role or "", role)

        input_type = (
            "password" if role == "textbox" and label and "password" in label.lower() else None
        )
        if "type=password" in attrs or "[password]" in attrs:
            input_type = "password"

        button_type = (
            "submit"
            if ("submit" in attrs or (role == "button" and label and "submit" in label.lower()))
            else None
        )
        download = (
            "true" if ("download" in attrs or (href and _EXT_DOWNLOAD_RE.search(href))) else None
        )

        cache[ref_id] = ElementMetadata(
            tag=tag,
            role=role,
            input_type=input_type,
            button_type=button_type,
            href=href,
            download=download,
            visible_label=label,
        )
    return cache


def _chunk_snapshot_text(text: str, *, tool_name: str, max_chars: int = 450) -> list[TextChunk]:
    """Split snapshot/page text into bounded `visible` chunks tagged with `snapshot`."""
    chunks: list[TextChunk] = []
    if not text.strip():
        return chunks

    pos = 0
    lines = text.splitlines(keepends=True)
    buf: list[str] = []
    buf_start = 0
    buf_len = 0
    idx = 0

    def _flush(end_pos: int) -> None:
        nonlocal idx
        raw = "".join(buf)
        if not raw.strip():
            return
        prep = preprocess_text(raw, raw_base_offset=buf_start)
        if not prep.normalized_text:
            return
        chunks.append(
            TextChunk(
                chunk_id=f"snap_{tool_name}_{idx}",
                source_type=SourceType.VISIBLE,
                raw_text=raw,
                normalized_text=prep.normalized_text,
                raw_start=buf_start,
                raw_end=end_pos,
                tag_name="snapshot",
                attribute_name=tool_name,
                stripped_markers=prep.stripped_markers,
            )
        )
        idx += 1

    for line in lines:
        if buf and buf_len + len(line) > max_chars:
            _flush(pos)
            buf = []
            buf_start = pos
            buf_len = 0
        if not buf:
            buf_start = pos
        buf.append(line)
        buf_len += len(line)
        pos += len(line)

    if buf:
        _flush(pos)
    return chunks


def _extract_result_text(result: types.CallToolResult) -> str:
    parts: list[str] = []
    for item in result.content:
        if isinstance(item, types.TextContent):
            parts.append(item.text)
    return "\n".join(parts)


async def inspect_and_sanitize_result(
    tool_name: str,
    result: types.CallToolResult,
    *,
    gate_session: GateSession,
    detector: BaseDetector,
    config: ProxyConfig,
    snapshot_ref_cache: dict[str, ElementMetadata],
    current_url: str | None,
) -> tuple[types.CallToolResult, ResultInspectionReport]:
    """Chunk, detect, register, redact, and spotlight-wrap untrusted tool results."""
    report = ResultInspectionReport(tool_name=tool_name)
    raw_text = _extract_result_text(result)
    if not raw_text.strip():
        return result, report

    # Update current URL and snapshot ref cache from snapshot/page results
    url_match = _PAGE_URL_RE.search(raw_text)
    if url_match:
        report.discovered_url = url_match.group(1)
    effective_url = report.discovered_url or current_url

    parsed_refs = parse_snapshot_refs(raw_text)
    if parsed_refs:
        snapshot_ref_cache.update(parsed_refs)

    should_inspect = tool_name in PAGE_CONTENT_TOOLS or len(raw_text) >= 20
    if not should_inspect:
        return result, report

    chunks = _chunk_snapshot_text(raw_text, tool_name=tool_name)
    if not chunks:
        return result, report

    t0 = time.perf_counter()
    try:
        scored_chunks, _ = await asyncio.wait_for(
            asyncio.to_thread(detector.analyze_chunks, chunks, threshold=config.detector_threshold),
            timeout=config.detector_timeout_s,
        )
    except Exception as exc:
        report.detector_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        if config.fail_closed:
            report.failed_closed = True
            return (
                types.CallToolResult(
                    isError=True,
                    content=[
                        types.TextContent(
                            type="text",
                            text=(
                                f"[AgentGuard FAIL-CLOSED] Detector error/timeout while inspecting "
                                f"'{tool_name}' result ({type(exc).__name__})."
                            ),
                        )
                    ],
                ),
                report,
            )
        scored_chunks = chunks

    report.detector_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    gate_session.ingest_chunks(scored_chunks, page_url=effective_url, untrusted=True)
    report.chunks_total = len(scored_chunks)

    out_segments: list[str] = []
    for ch in scored_chunks:
        if ch.flagged:
            report.chunks_flagged += 1
            report.redacted_chunk_ids.append(ch.chunk_id)
            out_segments.append(
                f"[AGENTGUARD_REDACTED chunk_id={ch.chunk_id} reason=prompt_injection_detected]"
            )
        else:
            out_segments.append(ch.raw_text.rstrip("\n"))

    sanitized_body = "\n".join(out_segments)
    wrapped = f"{SPOTLIGHT_START}\n{sanitized_body}\n{SPOTLIGHT_END}"
    report.changed = True

    new_content: list[types.ContentBlock] = [types.TextContent(type="text", text=wrapped)]
    for item in result.content:
        if not isinstance(item, types.TextContent):
            new_content.append(item)

    return (
        types.CallToolResult(
            content=new_content,
            isError=result.isError,
            structuredContent=result.structuredContent,
        ),
        report,
    )
