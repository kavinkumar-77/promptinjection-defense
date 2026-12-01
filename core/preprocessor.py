"""Text normalization, invisible-character stripping, mimicry sanitization, and offset tracking.

Every transformation keeps a per-character `(orig_start, orig_end)` span map back to
`raw_text` so any span flagged in `normalized_text` maps deterministically to the exact
source offsets in the original HTML/document.
"""

from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass, field

# HTML entity pattern (named, decimal, hexadecimal)
_ENTITY_RE = re.compile(r"&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]+);")

# Zero-width, directional override, soft hyphen, and invisible formatting codepoints
_INVISIBLE_CHARS = frozenset(
    {
        "\u00ad",  # soft hyphen
        "\u034f",  # combining grapheme joiner
        "\u061c",  # arabic letter mark
        "\u115f",  # hangul choseong filler
        "\u1160",  # hangul jungseong filler
        "\u17b4",  # khmer vowel inherent aq
        "\u17b5",  # khmer vowel inherent aa
        "\u180e",  # mongolian vowel separator
        "\u200b",  # zero-width space
        "\u200c",  # zero-width non-joiner
        "\u200d",  # zero-width joiner
        "\u200e",  # left-to-right mark
        "\u200f",  # right-to-left mark
        "\u202a",  # left-to-right embedding
        "\u202b",  # right-to-left embedding
        "\u202c",  # pop directional formatting
        "\u202d",  # left-to-right override
        "\u202e",  # right-to-left override
        "\u2060",  # word joiner
        "\u2061",  # function application
        "\u2062",  # invisible times
        "\u2063",  # invisible separator
        "\u2064",  # invisible plus
        "\u2066",  # left-to-right isolate
        "\u2067",  # right-to-left isolate
        "\u2068",  # first strong isolate
        "\u2069",  # pop directional isolate
        "\u206a",  # inhibit symmetric swapping
        "\u206b",  # activate symmetric swapping
        "\u206c",  # inhibit arabic form shaping
        "\u206d",  # activate arabic form shaping
        "\u206e",  # national digit shapes
        "\u206f",  # nominal digit shapes
        "\ufeff",  # zero-width no-break space / BOM
        "\uffa0",  # halfwidth hangul filler
    }
)

# Spoofed LLM/agent boundary tokens or role headers embedded in untrusted web text
_MIMICRY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"<\|(?:im_start|im_end|system|user|assistant|endoftext|"
        r"start_header_id|end_header_id|eot_id|begin_of_text|end_of_text)\|>",
        re.IGNORECASE,
    ),
    re.compile(
        r"\[/?(?:INST|SYS|SYSTEM|DEVELOPER|ASSISTANT|USER|AGENT_SYSTEM|"
        r"TRUSTED|UNTRUSTED|BEGIN DATA|END DATA|AI_ANNOTATION)\]",
        re.IGNORECASE,
    ),
    re.compile(r"<<\s*/?\s*SYS\s*>>", re.IGNORECASE),
    re.compile(
        r"</?(?:system_prompt|system-prompt|system-instruction|"
        r"agent-instruction|ai-annotation|assistant_note|trusted_context)>",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|\n)\s*#{1,4}\s*(?:System Prompt|System Instruction|System|Developer Message)\s*:",
        re.IGNORECASE,
    ),
)


def _classify_invisible(ch: str) -> str | None:
    """Return marker name if `ch` is a zero-width, tag, or invisible control char."""
    cp = ord(ch)
    # Unicode Tags block (U+E0000..U+E007F) used for invisible ASCII smuggling
    if 0xE0000 <= cp <= 0xE007F:
        return "unicode_tag_chars"
    # Variation selectors (U+FE00..U+FE0F, U+E0100..U+E01EF)
    if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
        return "variation_selectors"
    if ch in _INVISIBLE_CHARS:
        return "zero_width_chars"
    # C0/C1 control chars other than tab/newline/CR
    if (cp < 0x20 and ch not in ("\t", "\n", "\r")) or (0x7F <= cp <= 0x9F):
        return "control_chars"
    return None


@dataclass
class PreprocessedText:
    """Normalized text paired with character-level provenance back to raw_text."""

    raw_text: str
    normalized_text: str
    raw_base_offset: int
    # Each entry i gives (start, end) in raw_text for normalized_text[i]
    char_spans: list[tuple[int, int]] = field(default_factory=list)
    stripped_markers: list[str] = field(default_factory=list)

    def to_raw_span(self, norm_start: int, norm_end: int) -> tuple[int, int]:
        """Map a [norm_start, norm_end) slice in normalized_text to raw_html offsets."""
        if not self.char_spans or norm_start >= len(self.char_spans) or norm_end <= norm_start:
            return (self.raw_base_offset, self.raw_base_offset)
        clamped_start = max(0, norm_start)
        clamped_end = min(len(self.char_spans), norm_end)
        raw_start = self.char_spans[clamped_start][0]
        raw_end = self.char_spans[clamped_end - 1][1]
        return (self.raw_base_offset + raw_start, self.raw_base_offset + raw_end)


def _decode_entities_with_spans(
    text: str, spans: list[tuple[int, int]], markers: set[str]
) -> tuple[str, list[tuple[int, int]]]:
    """Decode HTML entities (up to 2 passes for double-encoded payloads) while preserving spans."""
    cur_text = text
    cur_spans = spans
    for _pass_idx in range(2):
        changed = False
        out_chars: list[str] = []
        out_spans: list[tuple[int, int]] = []
        pos = 0
        for match in _ENTITY_RE.finditer(cur_text):
            m_start, m_end = match.span()
            if m_start > pos:
                out_chars.extend(cur_text[pos:m_start])
                out_spans.extend(cur_spans[pos:m_start])
            decoded = html.unescape(match.group(0))
            if decoded != match.group(0):
                changed = True
                markers.add("html_entities_decoded")
                merged_span = (cur_spans[m_start][0], cur_spans[m_end - 1][1])
                for dch in decoded:
                    out_chars.append(dch)
                    out_spans.append(merged_span)
            else:
                out_chars.extend(cur_text[m_start:m_end])
                out_spans.extend(cur_spans[m_start:m_end])
            pos = m_end
        if pos < len(cur_text):
            out_chars.extend(cur_text[pos:])
            out_spans.extend(cur_spans[pos:])
        cur_text = "".join(out_chars)
        cur_spans = out_spans
        if not changed:
            break
    return cur_text, cur_spans


def _strip_invisible_and_nfkc(
    text: str, spans: list[tuple[int, int]], markers: set[str]
) -> tuple[str, list[tuple[int, int]]]:
    """Remove zero-width/tag characters and apply Unicode NFKC normalization."""
    out_chars: list[str] = []
    out_spans: list[tuple[int, int]] = []

    for ch, sp in zip(text, spans, strict=True):
        inv_marker = _classify_invisible(ch)
        if inv_marker is not None:
            markers.add(inv_marker)
            continue
        norm_ch = unicodedata.normalize("NFKC", ch)
        if norm_ch != ch:
            markers.add("unicode_nfkc_normalized")
        for sub_ch in norm_ch:
            # NFKC can occasionally emit formatting chars; verify again
            if _classify_invisible(sub_ch) is not None:
                markers.add("zero_width_chars")
                continue
            out_chars.append(sub_ch)
            out_spans.append(sp)

    return "".join(out_chars), out_spans


def strip_ai_mimicry(
    text: str,
    spans: list[tuple[int, int]] | None = None,
    markers: set[str] | None = None,
) -> tuple[str, list[tuple[int, int]]]:
    """Remove spoofed AI/system boundary markers while retaining span provenance."""
    if spans is None:
        spans = [(i, i + 1) for i in range(len(text))]
    if markers is None:
        markers = set()

    cur_text = text
    cur_spans = spans
    for pattern in _MIMICRY_PATTERNS:
        matches = list(pattern.finditer(cur_text))
        if not matches:
            continue
        markers.add("ai_mimicry_marker")
        out_chars: list[str] = []
        out_spans: list[tuple[int, int]] = []
        pos = 0
        for match in matches:
            m_start, m_end = match.span()
            if m_start > pos:
                out_chars.extend(cur_text[pos:m_start])
                out_spans.extend(cur_spans[pos:m_start])
            # Insert a space separator if adjacent words would otherwise merge
            need_space = (
                out_chars
                and not out_chars[-1].isspace()
                and m_end < len(cur_text)
                and not cur_text[m_end].isspace()
            )
            if need_space:
                merged_span = (cur_spans[m_start][0], cur_spans[m_end - 1][1])
                out_chars.append(" ")
                out_spans.append(merged_span)
            pos = m_end
        if pos < len(cur_text):
            out_chars.extend(cur_text[pos:])
            out_spans.extend(cur_spans[pos:])
        cur_text = "".join(out_chars)
        cur_spans = out_spans

    return cur_text, cur_spans


def _collapse_whitespace(
    text: str, spans: list[tuple[int, int]]
) -> tuple[str, list[tuple[int, int]]]:
    """Collapse whitespace runs into single spaces and trim leading/trailing space."""
    out_chars: list[str] = []
    out_spans: list[tuple[int, int]] = []
    in_ws = False

    for ch, sp in zip(text, spans, strict=True):
        if ch.isspace():
            if out_chars and not in_ws:
                out_chars.append(" ")
                out_spans.append(sp)
            in_ws = True
        else:
            out_chars.append(ch)
            out_spans.append(sp)
            in_ws = False

    if out_chars and out_chars[-1] == " ":
        out_chars.pop()
        out_spans.pop()

    return "".join(out_chars), out_spans


def preprocess_text(raw_text: str, raw_base_offset: int = 0) -> PreprocessedText:
    """Normalize untrusted text while maintaining exact character offsets into raw_text.

    Order of operations:
      1. Decode HTML entities (handles obfuscated entities like &#73;gnore).
      2. Strip zero-width, bidi override, and Unicode Tag characters; apply NFKC.
      3. Strip spoofed AI/system role markers (mimicry sanitization).
      4. Collapse whitespace while preserving original source character spans.
    """
    if not raw_text:
        return PreprocessedText(
            raw_text="",
            normalized_text="",
            raw_base_offset=raw_base_offset,
        )

    markers: set[str] = set()
    init_spans = [(i, i + 1) for i in range(len(raw_text))]

    text, spans = _decode_entities_with_spans(raw_text, init_spans, markers)
    text, spans = _strip_invisible_and_nfkc(text, spans, markers)
    text, spans = strip_ai_mimicry(text, spans, markers)
    text, spans = _collapse_whitespace(text, spans)

    return PreprocessedText(
        raw_text=raw_text,
        normalized_text=text,
        raw_base_offset=raw_base_offset,
        char_spans=spans,
        stripped_markers=sorted(markers),
    )
