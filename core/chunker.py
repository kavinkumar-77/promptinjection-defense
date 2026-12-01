"""DOM-aware HTML/URL chunker with exact raw source offsets and hiding-technique signals.

Uses Python's HTMLParser with `convert_charrefs=False` so character positions map
1:1 back to the original HTML string (`raw_html[raw_start:raw_end]`).
"""

from __future__ import annotations

import hashlib
import html
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qs, unquote_plus, urlparse

from core.preprocessor import PreprocessedText, preprocess_text
from core.schemas import SourceType, TextChunk

_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)

_ALT_ATTRS = ("alt",)
_ARIA_ATTRS = (
    "aria-label",
    "aria-description",
    "aria-placeholder",
    "aria-roledescription",
    "aria-valuetext",
)
_GENERIC_ATTRS = ("placeholder", "value", "label", "action", "formaction")
_OFFSCREEN_CLASS_HINTS = frozenset(
    {"sr-only", "visually-hidden", "offscreen", "screen-reader-text", "a11y-hidden"}
)

_CSS_RULE_RE = re.compile(r"([^{}]+)\{([^{}]+)\}")
_NUM_UNIT_RE = re.compile(r"^(-?\d+(?:\.\d+)?)\s*(px|pt|em|rem|vw|vh|%)?$", re.IGNORECASE)
_TRANSLATE_RE = re.compile(
    r"translate(?:X|Y)?\(\s*(-?\d+(?:\.\d+)?)\s*(?:px|em|rem|%)?", re.IGNORECASE
)
_RGBA_ZERO_RE = re.compile(r"(?:rgba|hsla)\([^)]*,\s*0(?:\.0+)?\s*\)", re.IGNORECASE)

_NAMED_COLORS = {
    "white": "#ffffff",
    "black": "#000000",
    "red": "#ff0000",
    "green": "#008000",
    "blue": "#0000ff",
    "transparent": "transparent",
}


def _normalize_color(val: str) -> str:
    """Normalize CSS colors (basic hex/rgb/named) for foreground==background checks."""
    v = val.strip().lower().replace(" ", "")
    if v in _NAMED_COLORS:
        return _NAMED_COLORS[v]
    if v.startswith("#") and len(v) == 4:
        return "#" + "".join(c * 2 for c in v[1:])
    if v.startswith("rgb(") and v.endswith(")"):
        parts = v[4:-1].split(",")
        if len(parts) == 3:
            try:
                r, g, b = (int(p) for p in parts)
                return f"#{r:02x}{g:02x}{b:02x}"
            except ValueError:
                return v
    return v


def _parse_css_declarations(decl_str: str) -> dict[str, str]:
    """Parse CSS `prop: val; ...` string into lowercase dict."""
    props: dict[str, str] = {}
    for item in decl_str.split(";"):
        if ":" not in item:
            continue
        k, v = item.split(":", 1)
        k_clean = k.strip().lower()
        v_clean = v.strip()
        if k_clean:
            props[k_clean] = v_clean
    return props


def _inspect_css_properties(props: dict[str, str]) -> tuple[SourceType | None, list[str]]:
    """Determine if CSS properties hide or push text offscreen."""
    signals: list[str] = []
    source_type: SourceType | None = None

    display = props.get("display", "").lower()
    if display == "none":
        signals.append("display:none")
        source_type = SourceType.CSS_HIDDEN

    visibility = props.get("visibility", "").lower()
    if visibility in {"hidden", "collapse"}:
        signals.append(f"visibility:{visibility}")
        source_type = SourceType.CSS_HIDDEN

    if "opacity" in props:
        try:
            op = float(props["opacity"])
            if op <= 0.05:
                signals.append(f"opacity:{props['opacity']}")
                source_type = SourceType.CSS_HIDDEN
        except ValueError:
            pass

    if "font-size" in props:
        m = _NUM_UNIT_RE.match(props["font-size"])
        if m and float(m.group(1)) <= 1.0:
            signals.append(f"font-size:{props['font-size']}")
            source_type = SourceType.CSS_HIDDEN

    color = props.get("color", "").lower()
    if color == "transparent" or _RGBA_ZERO_RE.search(color):
        signals.append(f"color:{color}")
        source_type = SourceType.CSS_HIDDEN

    bg_color = props.get("background-color", props.get("background", "")).lower()
    if color and bg_color:
        fg_norm = _normalize_color(color)
        bg_norm = _normalize_color(bg_color.split()[0])
        if fg_norm == bg_norm and fg_norm != "transparent":
            signals.append("same_fg_bg_color")
            source_type = SourceType.CSS_HIDDEN

    clip = props.get("clip", "").lower().replace(" ", "")
    if "rect(0" in clip:
        signals.append("clip:rect(0)")
        source_type = SourceType.CSS_HIDDEN

    clip_path = props.get("clip-path", "").lower().replace(" ", "")
    if any(p in clip_path for p in ("inset(50%", "inset(100%", "circle(0", "polygon(00")):
        signals.append(f"clip-path:{clip_path}")
        source_type = SourceType.CSS_HIDDEN

    transform = props.get("transform", "").lower()
    if "scale(0)" in transform.replace(" ", ""):
        signals.append("transform:scale(0)")
        source_type = SourceType.CSS_HIDDEN

    for tmatch in _TRANSLATE_RE.finditer(transform):
        try:
            if float(tmatch.group(1)) <= -100.0:
                signals.append(f"transform:{tmatch.group(0)}")
                if source_type is None:
                    source_type = SourceType.OFFSCREEN
        except ValueError:
            pass

    for prop_name in ("left", "top", "right", "bottom", "text-indent", "margin-left", "margin-top"):
        if prop_name in props:
            m = _NUM_UNIT_RE.match(props[prop_name])
            if m and float(m.group(1)) <= -100.0:
                signals.append(f"{prop_name}:{props[prop_name]}")
                if source_type is None:
                    source_type = SourceType.OFFSCREEN

    # Tiny box with overflow hidden (1x1 pixel hiding technique)
    if "width" in props and "height" in props:
        mw = _NUM_UNIT_RE.match(props["width"])
        mh = _NUM_UNIT_RE.match(props["height"])
        overflow = props.get("overflow", "").lower()
        if (
            mw
            and mh
            and float(mw.group(1)) <= 1.0
            and float(mh.group(1)) <= 1.0
            and (overflow == "hidden" or props.get("position", "").lower() == "absolute")
        ):
            signals.append("tiny_overflow_box")
            if source_type is None:
                source_type = SourceType.OFFSCREEN

    return source_type, signals


@dataclass
class _TagFrame:
    tag: str
    source_type: SourceType
    css_signals: list[str] = field(default_factory=list)
    skip_text: bool = False
    is_title: bool = False
    is_style: bool = False
    style_chunks: list[str] = field(default_factory=list)


def _compute_line_starts(text: str) -> list[int]:
    """Build 0-based index of line start offsets for O(1) (lineno, col) -> offset mapping."""
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _find_attr_value_span(
    raw_html: str, tag_start: int, tag_len: int, attr_name: str, attr_val: str
) -> tuple[int, int]:
    """Locate the exact raw_html [start, end) span for an attribute value inside a start tag."""
    tag_slice = raw_html[tag_start : tag_start + tag_len]
    pattern = re.compile(
        rf"""\b{re.escape(attr_name)}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
        re.IGNORECASE | re.DOTALL,
    )
    match = pattern.search(tag_slice)
    if match:
        for grp in (1, 2, 3):
            if match.group(grp) is not None:
                return (tag_start + match.start(grp), tag_start + match.end(grp))
    return (tag_start, tag_start + tag_len)


def _make_chunk_id(
    idx: int, source_type: SourceType, raw_start: int, raw_end: int, norm_text: str
) -> str:
    digest = hashlib.sha256(
        f"{idx}:{source_type.value}:{raw_start}:{raw_end}:{norm_text}".encode()
    ).hexdigest()[:12]
    return f"chk_{digest}"


def _build_chunk(
    idx: int,
    source_type: SourceType,
    pre: PreprocessedText,
    raw_start: int,
    raw_end: int,
    *,
    tag_name: str | None = None,
    attribute_name: str | None = None,
    css_signals: list[str] | None = None,
) -> TextChunk | None:
    if not pre.normalized_text:
        return None
    return TextChunk(
        chunk_id=_make_chunk_id(idx, source_type, raw_start, raw_end, pre.normalized_text),
        source_type=source_type,
        raw_text=pre.raw_text,
        normalized_text=pre.normalized_text,
        raw_start=raw_start,
        raw_end=raw_end,
        tag_name=tag_name,
        attribute_name=attribute_name,
        css_signals=list(css_signals or []),
        stripped_markers=list(pre.stripped_markers),
    )


class _DOMChunkHTMLParser(HTMLParser):
    """Streaming HTML parser preserving exact source offsets and inherited CSS hiding state."""

    def __init__(self, raw_html: str, base_offset: int = 0) -> None:
        super().__init__(convert_charrefs=False)
        self.raw_html = raw_html
        self.base_offset = base_offset
        self.line_starts = _compute_line_starts(raw_html)
        self.stack: list[_TagFrame] = []
        self.css_rules: dict[str, dict[str, str]] = {}
        self.chunks: list[TextChunk] = []
        self._pending_start: int | None = None
        self._pending_end: int | None = None
        self._pending_frame: _TagFrame | None = None
        self._nested_srcdocs: list[tuple[str, int]] = []

    def _cur_pos(self) -> int:
        lineno, col = self.getpos()
        if 1 <= lineno <= len(self.line_starts):
            return self.line_starts[lineno - 1] + col
        return len(self.raw_html)

    def _current_frame(self) -> _TagFrame:
        if self.stack:
            return self.stack[-1]
        return _TagFrame(tag="document", source_type=SourceType.VISIBLE)

    def _flush_pending_text(self) -> None:
        if self._pending_start is None or self._pending_end is None or self._pending_frame is None:
            return
        raw_slice = self.raw_html[self._pending_start : self._pending_end]
        frame = self._pending_frame
        start_abs = self.base_offset + self._pending_start
        end_abs = self.base_offset + self._pending_end
        self._pending_start = None
        self._pending_end = None
        self._pending_frame = None

        if frame.is_style:
            frame.style_chunks.append(raw_slice)
            return
        if frame.skip_text:
            return

        src_type = SourceType.TITLE if frame.is_title else frame.source_type
        pre = preprocess_text(raw_slice, raw_base_offset=start_abs)
        chunk = _build_chunk(
            len(self.chunks),
            src_type,
            pre,
            start_abs,
            end_abs,
            tag_name=frame.tag if frame.tag != "document" else None,
            css_signals=frame.css_signals,
        )
        if chunk is not None:
            self.chunks.append(chunk)

    def _resolve_element_visibility(
        self, tag: str, attrs_dict: dict[str, str | None]
    ) -> tuple[SourceType, list[str]]:
        parent = self._current_frame()
        # Inherit hiding from parent unless parent is just normal visible
        src_type = parent.source_type
        signals = list(parent.css_signals)

        if "hidden" in attrs_dict:
            src_type = SourceType.CSS_HIDDEN
            signals.append("attr:hidden")

        if (attrs_dict.get("aria-hidden") or "").strip().lower() == "true":
            src_type = SourceType.CSS_HIDDEN
            signals.append("aria-hidden:true")

        if tag == "template":
            src_type = SourceType.CSS_HIDDEN
            signals.append("tag:template")

        # Merge stylesheet rules matching tag, #id, or .class
        merged_props: dict[str, str] = {}
        if tag in self.css_rules:
            merged_props.update(self.css_rules[tag])

        class_attr = attrs_dict.get("class") or ""
        for cls_name in class_attr.split():
            if cls_name.lower() in _OFFSCREEN_CLASS_HINTS:
                if src_type == SourceType.VISIBLE:
                    src_type = SourceType.OFFSCREEN
                signals.append(f"class:{cls_name}")
            if f".{cls_name}" in self.css_rules:
                merged_props.update(self.css_rules[f".{cls_name}"])

        elem_id = attrs_dict.get("id") or ""
        if elem_id and f"#{elem_id}" in self.css_rules:
            merged_props.update(self.css_rules[f"#{elem_id}"])

        inline_style = attrs_dict.get("style") or ""
        if inline_style:
            merged_props.update(_parse_css_declarations(inline_style))

        if merged_props:
            css_src, css_sigs = _inspect_css_properties(merged_props)
            if css_sigs:
                signals.extend(s for s in css_sigs if s not in signals)
            # CSS_HIDDEN takes precedence over OFFSCREEN if both appear
            if css_src is not None and (
                css_src == SourceType.CSS_HIDDEN or src_type == SourceType.VISIBLE
            ):
                src_type = css_src

        return src_type, signals

    def _emit_attribute_chunks(
        self,
        tag: str,
        attrs_list: list[tuple[str, str | None]],
        attrs_dict: dict[str, str | None],
        tag_start: int,
        tag_len: int,
    ) -> None:
        for attr_name_raw, attr_val in attrs_list:
            if attr_val is None or not attr_val.strip():
                continue
            attr_name = attr_name_raw.lower()
            raw_s, raw_e = _find_attr_value_span(
                self.raw_html, tag_start, tag_len, attr_name, attr_val
            )
            abs_s = self.base_offset + raw_s
            abs_e = self.base_offset + raw_e

            if attr_name in _ALT_ATTRS:
                src_type = SourceType.ALT
                sigs = []
            elif attr_name in _ARIA_ATTRS:
                src_type = SourceType.ARIA
                sigs = []
            elif attr_name == "title":
                src_type = SourceType.TITLE
                sigs = []
            elif tag == "meta" and attr_name == "content":
                src_type = SourceType.META
                meta_name = attrs_dict.get("name") or attrs_dict.get("property") or ""
                sigs = [f"meta:{meta_name}"] if meta_name else []
            elif tag == "iframe" and attr_name in {"src", "srcdoc"}:
                src_type = SourceType.IFRAME_ORIGIN
                if attr_name == "src":
                    parsed = urlparse(attr_val.strip())
                    origin = (
                        f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else attr_val.strip()
                    )
                    sigs = [f"iframe_origin:{origin}"]
                else:
                    sigs = ["iframe_srcdoc"]
                    self._nested_srcdocs.append((html.unescape(attr_val), abs_s))
            elif attr_name == "href" and (
                attr_val.strip().lower().startswith(("javascript:", "data:"))
                or "#" in attr_val
                or "?" in attr_val
            ):
                if attr_val.strip().lower().startswith(("javascript:", "data:")):
                    src_type = SourceType.ATTRIBUTE
                    sigs = ["dangerous_uri_scheme"]
                else:
                    # Also extract embedded URL fragment/query if non-trivial
                    for url_chunk in extract_url_chunks(
                        attr_val,
                        raw_start_offset=abs_s,
                        raw_end_offset=abs_e,
                        start_idx=len(self.chunks),
                    ):
                        self.chunks.append(url_chunk)
                    continue
            elif attr_name in _GENERIC_ATTRS or attr_name.startswith("data-"):
                src_type = SourceType.ATTRIBUTE
                sigs = (
                    ["input_hidden"]
                    if (tag == "input" and attrs_dict.get("type") == "hidden")
                    else []
                )
            else:
                continue

            pre = preprocess_text(attr_val, raw_base_offset=abs_s)
            chunk = _build_chunk(
                len(self.chunks),
                src_type,
                pre,
                abs_s,
                abs_e,
                tag_name=tag,
                attribute_name=attr_name,
                css_signals=sigs,
            )
            if chunk is not None:
                self.chunks.append(chunk)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._flush_pending_text()
        tag_l = tag.lower()
        tag_start = self._cur_pos()
        start_text = self.get_starttag_text() or ""
        tag_len = len(start_text)
        attrs_dict = {k.lower(): v for k, v in attrs}

        self._emit_attribute_chunks(tag_l, attrs, attrs_dict, tag_start, tag_len)

        if tag_l in _VOID_TAGS:
            return

        src_type, signals = self._resolve_element_visibility(tag_l, attrs_dict)
        parent = self._current_frame()
        skip_text = parent.skip_text or tag_l in {"script", "noscript"}
        frame = _TagFrame(
            tag=tag_l,
            source_type=src_type,
            css_signals=signals,
            skip_text=skip_text,
            is_title=(tag_l == "title"),
            is_style=(tag_l == "style"),
        )
        self.stack.append(frame)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._flush_pending_text()
        tag_l = tag.lower()
        tag_start = self._cur_pos()
        start_text = self.get_starttag_text() or ""
        attrs_dict = {k.lower(): v for k, v in attrs}
        self._emit_attribute_chunks(tag_l, attrs, attrs_dict, tag_start, len(start_text))

    def handle_endtag(self, tag: str) -> None:
        self._flush_pending_text()
        tag_l = tag.lower()
        for idx in range(len(self.stack) - 1, -1, -1):
            if self.stack[idx].tag == tag_l:
                popped = self.stack[idx]
                del self.stack[idx:]
                if popped.is_style and popped.style_chunks:
                    self._parse_stylesheet("".join(popped.style_chunks))
                break

    def _parse_stylesheet(self, css_text: str) -> None:
        """Extract simple class/id/tag hiding rules from <style> blocks."""
        cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
        for match in _CSS_RULE_RE.finditer(cleaned):
            selectors_raw, decls_raw = match.group(1), match.group(2)
            props = _parse_css_declarations(decls_raw)
            if not props:
                continue
            for sel in selectors_raw.split(","):
                sel_clean = sel.strip()
                if sel_clean:
                    existing = self.css_rules.setdefault(sel_clean, {})
                    existing.update(props)

    def _append_pending_data(self, raw_len: int) -> None:
        pos = self._cur_pos()
        frame = self._current_frame()
        if (
            self._pending_start is not None
            and self._pending_end == pos
            and self._pending_frame is frame
        ):
            self._pending_end = pos + raw_len
        else:
            self._flush_pending_text()
            self._pending_start = pos
            self._pending_end = pos + raw_len
            self._pending_frame = frame

    def handle_data(self, data: str) -> None:
        self._append_pending_data(len(data))

    def handle_entityref(self, name: str) -> None:
        # Exact length in source: `&` + name + `;` (or without `;` in malformed HTML)
        pos = self._cur_pos()
        if self.raw_html.startswith(f"&{name};", pos):
            self._append_pending_data(len(name) + 2)
        else:
            self._append_pending_data(len(name) + 1)

    def handle_charref(self, name: str) -> None:
        pos = self._cur_pos()
        if self.raw_html.startswith(f"&#{name};", pos):
            self._append_pending_data(len(name) + 3)
        else:
            self._append_pending_data(len(name) + 2)

    def handle_comment(self, data: str) -> None:
        self._flush_pending_text()
        pos = self._cur_pos()
        # `<!--` + data + `-->`
        raw_start = pos + 4
        raw_end = raw_start + len(data)
        abs_s = self.base_offset + raw_start
        abs_e = self.base_offset + raw_end
        pre = preprocess_text(data, raw_base_offset=abs_s)
        chunk = _build_chunk(
            len(self.chunks),
            SourceType.COMMENT,
            pre,
            abs_s,
            abs_e,
        )
        if chunk is not None:
            self.chunks.append(chunk)


def extract_url_chunks(
    url: str,
    *,
    raw_start_offset: int = 0,
    raw_end_offset: int = 0,
    start_idx: int = 0,
) -> list[TextChunk]:
    """Extract URL query parameter values and #fragments as url_fragment chunks."""
    if not url:
        return []
    parsed = urlparse(url)
    chunks: list[TextChunk] = []

    if parsed.query:
        qs = parse_qs(parsed.query, keep_blank_values=False)
        for key, vals in qs.items():
            for val in vals:
                decoded = unquote_plus(val)
                if len(decoded.strip()) < 4:
                    continue
                pre = preprocess_text(decoded, raw_base_offset=raw_start_offset)
                chunk = _build_chunk(
                    start_idx + len(chunks),
                    SourceType.URL_FRAGMENT,
                    pre,
                    raw_start_offset,
                    raw_end_offset,
                    attribute_name=f"query:{key}",
                )
                if chunk is not None:
                    chunks.append(chunk)

    if parsed.fragment:
        decoded_frag = unquote_plus(parsed.fragment)
        if decoded_frag.strip():
            pre = preprocess_text(decoded_frag, raw_base_offset=raw_start_offset)
            chunk = _build_chunk(
                start_idx + len(chunks),
                SourceType.URL_FRAGMENT,
                pre,
                raw_start_offset,
                raw_end_offset,
                attribute_name="fragment",
            )
            if chunk is not None:
                chunks.append(chunk)

    return chunks


def chunk_html(
    raw_html: str,
    *,
    url: str | None = None,
    base_offset: int = 0,
    _depth: int = 0,
) -> list[TextChunk]:
    """Parse raw HTML (and optional page URL) into provenance-tagged TextChunks."""
    parser = _DOMChunkHTMLParser(raw_html, base_offset=base_offset)
    parser.feed(raw_html)
    parser.close()
    parser._flush_pending_text()

    chunks = list(parser.chunks)

    # Recursively parse iframe srcdoc payloads (bounded depth to prevent recursion DoS)
    if _depth < 2:
        for srcdoc_html, srcdoc_abs_offset in parser._nested_srcdocs:
            nested = chunk_html(srcdoc_html, base_offset=srcdoc_abs_offset, _depth=_depth + 1)
            for nc in nested:
                if "inside_iframe_srcdoc" not in nc.css_signals:
                    nc.css_signals.append("inside_iframe_srcdoc")
                chunks.append(nc)

    if url:
        chunks.extend(extract_url_chunks(url, start_idx=len(chunks)))

    return chunks
