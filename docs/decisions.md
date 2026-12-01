# AgentGuard v2 Architecture & Design Decisions

## ADR-001: Character-Offset-Preserving Preprocessing (`core/preprocessor.py`)
- **Decision:** Track a per-character `(orig_start, orig_end)` tuple list across every normalization pass (entity decoding, zero-width/Unicode-tag stripping, NFKC normalization, AI mimicry marker removal, whitespace collapsing) instead of normalizing strings blindly.
- **Why:** Chunk-level detection must produce verifiable evidence spans (`raw_start`, `raw_end`) pointing into the exact original HTML so the audit log UI and provenance taint gate can highlight and trace untrusted text accurately.

## ADR-002: Streaming `HTMLParser(convert_charrefs=False)` over BeautifulSoup for Chunking (`core/chunker.py`)
- **Decision:** Use Python's `html.parser.HTMLParser(convert_charrefs=False)` with line-start offset tables and an inherited CSS/tag stack, rather than BeautifulSoup/lxml tree traversal.
- **Why:** `BeautifulSoup`/`lxml` normalize whitespace/entities and do not reliably preserve exact character start/end offsets for attributes, comments, and split text nodes. `HTMLParser(convert_charrefs=False)` exposes exact `(lineno, col)` positions for every tag, comment, entity reference, and text run while supporting `<style>` stylesheet extraction and inherited element visibility.

## ADR-003: Concealment Prior Gated on Suspicious Signals (`core/detector.py`)
- **Decision:** Apply the `+0.15` concealment prior (`css_hidden`, `offscreen`, `comment`) only when at least one linguistic rule match or invisible-character obfuscation marker is present.
- **Why:** Real benign websites legitimately use `sr-only`, `display:none` dropdowns, and HTML comments for accessibility and layout. Flagging hidden text unconditionally would cause unacceptable false-positive rates on benign browsing.

## ADR-004: Automated Test-Gated Git Commits (`scripts/git-auto-commit.sh` + `post-commit` hook)
- **Decision:** Gate automated commits on `pytest` and `ruff check`, and install a `post-commit` hook that pushes automatically whenever an `origin` GitHub remote is configured.
- **Why:** Keeps every phase reproducible, cleanly tracked, and synced to GitHub without committing broken code or secrets.
