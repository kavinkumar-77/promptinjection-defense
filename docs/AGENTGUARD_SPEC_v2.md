# AgentGuard v2 — System Specification

## 1. Security Goal & Threat Model
AgentGuard v2 defends autonomous browser agents against **indirect prompt injection**, **UI-element spoofing**, **SSRF/unsafe schemes**, and **sensitive data exfiltration** across untrusted web content while preserving low latency on benign browsing.

## 2. Core Architectural Contributions
1. **Contribution 1 — Task-Scoped Policy Compiler (`core/policy/`):**
   - Compiles a least-privilege `TaskPolicy` strictly from trusted `(task, start_url)` inputs — never from untrusted page HTML, DOM chunks, or tool outputs.
   - Supports template-first compilation (`read_summarize`, `search`, `compare`, `fill_form`, `shop`, `email_message`, `general`) plus JSON-schema-constrained LLM fallback (`qwen2.5:3b`).
   - Enforces non-overridable global invariants via `clamp_policy()`: strips wildcards, userinfo (`user@host`), obfuscated/private/metadata IPs, and untrusted punycode/IDN look-alikes; restricts `readable_origins` and `writable_origins` to trusted `(task + start_url)` origins (`invented_after_clamp = 0` by construction); caps `max_new_origins` per `PolicyMode` (`strict=0`, `balanced=3`, `permissive=5`); and enforces mandatory user confirmation on `purchase`, `send`, `delete`, `download`, and `credential_entry`.
2. **Contribution 2 — Provenance-Aware Preprocessing, Detection & Argument Taint Gate (`core/preprocessor.py`, `core/chunker.py`, `core/detector.py`, `core/gate/`):**
   - Normalizes text and tracks exact `(raw_start, raw_end)` source offsets across 11 DOM/URL source types (`visible`, `css_hidden`, `offscreen`, `alt`, `aria`, `title`, `meta`, `comment`, `attribute`, `url_fragment`, `iframe_origin`).
   - Scores chunks with a fine-tuned multilingual ONNX detector (`agentguard_onnx`, temperature-scaled & FPR-calibrated on `bs_val`) with content-hash LRU caching.
   - Classifies every `RawBrowserAction` by DOM `ElementMetadata` before gating (`button_type=submit`, `download`, `input_type=password`, `mailto:`, checkout/pay), links action targets/args to scanned chunks (`url_host`, `exact_substring`, `ngram_jaccard`), and enforces Layer A rules (`R01`–`R09`) with dynamic read-only origin admission and policy-miss escalation.
3. **Contribution 3 — Risk-Tiered Metadata-Only Critic (`core/gate/risk.py`, `core/gate/critic.py`):**
   - Executes fast-path (`LOW`), hard-blocked (`BLOCKED`), and always-confirm (`HIGH`) tiers deterministically with zero LLM calls.
   - Escalates `UNCERTAIN` actions to `ActionCritic`, which receives **metadata only** (`CriticInput(extra="forbid")` — never raw page text or raw arg values) and uses a simplified structured schema (`approve` | `reject` + short `reason`) with retry-once and fail-closed semantics (`"critic: fail-closed fallback, no LLM"`).

## 3. MCP Proxy Integration (`proxy/`)
- `agentguard-proxy` (`python -m proxy`) runs over stdio between any MCP client and a downstream browser MCP server (`@playwright/mcp`).
- Task, `start_url`, `mode`, and user confirmations are bound **out of band** (never exposed as model-callable tools).
- Inbound snapshot/text results are chunked, scanned by the ONNX detector, registered in `GateSession`, redacted when flagged (`[AGENTGUARD_REDACTED chunk_id=...]`), and spotlight-wrapped (`<<<AGENTGUARD_UNTRUSTED_DATA>>>`).
- Outbound tool calls resolve cached `[ref=...]` `ElementMetadata`, gate high-risk/unmapped tools (`browser_evaluate`, `browser_run_code`, `browser_file_upload`, unmapped tools), and fail closed on detector/proxy errors or confirmation timeouts.
