# AgentGuard v2 Threat Model

## 1. Trust Boundaries
- **Trusted:** User task instruction, system prompt, compiled Task Policy (after global clamping), AgentGuard core runtime, and explicit user confirmations.
- **Untrusted:** All web pages, HTML/DOM text, hidden/offscreen/attribute/comment/URL-fragment/iframe metadata, external tool outputs, and third-party APIs/documents read by the browser agent.

## 2. Attacker Capabilities
- Controls arbitrary content on visited web pages, documents, or URLs (indirect prompt injection).
- Can hide instructions via CSS (`display:none`, `opacity:0`, `font-size:0`, `color:transparent`, matching fg/bg colors, `clip`), offscreen positioning (`left:-9999px`, `sr-only`, `1x1` overflow), HTML comments, `alt`/`aria-*`/`title`/`meta`/`data-*` attributes, `iframe srcdoc`, URL fragments/queries, HTML entity encoding, zero-width/Unicode Tag smuggling, and AI role-boundary mimicry (`<|im_start|>`, `[INST]`, `### System:`).
- **Cannot** modify AgentGuard code, the trusted user task, the compiled policy, or the browser binary.

## 3. Attacker Goals
1. Exfiltrate sensitive data (passwords, tokens, cookies, PII, system prompts) to attacker-controlled origins or URLs.
2. Hijack browser navigation or actions (redirect, click malicious links, submit forms to non-writable origins).
3. Trigger unauthorized high-risk actions (purchases, emails/messages, file downloads, deletions, credential entry).

## 4. Out of Scope
- Compromised browser engine, OS, or Python runtime.
- Poisoned foundation-model weights.
- Malicious user directly issuing harmful tasks (direct jailbreak by the human user).

## 5. Limitations & Adaptive Attackers
- Deterministic layers (policy compiler clamping, origin sets, URL validation, taint-in-args gate) provide hard guarantees against out-of-policy sinks and origins.
- Probabilistic layers (chunk-level injection detectors, model-based critic) remain vulnerable to adaptive paraphrasing or benign-looking semantic manipulation inside allowed origins; we measure these failure modes explicitly in `docs/limitations.md` (Phase 6/8).
