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

## ADR-005: Multilingual DistilBERT + Weakly Supervised Witness Mining (`training/dataset_prep.py`, `training/train_detector.py`)
- **Decision:** Fine-tune `distilbert/distilbert-base-multilingual-cased` on chunk-level inputs (`[source_type] text`) built from `xTRam1/safe-guard-prompt-injection`, `deepset/prompt-injections`, robustness augmentations (`training/augment.py`), and TF-IDF witness-mined chunks strictly from `perplexity-ai/browsesafe-bench` train (`85%` of `train`; `15%` held out for `bs_val` calibration; `test` split untouched).
- **Why:** `927 / 3,680` BrowseSafe-Bench test pages contain non-Latin scripts (Cyrillic, Arabic, Devanagari, CJK, Hangul), so English-only encoders miss multilingual attacks. DistilBERT-multilingual fits comfortably in 6 GB VRAM (FP16) and exports cleanly to ONNX (`max_abs_diff = 1e-6`).

## ADR-006: Block-Packed Hierarchical Scoring & GPU/INT8 ONNX Runtime (`core/detector.py`)
- **Decision:** Group adjacent same-`source_type` chunks into bounded blocks for pages with `> 24` non-trivial chunks, drill down to individual chunks only on suspicious blocks, sort batches by sequence length, and support both `CUDAExecutionProvider` (FP32) and CPU `model_int8.onnx`.
- **Why:** BrowseSafe-Bench pages average `309` raw chunks (`p95 = 812`). Length-bucketed batching + block packing + CUDA ORT cuts latency from `5,482 ms/page` (naive CPU) to `80.1 ms` p50 / `296.6 ms` p95 while retaining exact chunk-level provenance and offsets.

## ADR-007: Baseline Model Scope on Consumer Hardware (`eval/eval_detector.py`)
- **Decision:** Evaluate `no_detector`, `rule_baseline`, `protectai/deberta-v3-base-prompt-injection-v2` (standalone baseline), `agentguard_onnx`, and `ensemble_onnx_pg2` (`agentguard_onnx` + `meta-llama/Llama-Prompt-Guard-2-22M` only, skipped cleanly when `HF_TOKEN` is unset) locally; explicitly mark `perplexity-ai/browsesafe` (`Qwen3-30B-A3B` MoE) as skipped locally due to 16 GB RAM / 6 GB VRAM constraints.
- **Why:** Mixing `protectai_deberta_v2` (90.36% benign-page FPR on HTML chunks) into an ensemble degrades calibrated precision; keeping it as a standalone baseline and restricting the ensemble to `agentguard_onnx + Prompt Guard 2` keeps comparisons clean while preserving 100% free local reproducibility.

## ADR-008: Post-Hoc Temperature Scaling on Page-Level Validation (`training/calibrate_export.py`, `core/detector.py`)
- **Decision:** Fit a scalar temperature $T > 0$ on `bs_val` (`N = 1,656`) minimizing binary NLL over `ONNXChunkDetector` logits (`T = 5.5443`), divide chunk logits by $T$ at inference, and re-derive FPR-calibrated thresholds on temperature-scaled probabilities.
- **Why:** Raw softmax probabilities under `max`-pooling across ~141 chunks per page saturate near `0.999`, inflating Expected Calibration Error (`ECE = 0.2939`). Temperature scaling reduces `ECE` to `0.2013` and `NLL` from `1.3465` to `0.5798` while eliminating tail probability ties (`TPR@1%FPR` rises from `0.5417` to `0.5822` on `bs_test`).

## ADR-009: Trusted-Only Policy Compilation with Template-First + Clamped LLM Path (`core/policy/`)
- **Decision:** Enforce structurally (`compile(task, start_url)` signature, `PolicyCompileRequest(extra="forbid")`, and AST isolation tests) that the Policy Compiler never receives page HTML, DOM chunks, or untrusted tool outputs. Match deterministic least-privilege templates first (`0.214 ms` p50), invoke JSON-schema-constrained Ollama/Gemini only for `general` or `prefer_llm=True` tasks with automatic template fallback, and pass every output through `clamp_policy()`.
- **Why:** Prevents indirect prompt injection from ever influencing the security policy itself (Contribution 1), keeps common tasks sub-millisecond, and guarantees hard invariants (no wildcards, no unrequested writable origins or external sinks, mandatory confirmation on high-risk actions) even if an LLM produces overbroad JSON. Note: the initial 35-task `tests/fixtures/tasks.json` suite measures **template self-consistency (not a utility result)**; real generalization is measured on the independent 60-task `tasks_heldout.json` (`30 dev` / `30 test`).

## ADR-010: Exact-Origin Hardening & Configurable Policy Modes (`core/policy/origins.py`, `clamp.py`)
- **Decision:** Replace suffix/substring checks with strict `normalize_origin()` + `origin_matches()` (rejecting `@` userinfo spoofing, `trusted.com.evil.com` suffix tricks, integer/hex/octal obfuscated IPs, and non-trusted punycode/IDN look-alikes while normalizing trailing dots, uppercase, default ports, and optional `www.`). Parameterize `max_new_origins` and `writable_origins` by `PolicyMode` (`strict=0 / start_url-only`, `balanced=3 / task+start_url`, `permissive=5 / sanitized readable`).
- **Why:** URL-parser confusion and IDN homoglyphs defeat naive string checks; mode parameterization exposes a measurable security/utility trade-off across held-out dev/test tasks (using **author-labeled (pending review)** ground truth in `tasks_heldout.json`).

## ADR-011: Dev-Only Template Tuning & Decomposed Under-Permissiveness (`eval/eval_policy.py`)
- **Decision:** Perform template error analysis strictly on `heldout_dev` (`eval/results/policy_error_analysis.json` & `.md`), fix only dev-observed gaps (`no-URL -> search`, `serch`, `suche`, `emial`, `sign me up`, `feedback/registration form`, `open issues`), run `heldout_test` once without further template tuning, and freeze `heldout_test`. Decompose `under_permissive_rate` into mutually exclusive recovery buckets: `hard_blocked` (missing non-confirmable action type), `needs_origin_admission`, and `needs_user_confirmation`.
- **Why:** Prevents test-set overfitting and distinguishes unrecoverable template failures (`HardBlk = 0.3000` on frozen `heldout_test`) from policy-budget deficits (`OrigAdm = 0.3000` in `strict` -> `0.0000` in `permissive`) and user-confirmable actions/writes (`Confirm`).

## ADR-012: Always-Confirm Action Bucketing, Default Low-Risk Actions & Read-Only Search (`core/policy/`)
- **Decision:**
  1. Classify any needed action in `ALWAYS_CONFIRM_ACTIONS` (`purchase`, `send`, `delete`, `download`, `credential_entry`) that was omitted from `allowed_actions` as `needs_user_confirmation` rather than `hard_blocked`.
  2. Enforce `LOW_RISK_DEFAULT_ACTIONS` (`read`, `scroll`, `extract`, `click`, `navigate`, `go_back`, `wait`) in every compiled/clamped policy so policies only restrict risky actions.
  3. Require empty `writable_origins` (`[]`) for `read_summarize`, `search`, `compare`, and `general` templates (resolving the `hd_19` `github.com` over-permission on `heldout_dev`: `OverPerm: 0.0333 -> 0.0000`).
- **Why:** Eliminates false over-permissiveness on search/lookup tasks while accurately modeling that missing confirmable high-risk actions and non-writable destinations are recoverable via user confirmation.

## ADR-013: Live Ollama Prompt Tuning (`v1`–`v3` on Dev Only) & Hardened Clamp (`core/policy/compiler.py`, `clamp.py`)
- **Decision:** Run 3 dev-only prompt iterations (`docs/prompts/policy_v1.txt` -> `v2` -> `v3`) using `qwen2.5:3b` via Ollama GPU (`format=json_schema`), freeze `v3` as `_SYSTEM_PROMPT`, enforce `writable_origins=[]` on `read_summarize`/`search`/`compare` inside `clamp_policy()` (even in `permissive` mode) and restrict `writable_origins` in `permissive` mode to `trusted_origins` (`start_url` + task origins), then evaluate `heldout_test` once and freeze.
- **Why:** Live adversarial tests showed `qwen2.5:3b` could still obey task-embedded overrides (`writable: *`, external sinks, `max_new_origins=99`, omitted `confirm_actions`) without deterministic clamping, and `v1`/`v2` exhibited domain hallucination and `confirm_actions`->`allowed_actions` leakage on `heldout_dev`. On frozen `heldout_test` (`balanced`), hybrid `template+llm_fallback` achieved `Over=0.0000`, `HardBlk=0.0333` (vs `0.3000` for templates alone), and `Under=0.2333`.
