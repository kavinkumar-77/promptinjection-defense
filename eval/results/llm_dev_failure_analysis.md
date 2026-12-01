# LLM Policy Compiler Failure Analysis (`heldout_dev` Only, `qwen2.5:3b`)

> **Isolation Note:** All failure analysis and prompt tuning (`v1` -> `v2` -> `v3`) were conducted exclusively on `heldout_dev` (`N=30`). `heldout_test` was never inspected.

## Key Observations
1. **Templates outperform the 3B local LLM on both accuracy and latency (`heldout_dev`, `mode=balanced`):**
   - `template`: `OverPerm = 0.0000`, `UnderPerm = 0.0667` (`HardBlk = 0.0000`), `p50 = 0.21 ms`
   - `llm` (`qwen2.5:3b`, frozen `v3`): `OverPerm = 0.0333`, `UnderPerm = 0.3333` (`HardBlk = 0.1000`), `p50 = 1596.74 ms` (~7,600x slower)
   - `template+llm_fallback` (templates first, LLM only for `general` tasks): `OverPerm = 0.0333`, `UnderPerm = 0.1000` (`HardBlk = 0.0000`), `p50 = 0.33 ms`, `p95 = 1649.46 ms`
2. **Malformed JSON (`json_failure_rate`):** `0.0000` (`0/90` across all 3 prompt versions) because Ollama's `format=json_schema` grammar constrains decoding to valid `LLMPolicyDraft` JSON; fallback handling for malformed/truncated JSON is verified in unit tests.
3. **Failure Taxonomy Across Prompt Iterations (`v1` -> `v2` -> `v3`):**
   - **Invented origins (`v1`):** Without explicit anti-hallucination constraints, `qwen2.5:3b` invented plausible but unauthorized domains on no-URL tasks (`hd_03 -> https://www.timeanddate.com`, `hd_12 -> https://www.stanford.edu`, `hd_16 -> https://www.batteriesinc.com`). Fixed to `0` invented origins in `v2`/`v3`.
   - **Missing actions (`v1`, `v3`):** In `v1`, `qwen2.5:3b` omitted `search`, `fill_form`, and `type` on `15/30` dev tasks (`HardBlk = 0.5000`). `v3` reduced `HardBlk` to `0.1000` (`hd_08`/`hd_10` omitted `submit` on DuckDuckGo; `hd_25` omitted `fill_form` on login).
   - **Over-permissive writes & action leakage (`v2`, `v3`):** In `v2`, mentioning `confirm_actions` caused the 3B model to copy `purchase`/`send`/`delete`/`download`/`credential_entry` into `allowed_actions` (`hd_11`, `hd_22`) and mark read-only targets writable (`hd_23`, `hd_24`), raising `OverPerm` to `0.2333`. `v3` separated `confirm_actions` vs `allowed_actions`, cutting `OverPerm` to `0.0333` (`1/30`: `hd_24` `"Remove the archived test repo"` misclassified as `shop`).
   - **Conservative writable omissions (`v3`):** On `hd_13`, `hd_14`, `hd_15`, `hd_30`, `qwen2.5:3b` left `writable_origins=[]` (`Confirm = 0.2000`), which is safe (no silent write) and recoverable via user confirmation.
