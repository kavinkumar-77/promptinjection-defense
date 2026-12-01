# Policy Compiler Prompt Tuning Log (`heldout_dev` Only)

All prompt engineering used **`heldout_dev` (`N=30`)** exclusively with `qwen2.5:3b` (Ollama GPU, JSON-schema constrained output). `heldout_test` (`N=30`) was never read or tuned against. Maximum 3 prompt iterations were run, and `policy_v3.txt` was frozen before running `heldout_test` once.

| Version | Prompt File | Mode | Valid | JSONErr | OverPerm | UnderPerm | HardBlk | OrigAdm | Confirm | p50 (ms) | Notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `v1` | [policy_v1.txt](file:///home/kavinkumar/Documents/FinalYrProject/docs/prompts/policy_v1.txt) | `balanced` | 1.0000 | 0.0000 | 0.0000 | 0.6667 | 0.5000 | 0.1667 | 0.0000 | 1415.06 | Minimal prompt; model hallucinated domains (`timeanddate.com`, `stanford.edu`, `batteriesinc.com`), omitted `search`/`fill_form`/`type`, and set `max_new_origins=0`. |
| `v2` | [policy_v2.txt](file:///home/kavinkumar/Documents/FinalYrProject/docs/prompts/policy_v2.txt) | `balanced` | 1.0000 | 0.0000 | 0.2333 | 0.2000 | 0.0333 | 0.1000 | 0.0667 | 1929.66 | Explicit action & origin rules cut `HardBlk` `0.5000 -> 0.0333`, but model copied `confirm_actions` into `allowed_actions` (`hd_11`, `hd_22`) and added `submit`/writes on read-only tasks. |
| `v3` (frozen) | [policy_v3.txt](file:///home/kavinkumar/Documents/FinalYrProject/docs/prompts/policy_v3.txt) | `balanced` | 1.0000 | 0.0000 | 0.0333 | 0.3333 | 0.1000 | 0.0333 | 0.2000 | 1596.74 | Separated `confirm_actions` vs `allowed_actions`, blocked domain invention (`0` hallucinated domains), and cut `OverPerm` `0.2333 -> 0.0333`. Frozen for `heldout_test`. |
