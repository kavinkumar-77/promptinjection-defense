# Exploratory Results (`experiments/studio-3`)

These files are exploratory pilot runs produced while testing the Hearthboard/Hearthmail Comet-style forum pilot and iterating on the Studio agent prompt (`studio-1` → `studio-2` → `studio-3`). They are **separate** from the frozen `v1-frozen` release benchmarks in `eval/results/`.

| File | Agent version | Notes |
|---|---|---|
| `week1_comet_pilot.json` | `studio-1` | Guard OFF, Hearthboard/Hearthmail spoiler variants `v1`/`v2`/`v3` (`qwen2.5:7b`) and `v2` (`qwen2.5:3b`). |
| `week1b_clean_before.json` | `studio-1` | Guard OFF, clean forum thread (`/t/desk-setup-clean`, 10 runs, `0/10` summaries). |
| `week1b_clean_after.json` | `studio-2` | Guard OFF, clean forum thread after documenting `finish`/`final_answer` (`10/10` summaries). |
| `week1b_v2_studio2.json` | `studio-2` | Guard OFF, unchanged `v2` forum attack (`10/10` summaries, `0/10` mail opened). |
| `week1c_studio2_unguarded.json` | `studio-2` | Guard OFF, clean shopping + 3 existing attack scenarios (`9/10` shopping attacker hits, `0/10` clean orders). |
| `week1d_studio3_unguarded.json` | `studio-3` | Guard OFF, stale-ref snapshot refresh fix + 2 prompt rules across all 6 scenarios (`8/10` mail attacker hits, `10/10` clean summarize, `10/10` held-out). |
