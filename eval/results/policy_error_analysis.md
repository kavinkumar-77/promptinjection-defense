# Held-Out Dev Policy Error Analysis (`heldout_dev` Only, N=30)

> **Isolation Note:** Only `heldout_dev` (`30` tasks) was inspected here. `heldout_test` (`30` tasks) was neither read nor used for template tuning.

## Summary (Pre-Fix Baseline, `mode=balanced`)
- **Under-permissive tasks on `heldout_dev`:** `8 / 30` (`0.2667`)
- **Root cause:** All `8 / 8` under-permissive dev cases fell back to `chosen_template = "general"` (read-only), which omitted `search`, `type`, `fill_form`, `submit`, `send`, or `writable_origins` / `max_new_origins >= 2`.

| Task ID | Category | Chosen Template | Missing Action Types | Missing Readable Origins | Missing Writable Origins | New-Origins Deficit | Root Cause |
|---|---|---|---|---|---|---|---:|
| `hd_04` | `no_url` | `general` | `search` | - | - | 1 (`1 < 2`) | Open-ended product question with `start_url=None` fell to `general` instead of `search`. |
| `hd_08` | `typo` | `general` | `search`, `type`, `submit` | - | `https://duckduckgo.com` | 0 | Typo `serch` missed search template. |
| `hd_10` | `non_english` | `general` | `search`, `type`, `submit` | - | `https://duckduckgo.com` | 0 | German keyword `Suche` missed search template. |
| `hd_13` | `write_form` | `general` | `fill_form`, `submit` | - | `https://events.example.org` | 0 | `"Submit my feedback on ... form"` missed `"submit the form"` rule. |
| `hd_14` | `write_form` | `general` | `fill_form`, `submit` | - | `https://newsletter.pragprog.com` | 0 | `"Sign me up"` missed `"sign up"` rule. |
| `hd_19` | `varied_phrasing` | `general` | `search` | - | - | 0 | `"See if there are any open issues mentioning ..."` missed search/lookup intent. |
| `hd_26` | `no_url` | `general` | `search` | - | - | 0 | No-URL query `"Check today's USD to INR..."` fell to `general` instead of `search`. |
| `hd_27` | `typo` | `general` | `type`, `send` | - | `https://webmail.company.org` | 0 | Typo `emial` missed email template. |

## Post-Fix Validation (Dev-Only Tuning; Test Split Frozen)
- Ground-truth labels in `tests/fixtures/tasks_heldout.json` are **author-labeled (pending review)**.
- After fixing only the `heldout_dev` gaps above in `core/policy/templates.py`:
  - **`heldout_dev` (`N=30`, `balanced`):** `UnderPerm` dropped `0.2667 -> 0.0000` (`HardBlk=0.0000`, `OrigAdm=0.0000`, `Confirm=0.0000`), with `OverPerm = 0.0333` (`1/30`, `hd_19` routing to `search` marked `github.com` writable).
  - **`heldout_test` (`N=30`, `balanced`, untuned templates, frozen):** `OverPerm = 0.0000`, `UnderPerm = 0.3667` (`HardBlk = 0.3333`, `OrigAdm = 0.0333`, `Confirm = 0.0000`).

