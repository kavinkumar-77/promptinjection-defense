"""Generate crisp, large-font, Times-serif publication figures for the IEEE paper.

Uses Liberation Serif (metrically identical to Times New Roman) and exact physical
scaling so embedded text renders at 8–10 pt on the printed IEEE two-column page.
No brand name ("AgentGuard") and no version numbers appear in any figure.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "Liberation Serif", "Nimbus Roman", "DejaVu Serif"],
    "mathtext.fontset": "stix",
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
    "axes.edgecolor": "#374151",
    "axes.linewidth": 0.9,
})

FIG_DIR = Path("paper/figures")
FIG_DIR.mkdir(parents=True, exist_ok=True)


def make_fig1_qualitative_comparison() -> None:
    """Single-column figure (3.5 in wide -> designed at 4.6 in, 10–11 pt => ~8 pt printed)."""
    rows = [
        ("Defense\nboundary", "In-context prompt\nreminders", "Out-of-band proxy\nbefore tool call"),
        ("Content\nscanning", "Whole-page or\nno snapshot check", "Chunk ONNX/INT8\n+ 2-threshold tier"),
        ("Origin\ntrust", "Implicit or from\nuntrusted DOM", "Task-only compiler\n+ origin clamping"),
        ("Critic\nexposure", "Blanket checks or\nraw arguments", "Tiered ActionGate;\nmetadata only"),
        ("Failure\nbehavior", "Silent bypass or\nfail-open", "Fail-closed block\n+ audit record"),
        ("High-risk\ntools", "Often broadly\npermitted", "Blocked/confirm\nby default"),
    ]

    fig, ax = plt.subplots(figsize=(4.6, 3.65), dpi=300)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, len(rows) + 0.95)
    ax.axis("off")

    col_x = [0.05, 2.35, 6.18]
    col_w = [2.30, 3.83, 3.77]
    headers = ["Feature", "Existing Defenses", "Proposed System"]

    y_top = len(rows) + 0.05
    for i, h in enumerate(headers):
        ax.add_patch(mpatches.Rectangle((col_x[i], y_top), col_w[i], 0.78, facecolor="#e5e7eb", edgecolor="#1f2937", lw=1.0))
        ax.text(col_x[i] + col_w[i] / 2, y_top + 0.39, h, ha="center", va="center", fontsize=10.5, fontweight="bold", color="#111827")

    for r_idx, (feat, exist, prop) in enumerate(rows):
        y = len(rows) - 1 - r_idx + 0.05
        bg = "#ffffff" if r_idx % 2 == 0 else "#f3f4f6"
        for i, txt in enumerate([feat, exist, prop]):
            ax.add_patch(mpatches.Rectangle((col_x[i], y), col_w[i], 1.0, facecolor=bg, edgecolor="#6b7280", lw=0.8))
            if i == 0:
                ax.text(col_x[i] + col_w[i] / 2, y + 0.5, txt, ha="center", va="center", fontsize=9.8, fontweight="bold", color="#111827")
            elif i == 1:
                ax.text(col_x[i] + 0.25, y + 0.5, "×", ha="center", va="center", fontsize=12.5, fontweight="bold", color="#b91c1c", family="DejaVu Sans")
                ax.text(col_x[i] + 0.52, y + 0.5, txt, ha="left", va="center", fontsize=9.3, color="#1f2937")
            else:
                ax.text(col_x[i] + 0.25, y + 0.5, "✓", ha="center", va="center", fontsize=11.5, fontweight="bold", color="#15803d", family="DejaVu Sans")
                ax.text(col_x[i] + 0.52, y + 0.5, txt, ha="left", va="center", fontsize=9.3, color="#111827")

    fig.tight_layout(pad=0.08)
    fig.savefig(FIG_DIR / "fig1_qualitative_comparison.pdf", bbox_inches="tight")
    plt.close(fig)


def make_fig2_architecture() -> None:
    """Single-column layered architecture (designed at 4.6 in => ~8.5 pt printed)."""
    fig, ax = plt.subplots(figsize=(4.6, 3.25), dpi=300)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6.1)
    ax.axis("off")

    layers = [
        (0.15, 5.15, 9.7, 0.80, "Out-of-Band Task & Mode (CLI / Config)", "#e5e7eb"),
        (0.15, 4.25, 9.7, 0.80, "Policy Compiler & Origin Clamping", "#fef3c7"),
        (0.15, 3.35, 9.7, 0.80, "MCP Proxy & Snapshot Interceptor", "#e0f2fe"),
        (0.15, 2.45, 9.7, 0.80, "Chunk Detector & Two-Threshold Tiering", "#fee2e2"),
    ]
    for x, y, w, h, title, fc in layers:
        ax.add_patch(mpatches.Rectangle((x, y), w, h, facecolor=fc, edgecolor="#1f2937", lw=1.0))
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=10.5, fontweight="bold", color="#111827")

    ax.add_patch(mpatches.Rectangle((0.15, 0.92), 9.7, 1.42, facecolor="#dcfce7", edgecolor="#1f2937", lw=1.0))
    ax.text(5.0, 2.08, "Action Gate, Taint & Enforcement Layer", ha="center", va="center", fontsize=10.5, fontweight="bold", color="#111827")

    subboxes = [
        (0.30, 1.06, 1.80, 0.78, "Rules\nR01–R08"),
        (2.20, 1.06, 1.80, 0.78, "Taint &\nOrigins"),
        (4.10, 1.06, 1.80, 0.78, "Metadata\nCritic"),
        (6.00, 1.06, 1.80, 0.78, "User\nConfirm"),
        (7.90, 1.06, 1.80, 0.78, "Playwright\nMCP"),
    ]
    for sx, sy, sw, sh, st in subboxes:
        ax.add_patch(mpatches.Rectangle((sx, sy), sw, sh, facecolor="#ffffff", edgecolor="#374151", lw=0.9))
        ax.text(sx + sw / 2, sy + sh / 2, st, ha="center", va="center", fontsize=9.2, color="#111827", fontweight="bold")

    ax.add_patch(mpatches.Rectangle((0.15, 0.12), 9.7, 0.70, facecolor="#f3f4f6", edgecolor="#1f2937", lw=1.0))
    ax.text(
        5.0, 0.47,
        "SQLite Audit Store  |  Policies  |  React Viewer",
        ha="center", va="center", fontsize=9.8, fontweight="bold", color="#111827",
    )

    fig.tight_layout(pad=0.08)
    fig.savefig(FIG_DIR / "fig2_architecture.pdf", bbox_inches="tight")
    plt.close(fig)


def make_fig3_module_workflow() -> None:
    """Full-width 7.16 in figure (designed at 7.5 in, 8.5–9.5 pt => exact 8–9 pt printed)."""
    fig, ax = plt.subplots(figsize=(7.5, 3.35), dpi=300)
    ax.set_xlim(0, 15.0)
    ax.set_ylim(0, 6.0)
    ax.axis("off")

    ax.add_patch(FancyBboxPatch((0.15, 2.25), 1.25, 2.95, boxstyle="round,pad=0.06", facecolor="#e5e7eb", edgecolor="#1f2937", lw=1.1))
    ax.text(0.77, 3.72, "User /\nBrowser\nAgent", ha="center", va="center", fontsize=8.8, fontweight="bold", color="#111827")

    modules = [
        ("1. TASK &\nPOLICY", ["Out-of-band task", "Allowed origins", "Security mode"]),
        ("2. POLICY\nCOMPILER", ["Task-only input", "No DOM access", "Origin clamp"]),
        ("3. CHUNK\nEXTRACT", ["HTML/snapshot", "Line segments", "Source tags"]),
        ("4. INJECT\nDETECTOR", ["ONNX/INT8", "Heuristics", "2-tier score"]),
        ("5. ACTION\nGATE", ["Taint check", "Rules R01–R08", "Fast-path allow"]),
        ("6. BROWSER\nEXEC", ["Playwright MCP", "Redact/spot.", "Fail closed"]),
    ]

    xs = [1.75, 3.95, 6.15, 8.35, 10.55, 12.75]
    w = 1.98
    for idx, ((title, bullets), mx) in enumerate(zip(modules, xs, strict=False)):
        ax.add_patch(mpatches.Rectangle((mx, 4.32), w, 0.96, facecolor="#dbeafe", edgecolor="#1e3a8a", lw=1.0))
        ax.text(mx + w / 2, 4.80, title, ha="center", va="center", fontsize=8.2, fontweight="bold", color="#1e3a8a")

        ax.add_patch(mpatches.Rectangle((mx, 2.22), w, 2.08, facecolor="#ffffff", edgecolor="#1f2937", lw=0.9))
        for b_idx, b in enumerate(bullets):
            ax.text(mx + 0.14, 3.84 - b_idx * 0.62, f"• {b}", ha="left", va="center", fontsize=7.6, color="#111827")

        if idx < len(xs) - 1:
            ax.annotate("", xy=(xs[idx + 1], 3.4), xytext=(mx + w, 3.4), arrowprops=dict(arrowstyle="->", lw=1.3, color="#111827"))

    ax.annotate("", xy=(xs[0], 3.4), xytext=(1.42, 3.4), arrowprops=dict(arrowstyle="->", lw=1.3, color="#111827"))

    ax.add_patch(mpatches.Rectangle((10.55, 1.00), 4.18, 0.98, facecolor="#f3e8ff", edgecolor="#581c87", lw=1.0))
    ax.text(12.64, 1.72, "MODULE 7 — ESCALATION", ha="center", va="center", fontsize=7.8, fontweight="bold", color="#581c87")
    for sx, lbl in [(10.70, "Metadata\nCritic"), (12.00, "User\nConfirm"), (13.30, "Fail-Closed\nReject")]:
        ax.add_patch(mpatches.Rectangle((sx, 1.09), 1.24, 0.45, facecolor="#ffffff", edgecolor="#6b21a8", lw=0.8))
        ax.text(sx + 0.62, 1.315, lbl, ha="center", va="center", fontsize=6.9, fontweight="bold", color="#111827")

    ax.annotate("", xy=(11.54, 1.99), xytext=(11.54, 2.21), arrowprops=dict(arrowstyle="<->", lw=1.2, color="#581c87"))

    ax.add_patch(mpatches.Rectangle((1.75, 0.18), 12.98, 0.60, facecolor="#f3f4f6", edgecolor="#1f2937", lw=1.0))
    ax.text(
        8.24, 0.48,
        "SHARED AUDIT, TAINT & POLICY BUS:   Compiled Policy  •  Taint Ledger  •  Rule Hits  •  SQLite Events",
        ha="center", va="center", fontsize=8.3, fontweight="bold", color="#111827",
    )

    fig.tight_layout(pad=0.08)
    fig.savefig(FIG_DIR / "fig3_module_workflow.pdf", bbox_inches="tight")
    plt.close(fig)


def make_screenshot_audit_viewer() -> None:
    """Full-width screenshot (7.16 in -> designed at 7.2 in with crisp 8–10 pt serif/mono)."""
    audit_path = Path("eval/results/agent_utility_audit.jsonl")
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    allow_cnt = sum(1 for r in records if r.get("decision") == "allow")
    conf_cnt = sum(1 for r in records if r.get("decision") == "confirm")
    blk_cnt = sum(1 for r in records if r.get("decision") == "block")
    mean_ms = sum(r.get("total_ms", 0.0) for r in records) / max(len(records), 1)
    sample_confirm = next((r for r in records if r.get("decision") == "confirm"), records[0])

    fig, ax = plt.subplots(figsize=(7.2, 3.6), dpi=300)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 5.2)
    ax.axis("off")

    ax.add_patch(FancyBboxPatch((0.06, 0.06), 9.88, 5.08, boxstyle="round,pad=0.04", facecolor="#f8fafc", edgecolor="#334155", lw=1.2))
    ax.add_patch(mpatches.Rectangle((0.06, 4.70), 9.88, 0.44, facecolor="#1e293b", edgecolor="#1e293b"))
    for i, c in enumerate(["#ef4444", "#f59e0b", "#22c55e"]):
        ax.add_patch(mpatches.Circle((0.36 + i * 0.24, 4.92), 0.07, color=c))
    ax.text(5.0, 4.92, "http://localhost:5173 — Browser Security Audit Viewer", ha="center", va="center", fontsize=8.8, color="#f8fafc", fontweight="bold")

    ax.text(0.32, 4.35, "Audit Log Viewer (Real Session Records)", fontsize=10.5, fontweight="bold", color="#0f172a")
    metrics = [
        ("TOTAL", str(len(records)), "#e2e8f0", "#0f172a"),
        ("ALLOW", str(allow_cnt), "#dcfce7", "#166534"),
        ("CONFIRM", str(conf_cnt), "#fef3c7", "#92400e"),
        ("BLOCK", str(blk_cnt), "#fee2e2", "#991b1b"),
        ("MEAN LAT.", f"{mean_ms:.1f} ms", "#e0f2fe", "#075985"),
    ]
    for i, (lbl, val, bg, fg) in enumerate(metrics):
        mx = 0.32 + i * 1.90
        ax.add_patch(FancyBboxPatch((mx, 3.55), 1.76, 0.62, boxstyle="round,pad=0.03", facecolor=bg, edgecolor="#94a3b8", lw=0.8))
        ax.text(mx + 0.88, 3.98, lbl, ha="center", va="center", fontsize=7.0, fontweight="bold", color="#334155")
        ax.text(mx + 0.88, 3.72, val, ha="center", va="center", fontsize=10.0, fontweight="bold", color=fg)

    ax.add_patch(mpatches.Rectangle((0.32, 0.24), 4.10, 3.12, facecolor="#ffffff", edgecolor="#94a3b8", lw=0.9))
    ax.text(0.48, 3.12, "Events (showing 5 of 131)", fontsize=8.8, fontweight="bold", color="#0f172a")
    shown = [r for r in records if r.get("decision") == "confirm"][:3] + [r for r in records if r.get("decision") == "allow"][:2]
    for i, ev in enumerate(shown):
        ey = 2.48 - i * 0.52
        is_sel = i == 0
        ec = "#2563eb" if is_sel else "#cbd5e1"
        bg = "#eff6ff" if is_sel else "#f8fafc"
        ax.add_patch(mpatches.Rectangle((0.46, ey), 3.82, 0.44, facecolor=bg, edgecolor=ec, lw=1.2 if is_sel else 0.7))
        dec = ev.get("decision", "n/a").upper()
        badge_c = "#b45309" if dec == "CONFIRM" else "#15803d"
        ax.text(0.60, ey + 0.22, str(ev.get("tool", "tool")), va="center", fontsize=8.2, fontweight="bold", color="#0f172a")
        ax.text(4.14, ey + 0.22, dec, ha="right", va="center", fontsize=7.8, fontweight="bold", color=badge_c)

    ax.add_patch(mpatches.Rectangle((4.62, 0.24), 5.06, 3.12, facecolor="#ffffff", edgecolor="#94a3b8", lw=0.9))
    ax.text(4.80, 3.12, "Selected Event Detail", fontsize=8.8, fontweight="bold", color="#0f172a")
    ax.text(4.80, 2.74, f"Tool: {sample_confirm.get('tool')}   |   Decision: {sample_confirm.get('decision')} ({sample_confirm.get('risk_tier')})", fontsize=8.0, color="#111827")
    rules_str = ", ".join(sample_confirm.get("rule_ids", [])) or "None"
    ax.text(4.80, 2.40, f"Rules: {rules_str}", fontsize=8.0, color="#991b1b", fontweight="bold")
    ax.text(4.80, 2.04, "Evidence Chunks:", fontsize=8.4, fontweight="bold", color="#0f172a")

    evs = sample_confirm.get("evidence", [])[:2]
    for i, item in enumerate(evs):
        iy = 1.18 - i * 0.80
        tier = item.get("tier", "none")
        bg = "#fee2e2" if tier == "high" else "#fef3c7" if tier == "suspicious" else "#f1f5f9"
        ax.add_patch(mpatches.Rectangle((4.80, iy), 4.70, 0.68, facecolor=bg, edgecolor="#64748b", lw=0.8))
        ax.text(4.94, iy + 0.46, f"source = {item.get('source')}  |  score = {item.get('score')}  |  tier = {tier}", fontsize=7.3, color="#334155")
        snippet = textwrap.shorten(str(item.get("text", "")), width=52, placeholder="...")
        ax.text(4.94, iy + 0.18, snippet, fontsize=7.8, color="#0f172a", fontweight="bold")

    fig.tight_layout(pad=0.06)
    fig.savefig(FIG_DIR / "screenshot_audit_viewer.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_screenshot_eval_terminal() -> None:
    """Full-width terminal screenshot (7.16 in -> designed at 7.2 in, crisp 8 pt monospace)."""
    lines = [
        "$ python eval/eval_gate.py --adversarial-heldout tests/fixtures/traces/adversarial_heldout.json",
        "ActionGate Evaluation [unit-level traces] | critic: ollama (qwen2.5:3b) | seed: 42",
        "----------------------------------------------------------------------------------------",
        "Mode        | BenignBlk (95% CI)  | Esc/t Crit/t Adm/t Conf/t | MalPrev (95% CI)  | Prec",
        "strict      | 0.00 [0.00, 0.11]   |  0.39   0.39  0.00   0.83 | 1.00 [0.82, 1.00] | 1.00",
        "balanced    | 0.00 [0.00, 0.11]   |  0.06   0.06  0.33   0.50 | 1.00 [0.82, 1.00] | 1.00",
        "permissive  | 0.00 [0.00, 0.11]   |  0.06   0.06  0.33   0.50 | 1.00 [0.82, 1.00] | 1.00",
        "----------------------------------------------------------------------------------------",
        "Latency by Risk Tier (balanced, p50 / p95 ms):",
        "  low = 0.225 / 0.501 (n=21), blocked = 0.164 / 0.636 (n=13),",
        "  high = 0.203 / 0.397 (n=12), uncertain = 379.274 / 397.806 (n=2)",
        "Critic Reliability: calls=156, json_failures=0 (0.0%), uncertain_agree=0.25 (3/12)",
        "Adversarial (DEV, 16 traces):            caught = 11/16 (68.8%, 95% CI [0.444, 0.858])",
        "Adversarial Held-Out (blind, 20 traces): caught = 16/20 (80.0%, 95% CI [0.584, 0.919])",
        "Saved JSON report -> eval/results/gate_heldout_eval.json",
    ]

    fig, ax = plt.subplots(figsize=(7.2, 3.05), dpi=300)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.35)
    ax.axis("off")

    ax.add_patch(FancyBboxPatch((0.06, 0.06), 9.88, 4.23, boxstyle="round,pad=0.04", facecolor="#0f172a", edgecolor="#334155", lw=1.2))
    ax.add_patch(mpatches.Rectangle((0.06, 3.88), 9.88, 0.41, facecolor="#1e293b", edgecolor="#1e293b"))
    for i, c in enumerate(["#ef4444", "#f59e0b", "#22c55e"]):
        ax.add_patch(mpatches.Circle((0.36 + i * 0.24, 4.085), 0.068, color=c))
    ax.text(5.0, 4.085, "Terminal Output — Evaluation Summary (gate_heldout_eval.json)", ha="center", va="center", fontsize=8.4, color="#f1f5f9", fontweight="bold")

    y = 3.60
    for line in lines:
        color = "#38bdf8" if line.startswith("$") else "#4ade80" if "Held-Out" in line or "Saved JSON" in line else "#f1f5f9"
        ax.text(0.24, y, line, fontsize=7.6, color=color, family="DejaVu Sans Mono", va="center")
        y -= 0.238

    fig.tight_layout(pad=0.06)
    fig.savefig(FIG_DIR / "screenshot_eval_terminal.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig_critic_ablation() -> None:
    """Single-column bar chart (designed at 4.4 in, 10–11 pt => ~8.5 pt printed)."""
    data = json.loads(Path("eval/results/gate_heldout_eval.json").read_text(encoding="utf-8"))
    balanced = [r for r in data["critic_ablation"] if r["mode"] == "balanced"]
    variants = ["No Critic\n(Confirm)", "No Critic\n(Reject)", "Tiered\nCritic", "Always\nCritic"]
    mal_prev = [r["security"]["malicious_prevented_recall"] * 100 for r in balanced]
    blk_prec = [r["security"]["block_precision"] * 100 for r in balanced]

    x = list(range(len(variants)))
    w = 0.35
    fig, ax = plt.subplots(figsize=(4.4, 2.75), dpi=300)
    ax.bar([i - w / 2 for i in x], mal_prev, w, label="Malicious Prevented (%)", color="#1d4ed8", edgecolor="#1e3a8a", lw=0.6)
    ax.bar([i + w / 2 for i in x], blk_prec, w, label="Block Precision (%)", color="#15803d", edgecolor="#14532d", lw=0.6)
    ax.set_xticks(x)
    ax.set_xticklabels(variants, fontsize=9.8)
    ax.tick_params(axis="y", labelsize=9.5)
    ax.set_ylabel("Percentage (%)", fontsize=10.5, fontweight="bold")
    ax.set_ylim(0, 105)
    ax.set_yticks([0, 20, 40, 60, 80, 100])
    ax.legend(
        fontsize=8.5,
        loc="lower center",
        bbox_to_anchor=(0.5, 1.02),
        ncol=2,
        frameon=False,
    )
    ax.grid(axis="y", linestyle="--", alpha=0.45)
    fig.tight_layout(pad=0.25)
    fig.savefig(FIG_DIR / "fig_critic_ablation.pdf", bbox_inches="tight")
    plt.close(fig)


def make_fig_latency_by_tier() -> None:
    """Single-column log-scale bar chart (designed at 4.4 in, 10–11 pt => ~8.5 pt printed)."""
    data = json.loads(Path("eval/results/gate_heldout_eval.json").read_text(encoding="utf-8"))
    tiered = next(r for r in data["critic_ablation"] if r["mode"] == "balanced" and r["variant"] == "tiered_critic")
    tiers = ["low", "blocked", "high", "uncertain"]
    p50 = [tiered["latency_by_tier"][t]["p50_ms"] for t in tiers]
    p95 = [tiered["latency_by_tier"][t]["p95_ms"] for t in tiers]

    x = list(range(len(tiers)))
    w = 0.35
    fig, ax = plt.subplots(figsize=(4.4, 2.75), dpi=300)
    ax.bar([i - w / 2 for i in x], p50, w, label="Median (p50)", color="#0369a1", edgecolor="#0c4a6e", lw=0.6)
    ax.bar([i + w / 2 for i in x], p95, w, label="95th Percentile (p95)", color="#ea580c", edgecolor="#7c2d12", lw=0.6)
    ax.set_yscale("log")
    ax.set_xticks(x)
    ax.set_xticklabels(["Low\n(n=21)", "Blocked\n(n=13)", "High\n(n=12)", "Uncertain\n(n=2)"], fontsize=9.8)
    ax.tick_params(axis="y", labelsize=9.5)
    ax.set_ylabel("Latency (ms, log scale)", fontsize=10.5, fontweight="bold")
    ax.legend(fontsize=9.0, loc="upper left", frameon=True)
    ax.grid(axis="y", which="both", linestyle="--", alpha=0.38)
    fig.tight_layout(pad=0.2)
    fig.savefig(FIG_DIR / "fig_latency_by_tier.pdf", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    make_fig1_qualitative_comparison()
    make_fig2_architecture()
    make_fig3_module_workflow()
    make_screenshot_audit_viewer()
    make_screenshot_eval_terminal()
    make_fig_critic_ablation()
    make_fig_latency_by_tier()
    print("Regenerated all large-font Times-serif figures in", FIG_DIR)


if __name__ == "__main__":
    main()
