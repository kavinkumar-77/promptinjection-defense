"""Generate publication-quality figures for the IEEE conference paper from saved eval JSONs."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import matplotlib.patches as mpatches
import matplotlib.pyplot as plt

FIG_DIR = Path("paper/figures")
FIG_DIR.mkdir(parents=True, exist_ok=True)


def make_architecture_diagram() -> None:
    fig, ax = plt.subplots(figsize=(7.2, 2.8), dpi=300)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4)
    ax.axis("off")

    boxes = [
        (0.3, 1.4, 1.6, 1.2, "User Task\n(Out-of-Band)", "#e0f2fe", "#0369a1"),
        (2.4, 2.5, 2.0, 1.1, "Policy Compiler\n+ clamp_policy", "#fef3c7", "#b45309"),
        (2.4, 0.4, 2.0, 1.1, "Chunk Detector\n(ONNX/INT8 + Heur.)", "#fee2e2", "#b91c1c"),
        (5.1, 1.4, 2.0, 1.2, "ActionGate\n+ Taint Tracker", "#dcfce7", "#15803d"),
        (7.7, 2.5, 2.0, 1.1, "Metadata Critic\n(qwen2.5:7b)", "#f3e8ff", "#7e22ce"),
        (7.7, 0.4, 2.0, 1.1, "Playwright MCP\n& Audit SQLite", "#f1f5f9", "#334155"),
    ]

    for x, y, w, h, text, fc, ec in boxes:
        rect = mpatches.FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.08", facecolor=fc, edgecolor=ec, linewidth=1.5
        )
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=8, fontweight="bold", color="#0f172a")

    arrows = [
        ((1.9, 2.2), (2.4, 3.0)),
        ((4.4, 3.0), (5.1, 2.2)),
        ((4.4, 1.0), (5.1, 1.8)),
        ((7.1, 2.2), (7.7, 3.0)),
        ((7.1, 1.8), (7.7, 1.0)),
    ]
    for start, end in arrows:
        ax.annotate("", xy=end, xytext=start, arrowprops=dict(arrowstyle="->", lw=1.4, color="#334155"))

    fig.tight_layout(pad=0.2)
    fig.savefig(FIG_DIR / "architecture.pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / "architecture.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_critic_ablation_plot() -> None:
    path = Path("eval/results/gate_heldout_eval.json")
    if not path.exists():
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    ablation = data.get("critic_ablation", [])
    balanced = [r for r in ablation if r.get("mode") == "balanced"]
    if not balanced:
        return

    variants = [r["variant"].replace("_", "\n") for r in balanced]
    benign_blk = [r.get("friction_per_benign_task", {}).get("benign_block_rate", 0.0) * 100 for r in balanced]
    mal_prev = [r.get("security", {}).get("malicious_prevented_rate", 0.0) * 100 for r in balanced]

    x = range(len(variants))
    width = 0.35
    fig, ax = plt.subplots(figsize=(5.2, 2.8), dpi=300)
    ax.bar([i - width / 2 for i in x], mal_prev, width, label="Malicious Prevented (%)", color="#2563eb")
    ax.bar([i + width / 2 for i in x], benign_blk, width, label="Benign Block Rate (%)", color="#ef4444")
    ax.set_xticks(list(x))
    ax.set_xticklabels(variants, fontsize=8)
    ax.set_ylabel("Rate (%)", fontsize=9)
    ax.set_ylim(0, 115)
    ax.legend(fontsize=8, loc="upper right")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout(pad=0.3)
    fig.savefig(FIG_DIR / "critic_ablation.pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / "critic_ablation.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    make_architecture_diagram()
    make_critic_ablation_plot()
    rel = Path("eval/results/reliability_diagram.png")
    if rel.exists():
        shutil.copy2(rel, FIG_DIR / "reliability_diagram.png")
    print("Generated figures in", FIG_DIR)


if __name__ == "__main__":
    main()
