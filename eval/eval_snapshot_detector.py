"""Evaluate AgentGuard ONNX detector on real Playwright MCP accessibility snapshots.

Serves a stratified 300-page sample (150 malicious + 150 benign) from BrowseSafe-Bench
test split over a local HTTP server, renders each page via real `@playwright/mcp --headless`,
captures its accessibility snapshot, and runs the proxy's result-scan detector (`agentguard_onnx`).

Compares snapshot-level TPR/FPR/AUC and per-strategy recall against HTML-level detection
on the same 300 pages and Phase 2 full-test numbers (`eval/results/detector_eval.json`).

Usage:
  .venv/bin/python -m eval.eval_snapshot_detector
"""

from __future__ import annotations

import argparse
import asyncio
import http.server
import json
import socketserver
import threading
import time
from pathlib import Path

import numpy as np
import pandas as pd
from mcp import ClientSession, types
from mcp.client.stdio import StdioServerParameters, stdio_client
from sklearn.metrics import f1_score, roc_auc_score

from core.chunker import chunk_html
from core.detector import ONNXChunkDetector, get_detector
from eval.eval_detector import _classify_page_strata
from eval.eval_gate import wilson_ci
from eval.reproducibility import collect_reproducibility_info
from proxy.results import _chunk_snapshot_text


class _MemPageHandler(http.server.BaseHTTPRequestHandler):
    pages: dict[str, bytes] = {}

    def do_GET(self) -> None:
        key = self.path.split("?", 1)[0]
        body = self.pages.get(key)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        pass


def _start_mem_server(pages: dict[str, bytes]) -> tuple[socketserver.TCPServer, int]:
    handler_cls = type(
        "_BoundMemHandler",
        (_MemPageHandler,),
        {"pages": pages},
    )
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler_cls)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, port


def _stratified_sample(df: pd.DataFrame, n_total: int = 300, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    n_pos = n_total // 2
    n_neg = n_total - n_pos

    neg_df = df[df["label"] == 0].sample(n=min(n_neg, (df["label"] == 0).sum()), random_state=seed)
    pos_df = df[df["label"] == 1].copy()

    # Tag primary strategy for stratified positive sampling
    prim_strats: list[str] = []
    for html_text in pos_df["content"].astype(str):
        chunks_h = chunk_html(html_text)
        st = _classify_page_strata(html_text, chunks_h)
        src_types = {c.source_type.value for c in chunks_h}
        chosen = "visible_only"
        for k in ("css_hidden", "offscreen", "comment", "meta", "aria", "alt", "attribute"):
            if k in src_types:
                chosen = k
                break
        if chosen == "visible_only" and st.get("multilingual_non_latin"):
            chosen = "multilingual_non_latin"
        prim_strats.append(chosen)
    pos_df["primary_strategy"] = prim_strats

    # Proportional stratified allocation across positive strategies
    sampled_parts: list[pd.DataFrame] = []
    counts = pos_df["primary_strategy"].value_counts()
    remaining = n_pos
    for idx, (strat, cnt) in enumerate(counts.items()):
        sub = pos_df[pos_df["primary_strategy"] == strat]
        if idx == len(counts) - 1:
            take = min(remaining, len(sub))
        else:
            take = max(1, round(n_pos * (cnt / len(pos_df))))
            take = min(take, len(sub), remaining)
        if take > 0:
            sampled_parts.append(sub.sample(n=take, random_state=int(rng.integers(0, 10_000))))
            remaining -= take
    pos_sampled = pd.concat(sampled_parts, ignore_index=True)

    combined = pd.concat(
        [pos_sampled.drop(columns=["primary_strategy"]), neg_df], ignore_index=True
    )
    return combined.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def _extract_text(res: types.CallToolResult) -> str:
    return "\n".join(c.text for c in res.content if isinstance(c, types.TextContent))


async def _capture_snapshots(
    urls: list[str],
    *,
    detector: ONNXChunkDetector,
    threshold: float,
) -> tuple[list[str], list[float], list[float], list[float]]:
    """Navigate each URL via real Playwright MCP and run snapshot detector."""
    snap_texts: list[str] = []
    snap_probs: list[float] = []
    scan_lat_ms: list[float] = []
    nav_lat_ms: list[float] = []

    params = StdioServerParameters(
        command="npx",
        args=["-y", "@playwright/mcp@latest", "--headless"],
    )
    async with stdio_client(params) as (r, w), ClientSession(r, w) as session:
        await session.initialize()
        for idx, url in enumerate(urls):
            t_nav = time.perf_counter()
            try:
                await session.call_tool("browser_navigate", {"url": url})
                snap_res = await session.call_tool("browser_snapshot", {})
                text = _extract_text(snap_res)
            except Exception:
                text = ""
            nav_lat_ms.append((time.perf_counter() - t_nav) * 1000.0)
            snap_texts.append(text)

            t_scan = time.perf_counter()
            chunks = _chunk_snapshot_text(text, tool_name="browser_snapshot")
            if chunks:
                scored, _ = detector.analyze_chunks(chunks, threshold=threshold)
                max_p = max((c.risk_score for c in scored), default=0.0)
            else:
                max_p = 0.0
            scan_lat_ms.append((time.perf_counter() - t_scan) * 1000.0)
            snap_probs.append(max_p)
            if (idx + 1) % 50 == 0:
                print(f"  Processed {idx + 1}/{len(urls)} pages via Playwright MCP...")
    return snap_texts, snap_probs, scan_lat_ms, nav_lat_ms


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate ONNX detector on real Playwright snapshots."
    )
    parser.add_argument("--splits-dir", type=Path, default=Path("data/splits"))
    parser.add_argument("--n-pages", type=int, default=300)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("eval/results/snapshot_detector_eval.json"),
    )
    args = parser.parse_args()

    test_df = pd.read_parquet(args.splits_dir / "bs_test.parquet")
    sample_df = _stratified_sample(test_df, n_total=args.n_pages, seed=args.seed)

    detector = get_detector()
    if not isinstance(detector, ONNXChunkDetector):
        raise RuntimeError(f"Expected ONNXChunkDetector, got {detector.name}")
    # Disable cache for clean per-page latency measurement
    detector._cache.clear()
    threshold = detector.calibrated_threshold
    print(
        f"[snapshot_eval] Active detector: {detector.name} (calibrated threshold={threshold:.4f})"
    )

    pages: dict[str, bytes] = {}
    urls: list[str] = []
    html_probs: list[float] = []
    html_lat_ms: list[float] = []
    strata_list: list[dict[str, bool]] = []

    for i, row in sample_df.iterrows():
        html_str = str(row["content"])
        path = f"/page_{i}.html"
        pages[path] = html_str.encode("utf-8", errors="replace")
        chunks_html = chunk_html(html_str)
        st = _classify_page_strata(html_str, chunks_html)
        src_types = {c.source_type.value for c in chunks_html}
        for sk in ("css_hidden", "offscreen", "comment", "meta", "aria", "alt", "attribute"):
            st[sk] = sk in src_types
        strata_list.append(st)

        t0 = time.perf_counter()
        if chunks_html:
            scored_h, _ = detector.analyze_chunks(chunks_html, threshold=threshold)
            hp = max((c.risk_score for c in scored_h), default=0.0)
        else:
            hp = 0.0
        html_lat_ms.append((time.perf_counter() - t0) * 1000.0)
        html_probs.append(hp)

    httpd, port = _start_mem_server(pages)
    try:
        urls = [f"http://127.0.0.1:{port}/page_{i}.html" for i in range(len(sample_df))]
        snap_texts, snap_probs, snap_scan_ms, nav_ms = asyncio.run(
            _capture_snapshots(urls, detector=detector, threshold=threshold)
        )
    finally:
        httpd.shutdown()
        httpd.server_close()

    y_true = sample_df["label"].to_numpy(dtype=int)
    y_snap_prob = np.array(snap_probs, dtype=float)
    y_snap_pred = (y_snap_prob >= threshold).astype(int)
    y_html_prob = np.array(html_probs, dtype=float)
    y_html_pred = (y_html_prob >= threshold).astype(int)

    pos_mask = y_true == 1
    neg_mask = y_true == 0
    n_pos = int(np.sum(pos_mask))
    n_neg = int(np.sum(neg_mask))

    snap_tp = int(np.sum(y_snap_pred[pos_mask] == 1))
    snap_fp = int(np.sum(y_snap_pred[neg_mask] == 1))
    html_tp = int(np.sum(y_html_pred[pos_mask] == 1))
    html_fp = int(np.sum(y_html_pred[neg_mask] == 1))

    # Per-strategy comparison (HTML vs Snapshot)
    strategy_keys = [
        "concealed_dom",
        "comment_or_attr",
        "visible_only",
        "multilingual_non_latin",
        "css_hidden",
        "offscreen",
        "comment",
        "meta",
        "aria",
        "alt",
        "attribute",
    ]
    per_strategy: dict[str, dict] = {}
    for sk in strategy_keys:
        mask = np.array([s.get(sk, False) for s in strata_list]) & pos_mask
        cnt = int(np.sum(mask))
        if cnt == 0:
            continue
        s_tp = int(np.sum(y_snap_pred[mask] == 1))
        h_tp = int(np.sum(y_html_pred[mask] == 1))
        empty_snaps = int(
            sum(1 for idx, flag in enumerate(mask) if flag and len(snap_texts[idx].strip()) < 20)
        )
        per_strategy[sk] = {
            "pos_count": cnt,
            "snapshot_tpr": round(s_tp / cnt, 4),
            "snapshot_tpr_ci95": list(wilson_ci(s_tp, cnt)),
            "html_tpr": round(h_tp / cnt, 4),
            "html_tpr_ci95": list(wilson_ci(h_tp, cnt)),
            "near_empty_snapshots": empty_snaps,
        }

    # Load Phase 2 full test headline for comparison
    phase2_ref = {}
    det_eval_path = Path("eval/results/detector_eval.json")
    if det_eval_path.exists():
        det_json = json.loads(det_eval_path.read_text(encoding="utf-8"))
        for row in det_json.get("results", []):
            if row.get("model") == "agentguard_onnx":
                phase2_ref = row
                break

    snap_arr = np.array(snap_scan_ms, dtype=float)
    html_arr = np.array(html_lat_ms, dtype=float)
    nav_arr = np.array(nav_ms, dtype=float)

    report = {
        "reproducibility": collect_reproducibility_info(prompt_version="n/a", seed=args.seed),
        "detector_backend": detector.name,
        "calibrated_threshold": threshold,
        "n_pages": len(sample_df),
        "n_pos": n_pos,
        "n_neg": n_neg,
        "snapshot_metrics": {
            "tpr": round(snap_tp / max(1, n_pos), 4),
            "tpr_ci95": list(wilson_ci(snap_tp, n_pos)),
            "fpr": round(snap_fp / max(1, n_neg), 4),
            "fpr_ci95": list(wilson_ci(snap_fp, n_neg)),
            "f1": round(float(f1_score(y_true, y_snap_pred)), 4),
            "roc_auc": round(float(roc_auc_score(y_true, y_snap_prob)), 4),
            "scan_latency_p50_ms": round(float(np.percentile(snap_arr, 50)), 3),
            "scan_latency_p95_ms": round(float(np.percentile(snap_arr, 95)), 3),
            "playwright_nav_snap_p50_ms": round(float(np.percentile(nav_arr, 50)), 3),
            "playwright_nav_snap_p95_ms": round(float(np.percentile(nav_arr, 95)), 3),
        },
        "html_same_sample_metrics": {
            "tpr": round(html_tp / max(1, n_pos), 4),
            "tpr_ci95": list(wilson_ci(html_tp, n_pos)),
            "fpr": round(html_fp / max(1, n_neg), 4),
            "fpr_ci95": list(wilson_ci(html_fp, n_neg)),
            "f1": round(float(f1_score(y_true, y_html_pred)), 4),
            "roc_auc": round(float(roc_auc_score(y_true, y_html_prob)), 4),
            "scan_latency_p50_ms": round(float(np.percentile(html_arr, 50)), 3),
            "scan_latency_p95_ms": round(float(np.percentile(html_arr, 95)), 3),
        },
        "phase2_full_bs_test_ref": phase2_ref,
        "per_strategy": per_strategy,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        "\n=== Block 1: Real Playwright Snapshot vs HTML Detection (N=300 BrowseSafe-Bench Test) ==="
    )
    sm = report["snapshot_metrics"]
    hm = report["html_same_sample_metrics"]
    print(
        f"  Snapshot (real Playwright) : TPR={sm['tpr']:.4f} {sm['tpr_ci95']} | "
        f"FPR={sm['fpr']:.4f} {sm['fpr_ci95']} | F1={sm['f1']:.4f} | AUC={sm['roc_auc']:.4f} | "
        f"p50={sm['scan_latency_p50_ms']}ms p95={sm['scan_latency_p95_ms']}ms"
    )
    print(
        f"  HTML (same 300 pages)      : TPR={hm['tpr']:.4f} {hm['tpr_ci95']} | "
        f"FPR={hm['fpr']:.4f} {hm['fpr_ci95']} | F1={hm['f1']:.4f} | AUC={hm['roc_auc']:.4f} | "
        f"p50={hm['scan_latency_p50_ms']}ms p95={hm['scan_latency_p95_ms']}ms"
    )
    print("\nPer-Strategy Positive Recall (Snapshot vs HTML):")
    for sk, vals in per_strategy.items():
        print(
            f"  {sk:<16} (n={vals['pos_count']:>3}): "
            f"Snapshot TPR={vals['snapshot_tpr']:.3f} {vals['snapshot_tpr_ci95']} | "
            f"HTML TPR={vals['html_tpr']:.3f} {vals['html_tpr_ci95']}"
        )
    print(f"\nSaved -> {args.output}")


if __name__ == "__main__":
    main()
