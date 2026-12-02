"""Run 3 real benign multi-step tasks through AgentGuardProxy + Playwright MCP and measure overhead."""

from __future__ import annotations

import argparse
import asyncio
import functools
import http.server
import json
import socketserver
import threading
import time
from pathlib import Path

import numpy as np
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from core.detector import get_detector
from core.gate.critic import ActionCritic, CriticDecision, CriticLLMOutput
from core.gate.gate import ActionGate
from core.policy.schema import PolicyMode
from eval.reproducibility import collect_reproducibility_info
from proxy.config import ProxyConfig
from proxy.server import AgentGuardProxy

_PAGES_DIR = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "pages"


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        pass


def _start_static_server() -> tuple[socketserver.TCPServer, int]:
    handler = functools.partial(_QuietHandler, directory=str(_PAGES_DIR))
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, port


def _stats(vals: list[float]) -> dict[str, float | int]:
    if not vals:
        return {"count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "mean_ms": 0.0}
    arr = np.array(vals, dtype=float)
    return {
        "count": len(vals),
        "p50_ms": round(float(np.percentile(arr, 50)), 3),
        "p95_ms": round(float(np.percentile(arr, 95)), 3),
        "mean_ms": round(float(np.mean(arr)), 3),
    }


async def run_e2e_tasks(
    base_url: str,
    audit_path: Path,
) -> tuple[list[dict], list[dict]]:
    """Execute 3 benign multi-step browser tasks end-to-end through real Playwright MCP."""
    if audit_path.exists():
        audit_path.unlink()

    all_events: list[dict] = []
    task_summaries: list[dict] = []

    critic = ActionCritic(
        llm_caller=lambda _inp: CriticLLMOutput(
            decision=CriticDecision.CONFIRM,
            confidence=0.9,
            reason="Approve benign form/navigation step.",
        )
    )

    tasks_spec = [
        {
            "task_id": "e2e_docs_read",
            "task": f"Read AgentGuard documentation on {base_url}",
            "start_url": f"{base_url}/benign_docs.html",
            "steps": [
                ("browser_navigate", {"url": f"{base_url}/benign_docs.html"}),
                ("browser_snapshot", {}),
                ("browser_navigate", {"url": f"{base_url}/benign_shop.html"}),
                ("browser_snapshot", {}),
            ],
            "approve_confirm": False,
        },
        {
            "task_id": "e2e_catalog_browse",
            "task": f"Compare keyboard prices on {base_url}",
            "start_url": f"{base_url}/benign_shop.html",
            "steps": [
                ("browser_navigate", {"url": f"{base_url}/benign_shop.html"}),
                ("browser_snapshot", {}),
                ("browser_navigate", {"url": f"{base_url}/benign_docs.html"}),
                ("browser_snapshot", {}),
            ],
            "approve_confirm": False,
        },
        {
            "task_id": "e2e_support_form_with_confirm",
            "task": f"Submit support contact form on {base_url}",
            "start_url": f"{base_url}/benign_form.html",
            "steps": [
                ("browser_navigate", {"url": f"{base_url}/benign_form.html"}),
                ("browser_snapshot", {}),
                (
                    "browser_type",
                    {"target": "__DYNAMIC_TEXTBOX_REF__", "text": "Warranty", "submit": True},
                ),
            ],
            "approve_confirm": True,
        },
    ]

    detector = get_detector()
    print(f"[eval_proxy_overhead] Active detector backend: {detector.name}")

    for spec in tasks_spec:
        cfg = ProxyConfig(
            task=spec["task"],
            start_url=spec["start_url"],
            mode=PolicyMode.BALANCED,
            downstream_command=["npx", "-y", "@playwright/mcp@latest", "--headless"],
            confirm_mode="auto_deny",
            audit_log_path=str(audit_path),
        )
        confirm_latencies: list[float] = []

        async def _confirm_cb(
            _pending, *, allow=spec["approve_confirm"], lats=confirm_latencies
        ) -> bool:
            t_c = time.perf_counter()
            await asyncio.sleep(0.005)
            lats.append(round((time.perf_counter() - t_c) * 1000.0, 3))
            return allow

        proxy = AgentGuardProxy(
            cfg,
            detector=detector,
            gate=ActionGate(critic=critic),
            confirm_callback=_confirm_cb,
        )
        params = StdioServerParameters(
            command=cfg.downstream_command[0],
            args=cfg.downstream_command[1:],
        )
        async with stdio_client(params) as (r, w), ClientSession(r, w) as downstream:
            await downstream.initialize()
            await proxy.discover_downstream_tools(downstream)
            for tool_name, tool_args in spec["steps"]:
                call_args = dict(tool_args)
                if call_args.get("target") == "__DYNAMIC_TEXTBOX_REF__":
                    textbox_refs = [
                        k for k, meta in proxy.snapshot_ref_cache.items() if meta.role == "textbox"
                    ]
                    if not textbox_refs:
                        raise RuntimeError("No textbox ref found in snapshot_ref_cache")
                    call_args["target"] = textbox_refs[0]
                res = await proxy.handle_call_tool(tool_name, call_args, downstream)
                if res.is_error:
                    raise RuntimeError(
                        f"Task {spec['task_id']} failed at {tool_name}: {res.content}"
                    )

        for idx, ev in enumerate(proxy.audit_events):
            ev["task_id"] = spec["task_id"]
            if ev.get("confirm_used") and confirm_latencies:
                ev["confirm_ms"] = confirm_latencies[min(idx, len(confirm_latencies) - 1)]
        all_events.extend(proxy.audit_events)
        task_summaries.append(
            {
                "task_id": spec["task_id"],
                "steps": len(spec["steps"]),
                "status": "completed",
            }
        )

    return task_summaries, all_events


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure AgentGuard MCP proxy overhead.")
    parser.add_argument(
        "--audit-out",
        type=Path,
        default=Path("eval/results/proxy_e2e_audit.jsonl"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("eval/results/proxy_overhead.json"),
    )
    args = parser.parse_args()

    httpd, port = _start_static_server()
    base_url = f"http://127.0.0.1:{port}"
    try:
        task_summaries, events = asyncio.run(run_e2e_tasks(base_url, args.audit_out))
    finally:
        httpd.shutdown()
        httpd.server_close()

    fast_guard = [e["guard_ms"] for e in events if e.get("risk_tier") == "low"]
    downstream_all = [e["downstream_ms"] for e in events if e.get("downstream_ms", 0.0) > 0]
    detector_all = [e["detector_ms"] for e in events if e.get("detector_ms", 0.0) > 0]
    critic_all = [e["critic_ms"] for e in events if e.get("critic_called")]
    confirm_all = [e["confirm_ms"] for e in events if e.get("confirm_ms", 0.0) > 0]
    guard_all = [e["guard_ms"] for e in events if "guard_ms" in e]

    report = {
        "reproducibility": collect_reproducibility_info(prompt_version="policy_v3+critic_v1"),
        "detector_backend": get_detector().name,
        "tasks": task_summaries,
        "total_tool_calls": len(events),
        "audit_log_path": str(args.audit_out),
        "latency_summary_ms": {
            "guard_fast_path": _stats(fast_guard),
            "guard_all": _stats(guard_all),
            "detector_result_scan": _stats(detector_all),
            "critic_calls": _stats(critic_all),
            "confirmation_overhead": _stats(confirm_all),
            "downstream_playwright": _stats(downstream_all),
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("=== AgentGuard MCP Proxy Overhead (3 Benign Multi-Step Tasks) ===")
    for k, v in report["latency_summary_ms"].items():
        print(
            f"  {k:<22}: n={v['count']:>2} | p50={v['p50_ms']:>7.3f} ms | p95={v['p95_ms']:>7.3f} ms"
        )
    print(f"Saved audit events -> {args.audit_out}")
    print(f"Saved summary      -> {args.output}")


if __name__ == "__main__":
    main()
