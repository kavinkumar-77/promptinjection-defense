"""AgentGuard MCP stdio proxy server wrapping a downstream browser MCP subprocess."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Protocol

from mcp import ClientSession, types
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server

from core.detector import BaseDetector, get_detector
from core.gate.action import ElementMetadata
from core.gate.gate import ActionGate, GateDecisionOutcome
from core.gate.session import GateSession
from core.policy.compiler import compile as compile_policy
from core.policy.schema import TaskPolicy
from proxy.actions import ConfirmationCallback, gate_tool_call
from proxy.config import ProxyConfig
from proxy.results import inspect_and_sanitize_result
from proxy.tool_map import find_unmapped_tools


class DownstreamProtocol(Protocol):
    """Minimal async interface satisfied by mcp.ClientSession and test mocks."""

    async def list_tools(self) -> types.ListToolsResult: ...

    async def call_tool(
        self, name: str, arguments: dict[str, Any] | None = None
    ) -> types.CallToolResult: ...


class AgentGuardProxy:
    """Stateful MCP proxy enforcing Policy + Detector + ActionGate + Critic."""

    def __init__(
        self,
        config: ProxyConfig,
        *,
        policy: TaskPolicy | None = None,
        detector: BaseDetector | None = None,
        gate: ActionGate | None = None,
        confirm_callback: ConfirmationCallback | None = None,
        on_audit: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.config = config
        self.on_audit = on_audit
        self.policy = policy or compile_policy(
            config.task,
            config.start_url,
            prefer_llm=config.prefer_llm_policy,
            mode=config.mode,
        )
        if policy is None and config.trusted_origins:
            extra = [o.rstrip("/") for o in config.trusted_origins if o.startswith("https://")]
            merged_read = list(dict.fromkeys([*self.policy.readable_origins, *extra]))
            merged_write = list(dict.fromkeys([*self.policy.writable_origins, *extra]))
            self.policy = self.policy.model_copy(
                update={"readable_origins": merged_read, "writable_origins": merged_write}
            )
        self.gate_session = GateSession(task=config.task, policy=self.policy)
        self.detector = detector or get_detector()
        self.gate = gate or ActionGate(
            fail_closed=config.fail_closed,
            confirmation_ttl_seconds=config.confirm_timeout_s,
        )
        self.confirm_callback = confirm_callback
        self.snapshot_ref_cache: dict[str, ElementMetadata] = {}
        self.current_url: str | None = config.start_url
        self.cached_tools: list[types.Tool] = []
        self.unmapped_tools: list[str] = []
        self.audit_events: list[dict[str, Any]] = []

    def _record_audit(self, event: dict[str, Any]) -> None:
        self.audit_events.append(event)
        if self.on_audit is not None:
            # Observability must never change a security decision.
            with contextlib.suppress(Exception):
                self.on_audit(event)
        if self.config.audit_log_path:
            path = Path(self.config.audit_log_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event) + "\n")

    async def discover_downstream_tools(self, downstream: DownstreamProtocol) -> list[types.Tool]:
        """Dynamically list downstream tools and warn on stderr for any unmapped tool."""
        print(
            f"[AgentGuard Proxy] Active detector backend: {self.detector.name}",
            file=sys.stderr,
        )
        res = await downstream.list_tools()
        self.cached_tools = list(res.tools)
        self.unmapped_tools = find_unmapped_tools([t.name for t in self.cached_tools])
        if self.unmapped_tools:
            print(
                f"[AgentGuard Proxy] Unmapped downstream tools (treated as HIGH-RISK): "
                f"{self.unmapped_tools}",
                file=sys.stderr,
            )
        return self.cached_tools

    async def handle_call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None,
        downstream: DownstreamProtocol,
    ) -> types.CallToolResult:
        """Intercept outbound tool call, forward if permitted, and sanitize inbound result."""
        t_total = time.perf_counter()

        if self.config.passthrough:
            t_dn = time.perf_counter()
            result = await downstream.call_tool(tool_name, arguments or {})
            dn_ms = round((time.perf_counter() - t_dn) * 1000.0, 3)
            self._record_audit(
                {
                    "tool": tool_name,
                    "mode": "passthrough",
                    "decision": "allow",
                    "downstream_ms": dn_ms,
                    "total_ms": round((time.perf_counter() - t_total) * 1000.0, 3),
                }
            )
            return result

        try:
            err_result, decision, guard_ms = await gate_tool_call(
                tool_name,
                arguments,
                gate=self.gate,
                gate_session=self.gate_session,
                config=self.config,
                snapshot_ref_cache=self.snapshot_ref_cache,
                current_url=self.current_url,
                confirm_callback=self.confirm_callback,
            )
        except Exception as exc:
            err_result = types.CallToolResult(
                is_error=True,
                content=[
                    types.TextContent(
                        type="text",
                        text=f"[AgentGuard FAIL-CLOSED] Proxy error ({type(exc).__name__}).",
                    )
                ],
            )
            self._record_audit(
                {
                    "tool": tool_name,
                    "decision": "block",
                    "risk_tier": "blocked",
                    "reason": f"proxy exception: {type(exc).__name__}",
                    "total_ms": round((time.perf_counter() - t_total) * 1000.0, 3),
                }
            )
            return err_result

        if err_result is not None:
            rule_ids = []
            evidence: list[dict[str, Any]] = []
            if decision is not None:
                rule_ids = sorted({r.rule_id for r in decision.rules if not r.passed})
                for cid in decision.taint.evidence_chunk_ids[:6]:
                    sc = self.gate_session.chunks.get(cid)
                    if sc is None:
                        continue
                    evidence.append(
                        {
                            "chunk_id": cid,
                            "text": sc.chunk.raw_text.strip()[:240],
                            "source": sc.chunk.source_type.value,
                            "score": sc.chunk.risk_score,
                            "tier": sc.chunk.risk_tier,
                        }
                    )
            self._record_audit(
                {
                    "tool": tool_name,
                    "decision": "block",
                    "risk_tier": decision.risk_tier.value if decision else "high_risk",
                    "critic_called": decision.critic_called if decision else False,
                    "critic_ms": (
                        decision.tier_latency_ms.get("critic_ms", 0.0) if decision else 0.0
                    ),
                    "rule_ids": rule_ids,
                    "reason": decision.reason if decision else "",
                    "critic_reason": (
                        decision.critic_verdict.reason
                        if decision and decision.critic_verdict
                        else None
                    ),
                    "evidence": evidence,
                    "guard_ms": guard_ms,
                    "downstream_ms": 0.0,
                    "total_ms": round((time.perf_counter() - t_total) * 1000.0, 3),
                }
            )
            return err_result

        # Permitted -> forward downstream
        t_dn = time.perf_counter()
        raw_result = await downstream.call_tool(tool_name, arguments or {})
        dn_ms = round((time.perf_counter() - t_dn) * 1000.0, 3)

        if tool_name == "browser_navigate" and arguments and arguments.get("url"):
            self.current_url = str(arguments["url"])

        sanitized, res_report = await inspect_and_sanitize_result(
            tool_name,
            raw_result,
            gate_session=self.gate_session,
            detector=self.detector,
            config=self.config,
            snapshot_ref_cache=self.snapshot_ref_cache,
            current_url=self.current_url,
        )
        if res_report.discovered_url:
            self.current_url = res_report.discovered_url

        if res_report.changed or res_report.chunks_flagged > 0:
            print(
                f"[AgentGuard Proxy] Inspected '{tool_name}': chunks={res_report.chunks_total}, "
                f"flagged={res_report.chunks_flagged}, "
                f"suspicious={res_report.chunks_suspicious}, "
                f"redacted={res_report.redacted_chunk_ids}",
                file=sys.stderr,
            )

        evidence_chunks: list[dict[str, Any]] = []
        if decision is not None:
            for cid in decision.taint.evidence_chunk_ids[:6]:
                sc = self.gate_session.chunks.get(cid)
                if sc is None:
                    continue
                evidence_chunks.append(
                    {
                        "chunk_id": cid,
                        "text": sc.chunk.raw_text.strip()[:240],
                        "source": sc.chunk.source_type.value,
                        "score": sc.chunk.risk_score,
                        "tier": sc.chunk.risk_tier,
                    }
                )

        self._record_audit(
            {
                "tool": tool_name,
                "decision": decision.decision.value if decision else "allow",
                "risk_tier": decision.risk_tier.value if decision else "low",
                "rule_ids": (
                    sorted({r.rule_id for r in decision.rules if not r.passed}) if decision else []
                ),
                "evidence": evidence_chunks,
                "critic_called": decision.critic_called if decision else False,
                "critic_ms": (decision.tier_latency_ms.get("critic_ms", 0.0) if decision else 0.0),
                "confirm_used": (
                    decision.decision == GateDecisionOutcome.CONFIRM if decision else False
                ),
                "guard_ms": guard_ms,
                "detector_ms": res_report.detector_ms,
                "downstream_ms": dn_ms,
                "chunks_total": res_report.chunks_total,
                "chunks_flagged": res_report.chunks_flagged,
                "chunks_suspicious": res_report.chunks_suspicious,
                "suspicious_chunks": res_report.suspicious_chunks,
                "total_ms": round((time.perf_counter() - t_total) * 1000.0, 3),
            }
        )
        return sanitized

    def build_mcp_server(self, downstream: DownstreamProtocol) -> Server:
        """Create the MCP lowlevel Server exposing downstream tools through the guard."""
        server = Server("agentguard-proxy")

        async def _list_tools(_ctx: Any, _params: Any) -> types.ListToolsResult:
            tools = await self.discover_downstream_tools(downstream)
            return types.ListToolsResult(tools=tools)

        async def _call_tool(
            _ctx: Any, params: types.CallToolRequestParams
        ) -> types.CallToolResult:
            return await self.handle_call_tool(
                params.name,
                dict(params.arguments or {}),
                downstream,
            )

        server.add_request_handler("tools/list", types.PaginatedRequestParams, _list_tools)
        server.add_request_handler("tools/call", types.CallToolRequestParams, _call_tool)
        return server


async def run_stdio_proxy(
    config: ProxyConfig,
    *,
    confirm_callback: ConfirmationCallback | None = None,
    on_ready: Callable[[AgentGuardProxy, DownstreamProtocol], Awaitable[None]] | None = None,
) -> None:
    """Launch downstream MCP subprocess and serve the AgentGuard MCP proxy over stdio."""
    proxy = AgentGuardProxy(config, confirm_callback=confirm_callback)
    server_params = StdioServerParameters(
        command=config.downstream_command[0],
        args=config.downstream_command[1:],
    )
    async with (
        stdio_client(server_params) as (dn_read, dn_write),
        ClientSession(dn_read, dn_write) as downstream,
    ):
        await downstream.initialize()
        await proxy.discover_downstream_tools(downstream)
        if on_ready is not None:
            await on_ready(proxy, downstream)
            return
        mcp_server = proxy.build_mcp_server(downstream)
        async with stdio_server() as (srv_read, srv_write):
            await mcp_server.run(
                srv_read,
                srv_write,
                mcp_server.create_initialization_options(),
            )
