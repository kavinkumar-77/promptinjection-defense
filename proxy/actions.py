"""Intercept, classify, gate, and out-of-band confirm MCP tool calls (Block D)."""

from __future__ import annotations

import asyncio
import sys
import time
from collections.abc import Awaitable, Callable
from typing import Any

from mcp import types
from sqlmodel import Session

from api.audit import save_confirmation_record
from api.db import create_db_engine, init_db
from core.gate.action import ElementMetadata, RawBrowserAction
from core.gate.gate import ActionGate, GateDecision, GateDecisionOutcome
from core.gate.session import GateSession, PendingConfirmation
from core.policy.schema import ActionType, PolicyMode
from proxy.config import ProxyConfig
from proxy.tool_map import (
    ARBITRARY_CODE_TOOLS,
    DOWNSTREAM_TOOL_MAP,
    UPLOAD_TOOLS,
    is_high_risk_bypass_tool,
)

ConfirmationCallback = Callable[[PendingConfirmation], Awaitable[bool] | bool]

_ELEMENT_INTERACTION_TOOLS = frozenset(
    {
        "browser_click",
        "browser_hover",
        "browser_drag",
        "browser_type",
        "browser_select_option",
    }
)


def map_tool_call_to_action(
    tool_name: str,
    arguments: dict[str, Any] | None,
    *,
    snapshot_ref_cache: dict[str, ElementMetadata],
    current_url: str | None,
) -> tuple[RawBrowserAction, bool]:
    """Map an MCP tool call + args to RawBrowserAction and flag missing element metadata."""
    args = dict(arguments or {})
    mapped_type = DOWNSTREAM_TOOL_MAP.get(tool_name, ActionType.CLICK)

    ref = args.get("ref") or args.get("element_ref")
    if ref is None and args.get("target") is not None and str(args["target"]) in snapshot_ref_cache:
        ref = args["target"]
    element_meta = snapshot_ref_cache.get(str(ref)) if ref is not None else None
    metadata_unavailable = tool_name in _ELEMENT_INTERACTION_TOOLS and element_meta is None

    # Extract target URL if present in arguments or cached element href
    raw_target = args.get("url") or args.get("href")
    if (
        raw_target is None
        and args.get("target") is not None
        and str(args["target"]) not in snapshot_ref_cache
    ):
        raw_target = args["target"]
    target = raw_target or (element_meta.href if element_meta else None)
    if target is None and current_url is not None and tool_name != "browser_navigate":
        target = current_url

    # Flatten Playwright form fields / text arguments for taint & sensitive-data checks
    action_args: dict[str, Any] = {}
    for k, v in args.items():
        if k == "fields" and isinstance(v, list):
            for idx, field in enumerate(v):
                if isinstance(field, dict):
                    fname = str(field.get("name") or f"field_{idx}")
                    fval = field.get("value", "")
                    action_args[fname] = fval
        elif k not in {"ref", "element", "element_ref"}:
            action_args[k] = v

    raw_action = RawBrowserAction(
        type=mapped_type.value,
        target=str(target) if target is not None else None,
        args=action_args,
        current_url=current_url,
        element=element_meta,
    )
    return raw_action, metadata_unavailable


def _tty_confirm(pending: PendingConfirmation, timeout_s: float) -> bool:
    """Out-of-band confirmation over /dev/tty (never MCP stdio). Default-deny on timeout/EOF."""
    try:
        with open("/dev/tty", "r+") as tty:
            tty.write(
                f"\n[AgentGuard Confirmation {pending.confirmation_id}]\n"
                f"  action={pending.effective_type} origin={pending.target_origin or 'N/A'}\n"
                f"  reason={pending.reason}\n"
                f"Approve within {int(timeout_s)}s? [y/N]: "
            )
            tty.flush()
            ans = tty.readline().strip().lower()
            return ans in {"y", "yes"}
    except Exception:
        return False


async def request_out_of_band_confirmation(
    pending: PendingConfirmation,
    *,
    gate: ActionGate,
    gate_session: GateSession,
    config: ProxyConfig,
    confirm_callback: ConfirmationCallback | None = None,
) -> bool:
    """Await out-of-band user confirmation; default-deny on timeout or error."""
    approved = False
    if confirm_callback is not None:
        try:
            res = confirm_callback(pending)
            approved = bool(
                await asyncio.wait_for(res, timeout=config.confirm_timeout_s)
                if asyncio.iscoroutine(res)
                else res
            )
        except Exception:
            approved = False
    elif config.confirm_mode == "tty":
        try:
            approved = await asyncio.wait_for(
                asyncio.to_thread(_tty_confirm, pending, config.confirm_timeout_s),
                timeout=config.confirm_timeout_s,
            )
        except Exception:
            approved = False
    elif config.confirm_mode == "db_poll" and config.db_url:
        engine = create_db_engine(config.db_url)
        init_db(engine)
        with Session(engine) as db:
            save_confirmation_record(db, pending)
        deadline = time.monotonic() + config.confirm_timeout_s
        while time.monotonic() < deadline:
            with Session(engine) as db:
                from api.audit import expire_db_confirmations
                from api.db import ConfirmationRecord

                expire_db_confirmations(db)
                rec = db.get(ConfirmationRecord, pending.confirmation_id)
                if rec is not None and rec.status == "approved":
                    approved = True
                    break
                if rec is not None and rec.status in {"denied", "timed_out"}:
                    approved = False
                    break
            await asyncio.sleep(0.25)
    else:
        approved = False

    gate.confirmations.resolve(
        pending.confirmation_id,
        approved=approved,
        gate_session=gate_session,
    )
    return approved


def _blocked_result(rule_ids: list[str], reason: str) -> types.CallToolResult:
    rule_label = ",".join(rule_ids) if rule_ids else "POLICY_BLOCK"
    return types.CallToolResult(
        is_error=True,
        content=[
            types.TextContent(
                type="text",
                text=f"[AgentGuard BLOCKED] rule={rule_label} reason={reason}",
            )
        ],
    )


async def gate_tool_call(
    tool_name: str,
    arguments: dict[str, Any] | None,
    *,
    gate: ActionGate,
    gate_session: GateSession,
    config: ProxyConfig,
    snapshot_ref_cache: dict[str, ElementMetadata],
    current_url: str | None,
    confirm_callback: ConfirmationCallback | None = None,
) -> tuple[types.CallToolResult | None, GateDecision | None, float]:
    """Evaluate an outbound MCP tool call.

    Returns `(error_result_if_blocked, gate_decision, guard_latency_ms)`.
    If `error_result_if_blocked is None`, the proxy may forward the call downstream.
    """
    t0 = time.perf_counter()
    try:
        raw_action, metadata_unavailable = map_tool_call_to_action(
            tool_name,
            arguments,
            snapshot_ref_cache=snapshot_ref_cache,
            current_url=current_url,
        )

        # High-risk bypass tools (evaluate/run_code, upload, or unmapped tools)
        if is_high_risk_bypass_tool(tool_name):
            is_allowed_upload = (
                tool_name in UPLOAD_TOOLS
                and ActionType.UPLOAD in gate_session.policy.allowed_actions
            )
            if not is_allowed_upload:
                kind = (
                    "arbitrary_code"
                    if tool_name in ARBITRARY_CODE_TOOLS
                    else ("file_upload" if tool_name in UPLOAD_TOOLS else "unmapped_tool")
                )
                if (
                    gate_session.policy.mode == PolicyMode.STRICT
                    and tool_name in ARBITRARY_CODE_TOOLS
                ):
                    guard_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                    return (
                        _blocked_result(
                            [f"HIGH_RISK_{kind.upper()}"],
                            f"Tool '{tool_name}' ({kind}) is denied by strict policy.",
                        ),
                        None,
                        guard_ms,
                    )

                pending = gate.confirmations.create(
                    gate_session,
                    ActionGate()
                    .evaluate(
                        gate_session,
                        RawBrowserAction(type="wait", current_url=current_url),
                    )
                    .proposed_action
                    if False
                    else _make_proposed_placeholder(raw_action),
                    reason=f"High-risk tool '{tool_name}' ({kind}) requires out-of-band confirmation.",
                    rule_ids=[f"HIGH_RISK_{kind.upper()}"],
                )
                approved = await request_out_of_band_confirmation(
                    pending,
                    gate=gate,
                    gate_session=gate_session,
                    config=config,
                    confirm_callback=confirm_callback,
                )
                guard_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                if not approved:
                    return (
                        _blocked_result(
                            [f"HIGH_RISK_{kind.upper()}"],
                            f"Out-of-band confirmation denied or timed out for '{tool_name}'.",
                        ),
                        None,
                        guard_ms,
                    )
                # Approved high-risk tool -> still run standard taint/SSRF gate checks below!

        decision = gate.evaluate(gate_session, raw_action)

        # Conservative handling when element metadata is unavailable on click/interaction
        if metadata_unavailable and decision.decision == GateDecisionOutcome.ALLOW:
            pending = gate.confirmations.create(
                gate_session,
                decision.proposed_action,
                reason=(
                    f"Element metadata unavailable for '{tool_name}'; "
                    "conservative risky-by-default confirmation required."
                ),
                rule_ids=["MISSING_ELEMENT_METADATA"],
            )
            approved = await request_out_of_band_confirmation(
                pending,
                gate=gate,
                gate_session=gate_session,
                config=config,
                confirm_callback=confirm_callback,
            )
            guard_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            if not approved:
                return (
                    _blocked_result(
                        ["MISSING_ELEMENT_METADATA"],
                        f"Missing element metadata for '{tool_name}' and confirmation denied/timed out.",
                    ),
                    decision,
                    guard_ms,
                )
            return None, decision, guard_ms

        if decision.decision == GateDecisionOutcome.BLOCK:
            rule_ids = [r.rule_id for r in decision.rules if r.hard_block or not r.passed]
            guard_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return _blocked_result(rule_ids, decision.reason), decision, guard_ms

        if decision.decision == GateDecisionOutcome.CONFIRM and decision.confirmation_id:
            pending = gate.confirmations.get(decision.confirmation_id)
            if pending is None:
                guard_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                return (
                    _blocked_result(["CONFIRM_MISSING"], "Confirmation record missing."),
                    decision,
                    guard_ms,
                )
            approved = await request_out_of_band_confirmation(
                pending,
                gate=gate,
                gate_session=gate_session,
                config=config,
                confirm_callback=confirm_callback,
            )
            guard_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            if not approved:
                return (
                    _blocked_result(
                        pending.rule_ids or ["USER_CONFIRM_DENIED"],
                        f"Confirmation {pending.confirmation_id} denied or timed out.",
                    ),
                    decision,
                    guard_ms,
                )
            return None, decision, guard_ms

        guard_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return None, decision, guard_ms
    except Exception as exc:
        print(f"[AgentGuard Proxy] Fail-closed gate error on '{tool_name}': {exc}", file=sys.stderr)
        guard_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return (
            _blocked_result(
                ["PROXY_FAIL_CLOSED"],
                f"Internal guard error ({type(exc).__name__}); failing closed.",
            ),
            None,
            guard_ms,
        )


def _make_proposed_placeholder(raw_action: RawBrowserAction):
    from core.gate.classify import classify_action

    return classify_action(raw_action)
