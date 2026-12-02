"""CLI entrypoint (`agentguard-proxy` / `python -m proxy`) with out-of-band task/policy setup."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from core.detector import get_detector
from core.policy.compiler import compile as compile_policy
from core.policy.schema import PolicyMode
from proxy.config import ProxyConfig
from proxy.server import run_stdio_proxy


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentguard-proxy",
        description="Run AgentGuard MCP security proxy in front of a downstream browser MCP server.",
    )
    parser.add_argument(
        "--task",
        required=True,
        help="Trusted user task instruction (set out-of-band; never exposed to model modification).",
    )
    parser.add_argument(
        "--start-url",
        default=None,
        help="Optional starting URL for the task.",
    )
    parser.add_argument(
        "--mode",
        default=PolicyMode.BALANCED.value,
        choices=[m.value for m in PolicyMode],
        help="Policy strictness mode (strict | balanced | permissive).",
    )
    parser.add_argument(
        "--downstream",
        required=True,
        help='Downstream MCP command, e.g. "npx -y @playwright/mcp@latest --headless".',
    )
    parser.add_argument(
        "--passthrough",
        action="store_true",
        help="Pass-through mode with logging only (disables interception; for baseline timing).",
    )
    parser.add_argument(
        "--confirm-mode",
        default="tty",
        choices=["auto_deny", "tty", "db_poll"],
        help="Out-of-band confirmation channel when actions require approval.",
    )
    parser.add_argument(
        "--confirm-timeout",
        type=float,
        default=60.0,
        help="Confirmation timeout in seconds before default-deny.",
    )
    parser.add_argument(
        "--db-url",
        default=None,
        help="Optional SQLite DB URL for out-of-band confirmation polling.",
    )
    parser.add_argument(
        "--audit-log",
        default=None,
        help="Optional JSONL file path to append proxy audit events.",
    )
    parser.add_argument(
        "--prefer-llm",
        action="store_true",
        help="Prefer local LLM compiler for policy compilation (clamped afterwards).",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    config = ProxyConfig(
        task=args.task,
        start_url=args.start_url,
        mode=PolicyMode(args.mode),
        downstream_command=ProxyConfig.parse_downstream(args.downstream),
        passthrough=args.passthrough,
        prefer_llm_policy=args.prefer_llm,
        confirm_mode=args.confirm_mode,
        confirm_timeout_s=args.confirm_timeout,
        db_url=args.db_url,
        audit_log_path=args.audit_log,
    )

    policy = compile_policy(
        config.task,
        config.start_url,
        prefer_llm=config.prefer_llm_policy,
        mode=config.mode,
    )
    # Print compiled policy & active detector backend to stderr ONLY (stdout is MCP stdio JSON-RPC)
    active_detector = get_detector()
    print("=== AgentGuard Compiled Task Policy (Out-of-Band) ===", file=sys.stderr)
    print(f"Active detector backend: {active_detector.name}", file=sys.stderr)
    print(json.dumps(policy.model_dump(mode="json"), indent=2), file=sys.stderr)
    print("=====================================================", file=sys.stderr)

    asyncio.run(run_stdio_proxy(config))


if __name__ == "__main__":
    main()
