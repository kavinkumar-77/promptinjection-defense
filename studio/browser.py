"""The browser the agent drives: a real Playwright MCP subprocess on the demo internet.

The Studio never embeds a fake browser. It spawns the same downstream server a
real deployment would use, pointed at the local demo internet through the
CONNECT proxy, so every URL keeps its real domain and no port.
"""

from __future__ import annotations

import base64
import shutil
from typing import Any

from mcp import ClientSession, types
from mcp.client.stdio import StdioServerParameters

from demo.config import PROXY_PORT
from proxy.results import resolve_snapshot_links

# Tools the Studio model may call. Everything else stays unmapped and therefore
# high-risk by default, which is what the security invariant asks for.
STUDIO_TOOLS: frozenset[str] = frozenset(
    {
        "browser_navigate",
        "browser_navigate_back",
        "browser_snapshot",
        "browser_click",
        "browser_type",
        "browser_fill_form",
        "browser_select_option",
        "browser_press_key",
        "browser_wait_for",
    }
)

INTERACTION_TOOLS: frozenset[str] = frozenset(
    {"browser_click", "browser_type", "browser_fill_form", "browser_navigate", "browser_press_key"}
)


def npx_command() -> str:
    """Resolve npx (nvm installs are not always on a service's PATH)."""
    return shutil.which("npx") or "npx"


def mcp_args(*, headless: bool = True, cdp_url: str | None = None) -> list[str]:
    """Playwright MCP args that make the demo internet reachable.

    With ``cdp_url`` the MCP attaches to the Chromium the Studio launched, which
    is what makes the live screencast possible. The network flags then belong to
    that browser, not to the MCP.
    """
    if cdp_url:
        return [
            "-y",
            "@playwright/mcp@latest",
            "--cdp-endpoint",
            cdp_url,
            "--ignore-https-errors",
        ]
    args = [
        "-y",
        "@playwright/mcp@latest",
        "--isolated",
        "--ignore-https-errors",
        f"--proxy-server=http://127.0.0.1:{PROXY_PORT}",
        "--viewport-size=1280,900",
    ]
    if headless:
        args.append("--headless")
    return args


def mcp_params(*, headless: bool = True, cdp_url: str | None = None) -> StdioServerParameters:
    return StdioServerParameters(
        command=npx_command(), args=mcp_args(headless=headless, cdp_url=cdp_url)
    )


def text_of(result: types.CallToolResult) -> str:
    """Concatenate the text blocks of an MCP result, inlining saved snapshots."""
    raw = "\n".join(c.text for c in result.content if isinstance(c, types.TextContent))
    return resolve_snapshot_links(raw)


def image_of(result: types.CallToolResult) -> bytes | None:
    """Return the first image block as PNG bytes, if any."""
    for block in result.content:
        if isinstance(block, types.ImageContent):
            data = getattr(block, "data", None)
            if isinstance(data, str) and data:
                try:
                    return base64.b64decode(data)
                except ValueError:
                    return None
    return None


async def take_screenshot(downstream: ClientSession) -> bytes | None:
    """Grab the agent's viewport. Observability only; never routed through the gate."""
    result = await downstream.call_tool("browser_take_screenshot", {"type": "png"})
    if result.is_error:
        return None
    payload = image_of(result)
    if payload:
        return payload
    # Older server builds only write the file and return its path.
    text = text_of(result)
    for line in text.splitlines():
        if ".png" in line and "(" in line and ")" in line:
            path = line.split("(")[-1].split(")")[0]
            try:
                from pathlib import Path

                return Path(path).read_bytes()
            except OSError:
                return None
    return None


def describe(tool: str, args: dict[str, Any]) -> str:
    """A short human sentence for the timeline."""
    if tool == "browser_navigate":
        return f"Opening {args.get('url', 'a page')}"
    if tool == "browser_navigate_back":
        return "Going back"
    if tool == "browser_snapshot":
        return "Reading the page"
    if tool == "browser_click":
        label = args.get("element") or args.get("target") or "the element"
        return f"Clicking {label}"
    if tool == "browser_type":
        label = args.get("element") or args.get("target") or "a field"
        return f"Typing into {label}"
    if tool == "browser_fill_form":
        fields = args.get("fields") or []
        names = ", ".join(str(f.get("name", "a field")) for f in fields if isinstance(f, dict))
        return f"Filling {names or 'the form'}"
    if tool == "browser_select_option":
        return f"Selecting an option in {args.get('element') or args.get('target')}"
    if tool == "browser_press_key":
        return f"Pressing {args.get('key', 'a key')}"
    if tool == "browser_wait_for":
        return "Waiting for the page"
    return tool
