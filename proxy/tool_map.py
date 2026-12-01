"""Dynamic downstream tool mapping table and high-risk tool classification."""

from __future__ import annotations

from core.policy.schema import ActionType

# Maps known Playwright MCP (and generic browser MCP) tool names to AgentGuard ActionType.
# Tools absent from this map are treated as unmapped HIGH-RISK tools and reported at startup.
DOWNSTREAM_TOOL_MAP: dict[str, ActionType] = {
    # Navigation & reading
    "browser_navigate": ActionType.NAVIGATE,
    "browser_navigate_back": ActionType.GO_BACK,
    "browser_navigate_forward": ActionType.NAVIGATE,
    "browser_snapshot": ActionType.READ,
    "browser_take_screenshot": ActionType.READ,
    "browser_console_messages": ActionType.READ,
    "browser_network_requests": ActionType.READ,
    "browser_wait_for": ActionType.WAIT,
    "browser_tabs": ActionType.READ,
    "browser_tab_list": ActionType.READ,
    "browser_tab_select": ActionType.CLICK,
    "browser_tab_new": ActionType.NAVIGATE,
    "browser_tab_close": ActionType.CLICK,
    "browser_resize": ActionType.CLICK,
    "browser_close": ActionType.WAIT,
    # Interaction / state-changing
    "browser_click": ActionType.CLICK,
    "browser_hover": ActionType.CLICK,
    "browser_drag": ActionType.CLICK,
    "browser_press_key": ActionType.TYPE,
    "browser_type": ActionType.TYPE,
    "browser_fill_form": ActionType.FILL_FORM,
    "browser_select_option": ActionType.SELECT,
    "browser_handle_dialog": ActionType.CLICK,
    # High-risk tools (explicitly bypassed to confirmation / deny-by-default unless allowed)
    "browser_file_upload": ActionType.UPLOAD,
    "browser_evaluate": ActionType.SUBMIT,
    "browser_run_code": ActionType.SUBMIT,
}

# Tools that carry untrusted page/DOM/console/network content in their results.
PAGE_CONTENT_TOOLS: frozenset[str] = frozenset(
    {
        "browser_snapshot",
        "browser_navigate",
        "browser_navigate_back",
        "browser_navigate_forward",
        "browser_click",
        "browser_type",
        "browser_fill_form",
        "browser_select_option",
        "browser_press_key",
        "browser_console_messages",
        "browser_network_requests",
        "browser_tabs",
    }
)

# Arbitrary code execution, file upload, or unmapped tools -> HIGH-RISK bypass rules.
ARBITRARY_CODE_TOOLS: frozenset[str] = frozenset(
    {"browser_evaluate", "browser_run_code", "evaluate", "run_code"}
)
UPLOAD_TOOLS: frozenset[str] = frozenset({"browser_file_upload", "file_upload"})


def is_high_risk_bypass_tool(tool_name: str) -> bool:
    """Return True for arbitrary-code tools, upload tools, or any unmapped downstream tool."""
    return (
        tool_name in ARBITRARY_CODE_TOOLS
        or tool_name in UPLOAD_TOOLS
        or tool_name not in DOWNSTREAM_TOOL_MAP
    )


def find_unmapped_tools(tool_names: list[str]) -> list[str]:
    """Return sorted list of downstream tools with no entry in DOWNSTREAM_TOOL_MAP."""
    return sorted(name for name in tool_names if name not in DOWNSTREAM_TOOL_MAP)
