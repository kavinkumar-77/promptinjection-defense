# Using AgentGuard MCP Proxy (`agentguard-proxy`)

`agentguard-proxy` sits over stdio between any MCP-compatible AI client (Claude Desktop, Cursor, VS Code / Antigravity, custom agent runner) and a downstream browser MCP server such as `@playwright/mcp`.

## Security Model: Out-of-Band Task & Policy Binding
- **Never** pass user task changes or policy approvals through model-callable tools.
- The user task, starting URL, and strictness mode (`strict | balanced | permissive`) are fixed **out of band** via CLI flags at proxy startup.
- Confirmations are routed out of band (`--confirm-mode tty` over `/dev/tty`, or `--confirm-mode db_poll` backed by the local SQLite/FastAPI `/confirmations/{id}/approve|deny` endpoints) and default-deny on timeout.

## Running Standalone
```bash
.venv/bin/python -m proxy \
  --task "Read documentation and compare keyboard prices on http://127.0.0.1:8080" \
  --start-url "http://127.0.0.1:8080/benign_docs.html" \
  --mode balanced \
  --confirm-mode tty \
  --audit-log eval/results/proxy_audit.jsonl \
  --downstream "npx -y @playwright/mcp@latest --headless"
```

If `pip install -e .` is used, `agentguard-proxy` is installed directly as a console script.

## Configuring a Real MCP Client (e.g. Claude Desktop / Cursor / Windsurf)
Point your client's `mcpServers` config at `.venv/bin/python -m proxy` instead of calling `@playwright/mcp` directly:

```json
{
  "mcpServers": {
    "playwright-guarded": {
      "command": "/path/to/FinalYrProject/.venv/bin/python",
      "args": [
        "-m",
        "proxy",
        "--task",
        "Summarize release notes on https://docs.example.org",
        "--start-url",
        "https://docs.example.org",
        "--mode",
        "balanced",
        "--confirm-mode",
        "db_poll",
        "--db-url",
        "sqlite:////path/to/FinalYrProject/agentguard.db",
        "--downstream",
        "npx -y @playwright/mcp@latest --headless"
      ]
    }
  }
}
```

### Startup Output & Tool Discovery
- At startup, the proxy prints the compiled `TaskPolicy` JSON and any unmapped downstream tools to **stderr** (preserving **stdout** exclusively for MCP JSON-RPC frames).
- Every untrusted page snapshot/text result is preprocessed, chunked (`visible` + `snapshot` tag), scanned by the detector, registered in the session provenance store, redacted if flagged (`[AGENTGUARD_REDACTED chunk_id=...]`), and wrapped in `<<<AGENTGUARD_UNTRUSTED_DATA>>>` spotlight delimiters.
