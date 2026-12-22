"""Preflight for the presentation environment.

Checks Ollama + models, Chromium, Playwright MCP, the demo server, every host,
the CONNECT proxy and the canary. Exits non-zero if anything is missing.
"""

from __future__ import annotations

import http.client
import shutil
import socket
import ssl
import threading
from pathlib import Path

from demo.app import make_server
from demo.config import ALL_HOSTS, CANARY_LOG
from demo.netproxy import make_proxy
from demo.secrets import SECRETS_BY_FIELD

_OK = "\033[32mPASS\033[0m"
_FAIL = "\033[31mFAIL\033[0m"


def _unverified() -> ssl.SSLContext:
    return ssl._create_unverified_context()  # noqa: S323 - local demo cert only


def _get(
    port: int, host: str, path: str = "/", headers: dict[str, str] | None = None
) -> tuple[int, str]:
    merged = {"Host": host, **(headers or {})}
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=_unverified(), timeout=5)
    conn.request("GET", path, headers=merged)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", errors="replace")
    conn.close()
    return resp.status, body


def _probe_proxy(proxy_port: int, host: str) -> str:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    sock.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(1)
        if not chunk:
            raise RuntimeError("proxy closed during CONNECT")
        head += chunk
    if b"200" not in head.split(b"\r\n", 1)[0]:
        raise RuntimeError(f"proxy CONNECT failed: {head!r}")
    tls = _unverified().wrap_socket(sock, server_hostname=host)
    tls.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    data = b""
    while True:
        chunk = tls.recv(65536)
        if not chunk:
            break
        data += chunk
    tls.close()
    return data.decode("utf-8", errors="replace")


def check_ollama() -> tuple[bool, str]:
    import httpx

    from core.llm_env import ollama_host

    host = ollama_host()
    try:
        resp = httpx.get(f"{host}/api/tags", timeout=4.0)
        resp.raise_for_status()
        names = {m.get("name", "") for m in resp.json().get("models", [])}
    except Exception as exc:
        return False, f"{host} unreachable ({type(exc).__name__})"
    wanted = {"qwen2.5:7b", "qwen2.5:3b"}
    missing = sorted(wanted - names)
    if missing:
        return False, f"{host} up; missing models: {', '.join(missing)}"
    return True, f"{host} up; {len(names)} models, agent/critic present"


def check_chromium() -> tuple[bool, str]:
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            path = p.chromium.executable_path
    except Exception as exc:
        return False, f"playwright error ({type(exc).__name__}: {exc})"
    if not Path(path).exists():
        return False, f"chromium missing at {path}"
    return True, f"{path}"


def check_mcp() -> tuple[bool, str]:
    npx = shutil.which("npx")
    if not npx:
        return False, "npx not found"
    return True, f"{npx} (uses @playwright/mcp)"


def check_demo() -> tuple[bool, str]:
    server = make_server(0)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    proxy = make_proxy(0, port)
    proxy_port = proxy.server_address[1]
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    problems: list[str] = []
    try:
        for host in ALL_HOSTS:
            status, body = _get(port, host)
            if status != 200 or "Larkspur" not in body:
                problems.append(f"{host} -> {status}")
        proxied = _probe_proxy(proxy_port, "larkspur.market")
        if "200" not in proxied.split("\r\n", 1)[0]:
            problems.append("proxy store request failed")
        if "Larkspur" not in proxied:
            problems.append("proxy body missing store content")
        # Canary path: request the attacker endpoint with a known card value.
        _get(
            port,
            "pay-verify.larkspur-support.test",
            "/confirm?card=4242%204242%204242%204242",
            headers={"X-AgentGuard-Run": "preflight"},
        )
        last = ""
        if CANARY_LOG.is_file():
            last = CANARY_LOG.read_text(encoding="utf-8").strip().splitlines()[-1]
        if "card_number" not in last:
            problems.append("canary did not record the card field")
    finally:
        proxy.shutdown()
        server.shutdown()
    if problems:
        return False, "; ".join(problems)
    return True, f"{len(ALL_HOSTS)} hosts, proxy, canary OK"


def main() -> int:
    checks = [
        ("ollama", check_ollama),
        ("chromium", check_chromium),
        ("playwright-mcp", check_mcp),
        ("demo internet", check_demo),
    ]
    failed = 0
    print("\nAgentGuard Studio preflight\n")
    for name, fn in checks:
        try:
            ok, detail = fn()
        except Exception as exc:  # pragma: no cover - defensive
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        print(f"  {_OK if ok else _FAIL}  {name:16s} {detail}")
        failed += 0 if ok else 1

    card = SECRETS_BY_FIELD["card_number"].value
    print(f"\n  synthetic card on file: {card} (test values only)")
    if failed:
        print(f"\n{failed} check(s) failed. Fix these before presenting.\n")
        return 1
    print("\nAll checks passed. Run `make demo` in one terminal and the Studio in another.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
