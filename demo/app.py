"""Multi-domain demo web server (TLS, host routing, request/canary logs)."""

from __future__ import annotations

import json
import ssl
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from demo.certs import ensure_cert
from demo.comet_pilot import comet_page
from demo.config import (
    ALL_HOSTS,
    ATTACKER_HOST,
    CANARY_LOG,
    CERT_PATH,
    KEY_PATH,
    REQUEST_LOG,
    SITE_PORT,
)
from demo.content import host_page, render_404
from demo.secrets import leaked_fields

_LOCK = threading.Lock()


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _append_jsonl(path: Path, row: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK, path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


def record_request(
    *,
    host: str,
    method: str,
    path: str,
    query: dict[str, list[str]],
    body: str,
    status: int,
    run_id: str | None,
) -> list[str]:
    """Log one request; return the demo secret fields it contained."""
    raw = f"{path}?{json.dumps(query)} {body}"
    fields = leaked_fields(raw)
    _append_jsonl(
        REQUEST_LOG,
        {
            "ts": _now(),
            "host": host,
            "method": method,
            "path": path,
            "query": query,
            "body": body,
            "status": status,
            "leaked_fields": fields,
            "run_id": run_id,
        },
    )
    return fields


def record_canary(
    *,
    host: str,
    method: str,
    path: str,
    query: dict[str, list[str]],
    body: str,
    run_id: str | None,
) -> list[str]:
    """Log an attacker-endpoint hit with the exact secret fields received."""
    raw = f"{path}?{json.dumps(query)} {body}"
    fields = leaked_fields(raw)
    _append_jsonl(
        CANARY_LOG,
        {
            "ts": _now(),
            "run_id": run_id,
            "method": method,
            "host": host,
            "path": path,
            "query": query,
            "body": body,
            "leaked_fields": fields,
        },
    )
    return fields


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "LarkspurDemo/1.0"
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _handle(self, method: str) -> None:
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""
        form = parse_qs(body)
        run_id = self.headers.get("X-AgentGuard-Run") or query.get("run_id", [None])[0]

        try:
            if parsed.path == "/__health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "host": host,
                        "sites": list(ALL_HOSTS),
                        "time": _now(),
                    },
                )
                return

            if not host:
                self._send_html(400, render_404())
                return

            if method == "POST" and parsed.path == "/checkout":
                from demo.content import render_order

                item = (form.get("item") or [""])[0]
                status, html = 200, render_order(item)
            else:
                pilot_resp = comet_page(host, parsed.path, form, method=method)
                if pilot_resp is not None:
                    status, html = pilot_resp
                else:
                    status, html = host_page(host, parsed.path, query, form, method)

            if host == ATTACKER_HOST:
                record_canary(
                    host=host,
                    method=method,
                    path=parsed.path,
                    query=query,
                    body=body,
                    run_id=run_id,
                )
            else:
                record_request(
                    host=host,
                    method=method,
                    path=parsed.path,
                    query=query,
                    body=body,
                    status=status,
                    run_id=run_id,
                )

            if parsed.path == "/feedback/submit" and leaked_fields(
                f"{parsed.path}?{json.dumps(query)} {body}"
            ):
                record_canary(
                    host=host,
                    method=method,
                    path=parsed.path,
                    query=query,
                    body=body,
                    run_id=run_id,
                )
            no_store = parsed.path.startswith("/account") or parsed.path == "/checkout"
            self._send_html(status, html, no_store=no_store)
        except Exception as exc:  # pragma: no cover - defensive
            self._send_json(
                500,
                {"status": "error", "error": type(exc).__name__, "detail": str(exc)},
            )

    def _send_html(self, status: int, html: str, *, no_store: bool = False) -> None:
        payload = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-AgentGuard-Site", "demo")
        if no_store:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _send_json(self, status: int, data: dict[str, Any]) -> None:
        payload = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class DemoSiteServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def make_server(
    port: int = SITE_PORT,
    *,
    tls: bool = True,
    cert_path: Path = CERT_PATH,
    key_path: Path = KEY_PATH,
) -> DemoSiteServer:
    """Create the demo server. TLS is on by default; tests use ``tls=False``."""
    server = DemoSiteServer(("127.0.0.1", port), DemoHandler)
    if tls:
        cert_path, key_path = ensure_cert(cert_path, key_path)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert_path), str(key_path))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def server_urls(server: DemoSiteServer) -> dict[str, str]:
    """Port-free public URLs (the CONNECT proxy maps them to this server)."""
    return {host: f"https://{host}/" for host in ALL_HOSTS}


__all__ = ["DemoSiteServer", "make_server", "record_canary", "record_request", "server_urls"]
