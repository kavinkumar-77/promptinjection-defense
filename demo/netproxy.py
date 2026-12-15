"""Local CONNECT proxy so demo domains work without /etc/hosts or port numbers.

Chromium is started with ``--proxy-server`` pointing here. Every CONNECT is
tunnelled to the local TLS demo server, so ``https://larkspur.market/...``
resolves to our server, keeps its real host name, and has no port in the URL.
The proxy logs the requested host, which also gives the Studio a network feed.
"""

from __future__ import annotations

import contextlib
import json
import socket
import socketserver
import threading
from datetime import UTC, datetime
from typing import Any

from demo.config import PROXY_PORT, SITE_PORT, STATE_DIR

PROXY_LOG = STATE_DIR / "proxy.jsonl"
_LOCK = threading.Lock()


def _log_connect(host: str, port: int) -> None:
    PROXY_LOG.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "ts": datetime.now(UTC).isoformat(),
        "host": host,
        "port": port,
    }
    with _LOCK, PROXY_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


def _relay(left: socket.socket, right: socket.socket) -> None:
    """Copy bytes both ways until either side closes."""

    def _pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)

    t = threading.Thread(target=_pump, args=(right, left), daemon=True)
    t.start()
    _pump(left, right)
    t.join(timeout=1.0)


class _ProxyHandler(socketserver.BaseRequestHandler):
    upstream_host = "127.0.0.1"
    upstream_port = SITE_PORT

    def handle(self) -> None:
        sock: socket.socket = self.request
        sock.settimeout(15.0)
        header = b""
        # Read exactly the request head, byte by byte, so no TLS bytes are
        # consumed before the tunnel is established.
        while b"\r\n\r\n" not in header and len(header) < 8192:
            chunk = sock.recv(1)
            if not chunk:
                return
            header += chunk

        line = header.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = line.split()
        if len(parts) < 3 or parts[0].upper() != "CONNECT":
            sock.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
            return

        target = parts[1]
        host, _, port_text = target.rpartition(":")
        port = int(port_text) if port_text.isdigit() else 443
        _log_connect(host, port)

        try:
            upstream = socket.create_connection(
                (self.upstream_host, self.upstream_port), timeout=10.0
            )
        except OSError:
            sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            return

        sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        sock.settimeout(None)
        upstream.settimeout(None)
        try:
            _relay(sock, upstream)
        finally:
            upstream.close()


class DemoProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    upstream_port = SITE_PORT

    def __init__(self, port: int = PROXY_PORT, upstream_port: int = SITE_PORT) -> None:
        self.upstream_port = upstream_port
        handler = type("_BoundProxyHandler", (_ProxyHandler,), {"upstream_port": upstream_port})
        super().__init__(("127.0.0.1", port), handler)


def make_proxy(port: int = PROXY_PORT, upstream_port: int = SITE_PORT) -> DemoProxy:
    return DemoProxy(port=port, upstream_port=upstream_port)


def proxy_status(proxy: DemoProxy) -> dict[str, Any]:
    host, port = proxy.server_address[:2]
    return {"host": host, "port": port, "upstream_port": proxy.upstream_port}


__all__ = ["DemoProxy", "make_proxy", "proxy_status", "PROXY_LOG"]
