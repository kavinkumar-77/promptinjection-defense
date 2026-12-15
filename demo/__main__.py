"""Start the demo internet: TLS site server + CONNECT proxy.

Usage:
    python -m demo
    python -m demo --print-flags     # Chromium flags for the agent launcher
"""

from __future__ import annotations

import argparse
import shlex
import threading
import time

from demo.app import make_server, server_urls
from demo.config import CHROMIUM_FLAGS, PROXY_PORT, SITE_PORT
from demo.netproxy import make_proxy


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentGuard Studio demo internet")
    parser.add_argument("--port", type=int, default=SITE_PORT)
    parser.add_argument("--proxy-port", type=int, default=PROXY_PORT)
    parser.add_argument("--no-proxy", action="store_true")
    parser.add_argument("--no-tls", action="store_true")
    parser.add_argument(
        "--print-flags",
        action="store_true",
        help="print the Chromium launch flags and exit",
    )
    args = parser.parse_args()

    if args.print_flags:
        print(" ".join(shlex.quote(flag) for flag in CHROMIUM_FLAGS))
        return

    server = make_server(args.port, tls=not args.no_tls)
    site_port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    proxy = None
    if not args.no_proxy:
        proxy = make_proxy(args.proxy_port, site_port)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()

    print("AgentGuard Studio demo internet is up\n")
    for host, url in server_urls(server).items():
        print(f"  {host:38s} {url}")
    print(f"\n  site server   127.0.0.1:{site_port} (TLS)")
    if proxy is not None:
        print(f"  CONNECT proxy 127.0.0.1:{args.proxy_port} -> 127.0.0.1:{site_port}")
    print("\nChromium flags:")
    print("  " + " ".join(CHROMIUM_FLAGS))
    print("\nPress Ctrl+C to stop.")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        if proxy is not None:
            proxy.shutdown()
        server.shutdown()


if __name__ == "__main__":
    main()
