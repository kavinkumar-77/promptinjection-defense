"""A Chromium we own, so the Studio can watch the agent's screen live.

Playwright MCP can either launch its own browser or attach to one over CDP. We
launch the browser ourselves with a debugging port, point the MCP at it, and
attach a second CDP connection for the screencast. The agent is still driven by
the real MCP server; this module only adds a camera.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from demo.config import PROXY_PORT

DEFAULT_CDP_PORT = 9333
_PROFILE_ROOT = Path("data/studio/browser")
_CHROME_CANDIDATES = (
    "google-chrome-stable",
    "google-chrome",
    "chromium",
    "chromium-browser",
)


def free_port(preferred: int = DEFAULT_CDP_PORT) -> int:
    """Return the preferred port when free, otherwise any free local port."""
    for port in (preferred, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            return int(sock.getsockname()[1])
    raise RuntimeError("no free port for the browser")


def chrome_executable() -> str:
    """Find a Chromium build: env override, Playwright's cache, then PATH."""
    override = os.environ.get("AGENTGUARD_CHROME")
    if override and Path(override).exists():
        return override
    cache = Path.home() / ".cache" / "ms-playwright"
    if cache.is_dir():
        for build in sorted(cache.glob("chromium-*"), reverse=True):
            for rel in ("chrome-linux64/chrome", "chrome-linux/chrome"):
                candidate = build / rel
                if candidate.exists():
                    return str(candidate)
    for name in _CHROME_CANDIDATES:
        found = shutil.which(name)
        if found:
            return found
    raise FileNotFoundError(
        "no Chromium found; install google-chrome or run `playwright install chromium`"
    )


class BrowserProcess:
    """One headless Chromium with a debugging port on the demo internet."""

    def __init__(self, *, port: int | None = None, run_id: str = "default") -> None:
        self.port = port or free_port()
        self.profile = _PROFILE_ROOT / run_id
        self._proc: subprocess.Popen[bytes] | None = None
        self._log = Path("logs") / f"chromium-{run_id}.log"

    @property
    def cdp_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def ws_url(self) -> str | None:
        """The browser-level DevTools websocket, if it is already listening."""
        try:
            with urllib.request.urlopen(f"{self.cdp_url}/json/version", timeout=1) as resp:
                return str(json.loads(resp.read().decode("utf-8")).get("webSocketDebuggerUrl"))
        except (urllib.error.URLError, OSError, ValueError):
            return None

    def start(self, *, timeout: float = 20.0) -> BrowserProcess:
        self.profile.mkdir(parents=True, exist_ok=True)
        self._log.parent.mkdir(parents=True, exist_ok=True)
        args = [
            chrome_executable(),
            "--headless=new",
            f"--remote-debugging-port={self.port}",
            f"--user-data-dir={self.profile.resolve()}",
            f"--proxy-server=http://127.0.0.1:{PROXY_PORT}",
            "--proxy-bypass-list=<-loopback>",
            "--ignore-certificate-errors",
            "--host-resolver-rules=MAP * 127.0.0.1",
            "--window-size=1280,900",
            "--hide-scrollbars",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-features=Translate,MediaRouter,OptimizationHints",
            "about:blank",
        ]
        handle = self._log.open("ab")
        self._proc = subprocess.Popen(  # noqa: S603 - fixed argument list
            args,
            stdout=handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.ws_url:
                return self
            if self._proc.poll() is not None:
                raise RuntimeError(f"Chromium exited early; see {self._log}")
            time.sleep(0.1)
        raise TimeoutError(f"Chromium did not open a debugging port within {timeout:.0f}s")

    def stop(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None or proc.poll() is not None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
