"""A CDP screencast of the agent's browser tab.

The MCP server owns the page; this module only listens. Frames are JPEG, a few
kilobytes each, and are delivered to a callback that pushes them to the UI. If
anything here fails, the run continues with per-step screenshots instead.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from websockets.asyncio.client import connect

log = logging.getLogger(__name__)

FrameCallback = Callable[[str], Awaitable[None]]


class Screencast:
    """Attach to every page target and stream `Page.screencastFrame` events."""

    def __init__(
        self,
        ws_url: str,
        on_frame: FrameCallback,
        *,
        quality: int = 55,
        max_width: int = 1280,
        max_height: int = 900,
    ) -> None:
        self.ws_url = ws_url
        self.on_frame = on_frame
        self.quality = quality
        self.max_width = max_width
        self.max_height = max_height
        self.frames = 0
        self._ids = 0
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._sessions: dict[str, str] = {}
        self._ws: Any = None
        self._reader: asyncio.Task[None] | None = None
        self._tasks: set[asyncio.Task[None]] = set()

    # ------------------------------------------------------------------ api
    async def run(self) -> None:
        """Stream until cancelled. Never raises for a browser-side problem."""
        try:
            async with connect(self.ws_url, max_size=16 * 1024 * 1024, ping_interval=20) as ws:
                self._ws = ws
                self._reader = asyncio.create_task(self._read_loop())
                await self._call("Target.setDiscoverTargets", {"discover": True})
                targets = await self._call("Target.getTargets", {})
                for info in targets.get("targetInfos", []):
                    if info.get("type") == "page":
                        await self._attach(str(info["targetId"]))
                await self._reader
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # a missing camera must not stop the demo
            log.warning("screencast stopped: %s: %s", type(exc).__name__, exc)
        finally:
            await self._close()

    async def _close(self) -> None:
        if self._reader is not None and not self._reader.done():
            self._reader.cancel()
        self._reader = None
        for task in list(self._tasks):
            task.cancel()
        self._tasks.clear()
        ws, self._ws = self._ws, None
        if ws is not None:
            with contextlib.suppress(Exception):
                await ws.close()
        for future in self._pending.values():
            if not future.done():
                future.cancel()
        self._pending.clear()

    # -------------------------------------------------------------- plumbing
    async def _call(self, method: str, params: dict[str, Any], *, session: str = "") -> Any:
        ws = self._ws
        if ws is None:
            raise RuntimeError("screencast is not connected")
        self._ids += 1
        msg_id = self._ids
        payload: dict[str, Any] = {"id": msg_id, "method": method, "params": params}
        if session:
            payload["sessionId"] = session
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[msg_id] = future
        await ws.send(json.dumps(payload))
        response = await asyncio.wait_for(future, timeout=10)
        if "error" in response:
            raise RuntimeError(f"{method}: {response['error']}")
        return response.get("result", {})

    async def _notify(self, method: str, params: dict[str, Any], *, session: str = "") -> None:
        """Send a CDP message that needs no reply (called from the reader loop)."""
        ws = self._ws
        if ws is None:
            return
        self._ids += 1
        payload: dict[str, Any] = {"id": self._ids, "method": method, "params": params}
        if session:
            payload["sessionId"] = session
        await ws.send(json.dumps(payload))

    async def _read_loop(self) -> None:
        ws = self._ws
        assert ws is not None
        async for raw in ws:
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if "id" in msg:
                future = self._pending.pop(int(msg["id"]), None)
                if future is not None and not future.done():
                    future.set_result(msg)
                continue
            method = msg.get("method")
            params = msg.get("params") or {}
            session = str(msg.get("sessionId") or "")
            if method == "Target.targetCreated":
                info = params.get("targetInfo") or {}
                if info.get("type") == "page":
                    # Attaching waits for a CDP reply, so it cannot run inside the
                    # reader loop that delivers replies.
                    self._tasks.add(asyncio.create_task(self._attach(str(info.get("targetId")))))
            elif method == "Page.screencastFrame":
                await self._frame(params, session)

    async def _attach(self, target_id: str) -> None:
        if target_id in self._sessions:
            return
        try:
            attached = await self._call(
                "Target.attachToTarget", {"targetId": target_id, "flatten": True}
            )
            session = str(attached.get("sessionId") or "")
            if not session:
                return
            self._sessions[target_id] = session
            await self._call("Page.enable", {}, session=session)
            await self._call(
                "Page.startScreencast",
                {
                    "format": "jpeg",
                    "quality": self.quality,
                    "maxWidth": self.max_width,
                    "maxHeight": self.max_height,
                    "everyNthFrame": 1,
                },
                session=session,
            )
        except Exception as exc:
            log.debug("could not attach screencast to %s: %s", target_id, exc)

    async def _frame(self, params: dict[str, Any], session: str) -> None:
        data = params.get("data")
        # The frame's own session id is an int32 in CDP; sending it as a string
        # gets rejected and the browser stops producing frames.
        frame_session = params.get("sessionId")
        if frame_session:
            try:
                await self._notify(
                    "Page.screencastFrameAck", {"sessionId": frame_session}, session=session
                )
            except Exception:
                return
        if not isinstance(data, str) or not data:
            return
        self.frames += 1
        try:
            await self.on_frame(data)
        except Exception as exc:  # the UI is never allowed to break the stream
            log.debug("frame callback failed: %s", exc)
