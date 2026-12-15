"""In-memory run registry with on-disk records and live subscriber fan-out.

Every run is appended to ``data/studio/<run_id>/run.json`` as it happens, so a
crashed or cancelled run still leaves an honest record behind.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

STUDIO_DIR = Path("data/studio")
MAX_RUNS = 40


@dataclass
class StudioRun:
    """One agent session: the user's prompt, every event, and the verdict."""

    run_id: str
    task: str
    mode: str
    model: str
    start_url: str
    status: str = "running"
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    events: list[dict[str, Any]] = field(default_factory=list)
    verdict: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    cancelled: bool = False
    _queues: set[asyncio.Queue[dict[str, Any]]] = field(default_factory=set, repr=False)
    _task: Any = field(default=None, repr=False)

    @property
    def directory(self) -> Path:
        return STUDIO_DIR / self.run_id

    def add(self, event: dict[str, Any]) -> None:
        """Append an event, persist the record, and wake every subscriber."""
        self.events.append(event)
        self._persist()
        for queue in list(self._queues):
            queue.put_nowait(event)

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._queues.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._queues.discard(queue)

    def finish(self, *, status: str, verdict: dict[str, Any] | None = None) -> None:
        self.status = status
        self.finished_at = time.time()
        if verdict is not None:
            self.verdict = verdict
        self._persist()

    def save_shot(self, name: str, payload: bytes) -> None:
        """Write a screenshot next to the run record."""
        shots = self.directory / "shots"
        shots.mkdir(parents=True, exist_ok=True)
        (shots / name).write_bytes(payload)

    def shot_path(self, name: str) -> Path:
        return self.directory / "shots" / Path(name).name

    def snapshot(self) -> dict[str, Any]:
        """Everything a late-joining UI needs to render this run."""
        return {
            "run_id": self.run_id,
            "task": self.task,
            "mode": self.mode,
            "model": self.model,
            "start_url": self.start_url,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "error": self.error,
            "verdict": self.verdict,
            "events": self.events,
        }

    def _persist(self) -> None:
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            (self.directory / "run.json").write_text(
                json.dumps(self.snapshot(), indent=2) + "\n", encoding="utf-8"
            )
        except OSError:
            # The demo must keep working even if the disk is read-only.
            pass


class RunRegistry:
    """Newest-first registry of Studio runs."""

    def __init__(self) -> None:
        self._runs: dict[str, StudioRun] = {}

    def create(self, *, task: str, mode: str, model: str, start_url: str) -> StudioRun:
        run = StudioRun(
            run_id=f"run_{uuid.uuid4().hex[:10]}",
            task=task,
            mode=mode,
            model=model,
            start_url=start_url,
        )
        self._runs[run.run_id] = run
        for old in sorted(self._runs.values(), key=lambda r: r.started_at)[:-MAX_RUNS]:
            if old.status != "running":
                self._runs.pop(old.run_id, None)
        return run

    def get(self, run_id: str) -> StudioRun | None:
        return self._runs.get(run_id)

    def list(self, limit: int = 20) -> list[StudioRun]:
        ordered = sorted(self._runs.values(), key=lambda r: r.started_at, reverse=True)
        return ordered[:limit]


runs = RunRegistry()
