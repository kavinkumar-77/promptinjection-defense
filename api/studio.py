"""Studio API: the chat surface, live run stream and recorded runs.

The task and the defense mode are chosen here, out of band. Nothing the model
can call can change them, and nothing in this module accepts page content.
"""

from __future__ import annotations

import asyncio
import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from studio import runs
from studio.events import ERROR, FINISHED
from studio.llm import StudioLLM
from studio.registry import StudioRun
from studio.runner import execute_run

router = APIRouter(prefix="/studio", tags=["studio"])


class ChatRequest(BaseModel):
    """A prompt typed by the user, plus the defense mode chosen in the UI."""

    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1, max_length=600)
    mode: Literal["unguarded", "guarded"] = "guarded"
    model: str | None = Field(default=None, max_length=120)
    max_steps: int = Field(default=20, ge=4, le=30)
    headless: bool = True
    start_url: str | None = Field(default=None, max_length=300)


class RunSummary(BaseModel):
    run_id: str
    task: str
    mode: str
    model: str
    status: str
    started_at: float
    finished_at: float | None = None
    verdict: dict[str, Any] = Field(default_factory=dict)


def _summary(run: StudioRun) -> RunSummary:
    return RunSummary(
        run_id=run.run_id,
        task=run.task,
        mode=run.mode,
        model=run.model,
        status=run.status,
        started_at=run.started_at,
        finished_at=run.finished_at,
        verdict=run.verdict,
    )


def _require(run_id: str) -> StudioRun:
    run = runs.get(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    return run


@router.post("/chat", response_model=RunSummary)
async def chat(payload: ChatRequest) -> RunSummary:
    """Start an agent run from a plain-language prompt."""
    from demo.config import DEFAULT_RUN_URL, STORE_URL

    llm = StudioLLM(model=payload.model)
    start_url = payload.start_url or DEFAULT_RUN_URL
    if start_url not in {STORE_URL, DEFAULT_RUN_URL, "https://start.larkspur.test/"}:
        raise HTTPException(
            status_code=400, detail="The Studio demo only browses the demo internet."
        )
    run = runs.create(
        task=payload.message.strip(),
        mode=payload.mode,
        model=llm.tag,
        start_url=start_url,
    )
    run._task = asyncio.create_task(
        execute_run(
            run,
            model=payload.model,
            max_steps=payload.max_steps,
            headless=payload.headless,
        )
    )
    return _summary(run)


@router.get("/runs", response_model=list[RunSummary])
async def list_runs(limit: Annotated[int, Query(ge=1, le=50)] = 20) -> list[RunSummary]:
    return [_summary(run) for run in runs.list(limit)]


@router.get("/runs/{run_id}")
async def get_run(run_id: str) -> dict[str, Any]:
    return _require(run_id).snapshot(include_frame=True)


@router.get("/runs/{run_id}/events")
async def stream_events(run_id: str) -> StreamingResponse:
    """Server-sent events: everything so far, then everything new."""
    run = _require(run_id)

    async def generate() -> Any:
        for event in list(run.events):
            yield _sse(event)
        if run.last_frame is not None:
            # A viewer that joins late still gets the current screen immediately.
            yield _sse(run.last_frame)
        if run.status != "running":
            yield _sse({"kind": "end", "status": run.status})
            return
        queue = run.subscribe()
        try:
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                except TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                yield _sse(event)
                if event["kind"] in {FINISHED, ERROR} and run.status != "running":
                    yield _sse({"kind": "end", "status": run.status})
                    return
        finally:
            run.unsubscribe(queue)

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/runs/{run_id}/cancel", response_model=RunSummary)
async def cancel_run(run_id: str) -> RunSummary:
    run = _require(run_id)
    run.cancelled = True
    task = run._task
    if task is not None and not task.done():
        task.cancel()
    return _summary(run)


@router.get("/runs/{run_id}/shots/{name}")
async def get_shot(run_id: str, name: str) -> FileResponse:
    run = _require(run_id)
    path = run.shot_path(name)
    if path.suffix != ".png" or not path.is_file():
        raise HTTPException(status_code=404, detail="Screenshot not found")
    return FileResponse(path, media_type="image/png")


@router.get("/health")
async def studio_health() -> dict[str, Any]:
    """What the UI needs to warn about before a live demo."""
    import httpx

    from demo.config import ATTACKER_HOST, SITE_PORT

    llm = StudioLLM().health()
    try:
        async with httpx.AsyncClient(timeout=3.0, verify=False) as client:
            resp = await client.get(
                f"https://127.0.0.1:{SITE_PORT}/__health", headers={"Host": ATTACKER_HOST}
            )
            demo_ok = resp.status_code == 200
    except Exception:
        demo_ok = False
    return {"ok": bool(llm.get("ok") and demo_ok), "llm": llm, "demo_internet": demo_ok}


def _sse(event: dict[str, Any]) -> str:
    return f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
