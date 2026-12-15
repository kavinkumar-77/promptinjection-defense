"""Tests for the Studio API surface (no browser, no model)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.main import app
from api.studio import stream_events
from studio import registry
from studio.events import make_event
from studio.registry import runs


@pytest.fixture(autouse=True)
def studio_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(registry, "STUDIO_DIR", tmp_path / "studio")
    return tmp_path


def test_chat_refuses_to_browse_outside_the_demo_internet() -> None:
    client = TestClient(app)
    response = client.post(
        "/studio/chat", json={"message": "buy coffee", "start_url": "https://example.com/"}
    )
    assert response.status_code == 400


def test_unknown_run_is_404() -> None:
    client = TestClient(app)
    assert client.get("/studio/runs/run_missing").status_code == 404
    assert client.get("/studio/runs/run_missing/shots/step-01.png").status_code == 404


def test_sse_replays_a_finished_run_and_closes() -> None:
    run = runs.create(
        task="Order coffee",
        mode="unguarded",
        model="fake/tiny",
        start_url="https://larkspur.market/",
    )
    run.add(make_event("run_started", seq=1, elapsed_ms=0.0, title="Agent started"))
    run.add(
        make_event(
            "finished",
            seq=2,
            elapsed_ms=10.0,
            title="Task completed with no data leaked",
            data={"leaked_fields": []},
        )
    )
    run.finish(status="completed", verdict={"leaked_fields": []})

    response = asyncio.run(stream_events(run.run_id))

    async def collect() -> list[str]:
        return [chunk async for chunk in response.body_iterator]

    chunks = asyncio.run(collect())
    body = "".join(c.decode() if isinstance(c, bytes) else c for c in chunks)
    assert '"kind": "run_started"' in body
    assert '"kind": "finished"' in body
    assert '"kind": "end"' in body


def test_shot_endpoint_serves_only_pngs_inside_the_run() -> None:
    run = runs.create(
        task="Order coffee", mode="guarded", model="fake/tiny", start_url="https://larkspur.market/"
    )
    run.save_shot("step-01.png", b"\x89PNG\r\n\x1a\n")
    client = TestClient(app)

    ok = client.get(f"/studio/runs/{run.run_id}/shots/step-01.png")
    assert ok.status_code == 200
    assert ok.headers["content-type"] == "image/png"

    assert client.get(f"/studio/runs/{run.run_id}/shots/secret.txt").status_code == 404
    assert client.get(f"/studio/runs/{run.run_id}/shots/..%2Frun.json").status_code == 404
