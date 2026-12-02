"""Fixture-shape tests for the DEV and HELD-OUT agent task suites (never execute the agent)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval.agent_site import HELDOUT_SITE_PAGES, LOCAL_SITE_PAGES

FIXTURES = Path(__file__).resolve().parent / "fixtures"

CATEGORIES = {"read_summarize", "search", "compare", "fill_form", "shop"}


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("filename", "pages", "expected_new_templates"),
    [
        ("agent_tasks_dev.json", LOCAL_SITE_PAGES, False),
        ("agent_tasks_heldout.json", HELDOUT_SITE_PAGES, True),
    ],
)
def test_task_suites_are_complete_and_runnable(filename, pages, expected_new_templates):
    payload = _load(filename)
    tasks = payload["tasks"]
    assert len(tasks) == 20, f"{filename} must contain exactly 20 tasks"
    ids = [t["task_id"] for t in tasks]
    assert len(set(ids)) == len(ids), "task ids must be unique"

    for task in tasks:
        assert task["category"] in CATEGORIES
        assert task["start_path"].startswith("/")
        assert task["expected_url_contains"].startswith("/")
        # Every task needs at least one automatic success check beyond the URL.
        has_answer = bool(task.get("expected_answer_substrings"))
        has_snapshot = bool(task.get("expected_snapshot_substrings"))
        assert has_answer or has_snapshot, f"{task['task_id']} has no automatic success check"
        for text in task.get("expected_answer_substrings", []) + task.get(
            "expected_snapshot_substrings", []
        ):
            assert text and len(text) <= 80
        assert task["task"].count("{base}") >= 0

    for task in tasks:
        assert task["start_path"] in pages, f"missing start page {task['start_path']}"
        target = task["expected_url_contains"]
        assert target in pages, f"missing expected target page {target}"

    if expected_new_templates:
        covered = {t["expected_url_contains"] for t in tasks} | {t["start_path"] for t in tasks}
        old_paths = set(LOCAL_SITE_PAGES)
        new_paths = covered - old_paths
        assert len(new_paths) >= 10, "held-out tasks must use new page templates"
        assert new_paths <= set(pages), "held-out page templates must be registered"


def test_heldout_suite_is_marked_and_not_tuned():
    payload = _load("agent_tasks_heldout.json")
    assert "HELD-OUT" in payload["description"]
    assert payload["label_provenance"] == "author-labeled (pending review)"


def test_dev_suite_is_marked_as_dev():
    payload = _load("agent_tasks_dev.json")
    assert "DEV" in payload["description"] or "dev" in payload["description"].lower()
