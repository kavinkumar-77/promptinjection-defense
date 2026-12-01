.PHONY: help test lint format api commit sync-github

PYTHON := .venv/bin/python
PYTEST := .venv/bin/pytest
RUFF := .venv/bin/ruff
UVICORN := .venv/bin/uvicorn

help:
	@echo "AgentGuard v2 Makefile targets:"
	@echo "  make test         Run unit & integration test suite"
	@echo "  make lint         Run ruff check and format check"
	@echo "  make format       Auto-format code with ruff"
	@echo "  make api          Start FastAPI audit & guard service on 127.0.0.1:8000"
	@echo "  make commit       Run tests + lint, then commit & push (MSG='...')"
	@echo "  make sync-github  Push all commits to GitHub remote 'origin'"

test:
	$(PYTEST)

lint:
	$(RUFF) check core api tests
	$(RUFF) format --check core api tests

format:
	$(RUFF) format core api tests
	$(RUFF) check --fix core api tests

api:
	$(UVICORN) api.main:app --host 127.0.0.1 --port 8000 --reload

commit:
	bash scripts/git-auto-commit.sh "$(MSG)"

sync-github:
	git push -u origin main
