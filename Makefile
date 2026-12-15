.PHONY: install dev test lint format typecheck css run docker-up audit

install:
	uv sync

dev:
	uv sync --all-extras

test:
	uv run pytest --cov=lynexpt

lint:
	uv run ruff check .
	uv run ruff format --check .
	uv run python scripts/build_utilities_css.py --check

format:
	uv run ruff format .
	uv run ruff check --fix .

typecheck:
	uv run mypy lynexpt

css:
	uv run python scripts/build_utilities_css.py

run:
	uv run lynexpt web

docker-up:
	docker compose up --build

audit:
	gitleaks dir . --config .gitleaks.toml --redact
