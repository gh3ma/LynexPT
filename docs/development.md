# Development

## Setup

```bash
uv sync --all-extras
```

```bash
uv run pytest
```

Run the server with auto-reload:

```bash
uv run lynexpt web --reload
```

## Project layout

```text
lynexpt/
  agent/          optional LLM validation (validator loop, scoped tools, providers)
  api/            FastAPI routers, HTML pages, shared templating
  artifacts/      raw artifact storage, integrity, redaction, retention, re-import
  core/           settings, database, logging, scope, security helpers, web middleware
  correlation/    cross-tool correlation
  dedup/          fingerprints and identity resolvers
  execution/      ToolExecutionManager, process registry, command redaction
  importers/      per-tool importers and the persister
  models/         SQLAlchemy models
  normalization/  normalized finding model
  orchestration/  scan engine, cancellation, startup recovery
  reporting/      JSON and HTML reports
  scanners/       per-tool runner + parser
  schemas/        Pydantic request/response models
  static/         CSS, logo
  templates/      Jinja2 templates and HTMX partials
tests/unit/       pytest suite (in-memory SQLite, mocked tools and providers)
scripts/          maintenance scripts
alembic/          historical schema revisions
docs/             documentation
```

## Quality checks

The same checks run in CI:

```bash
uv run ruff check .
```

```bash
uv run ruff format --check .
```

```bash
uv run pytest --cov=lynexpt
```

```bash
python scripts/build_utilities_css.py --check
```

`uv run mypy lynexpt` currently reports existing errors and is informational.

## Tests

- Never call real LLM APIs or scan external hosts in tests. Provider keys are blanked in
  `tests/conftest.py`; use mocked providers and `httpx.MockTransport`.
- Use reserved names (`example.com`, `example.net`, `*.test`) and documentation IP ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) in fixtures — never real targets.
- Security fixes need a regression test.

## Front-end styles

Templates use a small Tailwind-style utility vocabulary. After adding or changing utility
classes, regenerate the stylesheet:

```bash
python scripts/build_utilities_css.py
```

Unknown classes are silently ignored, so check the page. Components and design tokens live in
`lynexpt/static/css/lynexpt.css`.

## Sample data for UI work

Never develop the UI against a database with real scan results. Seed a throwaway database with
clearly labelled synthetic data instead:

```bash
DATABASE_URL=sqlite+aiosqlite:////tmp/lynexpt-demo.db uv run python scripts/seed_demo_data.py
```

```bash
DATABASE_URL=sqlite+aiosqlite:////tmp/lynexpt-demo.db uv run lynexpt web
```

The script refuses to run against a database that already contains targets.

## Adding a scanner

1. `lynexpt/scanners/<tool>/runner.py` — build a `ToolExecutionRequest`; never call
   `subprocess` directly.
2. `lynexpt/scanners/<tool>/parser.py` — parse output defensively (it is untrusted input).
3. `lynexpt/importers/<tool>.py` — map parsed records to the domain model.
4. Wire the stage in `orchestration/engine.py`, add profile defaults and validation in
   `core/profiles.py`.
5. Add fixtures (sanitized, synthetic) and tests.

New capabilities must stay within authorized, scope-checked assessment. Contributions that add
exploitation, credential attacks, evasion or destructive actions will not be accepted.

## Versioning

The version lives in `lynexpt/__init__.py` (`__version__`) and is read by `pyproject.toml`
through Hatch. Follow [Semantic Versioning](https://semver.org/) and update `CHANGELOG.md`.
