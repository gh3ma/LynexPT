# Roadmap

This roadmap is a statement of intent, not a commitment. Items are grouped by priority and
reflect known limitations of the current code. Nothing below is implemented unless marked done.

## Done in 0.7.0

- Authorization gate hardening, scope validation, local-access middleware, security headers.
- Local stylesheets instead of the Tailwind CDN compiler.
- Documentation, community files, CI.

## Next (maintainability and safety)

- **IP/CIDR scope**: pass IP/CIDR scope entries to `ScopeEngine` as networks so IP and CIDR
  targets can be scanned, with tests.
- **Consolidated migrations**: a baseline Alembic revision that can build the schema from empty,
  replacing the startup `ALTER TABLE` list.
- **Type checking**: fix the existing mypy errors and make mypy blocking in CI.
- **Enforce `SCAN_TIMEOUT` and `MAX_CONCURRENT_SCANS`**, or remove them.
- **Artifact cleanup command**: an explicit CLI to list and delete expired artifacts, and to
  remove artifact files when a scan is deleted.
- **CLI parity**: start and cancel scans, re-import artifacts.

## Later (features)

- Optional authentication for non-local deployments (single admin token first).
- Import of externally produced scanner output through UI/CLI.
- Finding triage workflow in the UI (status changes, notes).
- SARIF and Markdown report formats.
- Plugin interface for additional importers.
- Additional local LLM providers (self-hosted models) for the agent stage.

## Community

- Good-first-issue labels and a contributor guide walkthrough.
- An Arabic translation of the README.
- Reproducible demo environment using a local, intentionally vulnerable application.

Suggestions are welcome through the feature request template.
