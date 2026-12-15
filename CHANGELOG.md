# Changelog

All notable changes to LynexPT are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.7.0] — 2026-12-15

The first version of LynexPT published as open source. It is the result of the internal
development milestones listed under *Pre-release history*, plus the release preparation below.

### Security
- Authorization can no longer be granted through `POST /api/v1/targets` or
  `PATCH /api/v1/targets/{id}`; only the acknowledgement-gated `/authorize` endpoint can set it.
- Scope and exclusion entries are validated; bare TLDs and lone wildcards are rejected.
- New `LocalAccessMiddleware`: Host-header allow-list (`ALLOWED_HOSTS`) against DNS rebinding,
  rejection of cross-site state-changing requests, and security headers (CSP,
  `X-Frame-Options`, `nosniff`, `Referrer-Policy`, COOP).
- `validate_path()` uses component-wise containment instead of a string-prefix check.
- Fixed an XSS sink in the *Add Target* dialog, which inserted API responses as HTML.
- LLM validation prompts frame finding data and tool output as untrusted data.
- `lynexpt web` warns when binding to a non-loopback address.
- Tests can no longer pick up real LLM API keys from a developer's `.env`.
- `certifi` updated to 2026.11.20 (GHSA-6q48-6c7w-9gw2).

### Changed
- Licensed under the Apache License, Version 2.0 (`LICENSE`, `NOTICE`, SPDX `license` metadata).
- HTMX 1.9.12 and its `json-enc` extension are vendored under `lynexpt/static/vendor/` (unmodified
  from the npm package, loaded with Subresource Integrity); `unpkg.com` was removed from the CSP
  and the web UI makes no third-party requests.
- Single version source (`lynexpt/__init__.py`), used by package metadata, API, reports and the
  new `lynexpt --version`.
- UI restyled with the LynexPT identity; the in-browser Tailwind CDN compiler was replaced by
  local stylesheets (`lynexpt.css` + generated `utilities.css`). Navigation shows the current
  page, adds a skip link, visible keyboard focus and reduced-motion support.
- Dashboard tool status is cached for 60 seconds instead of spawning five processes per page
  view.
- Alembic honours `DATABASE_URL` (or `-x url=...`).
- Database engine disposed on shutdown.
- Docker: pinned uv, frozen lockfile install, non-root user, health check, loopback-only
  port, read-only root filesystem, named volumes, `.dockerignore`.
- The Docker image includes `LICENSE` and `NOTICE` and carries OCI license/source labels. It
  does not include any external scanner.
- Removed the unused `SECRET_KEY` setting.
- Codebase formatted and linted with Ruff; model forward references use `TYPE_CHECKING` imports.
- Fixed a loopback test whose server never closed its connection and could hang on some Python versions.
- UI forms show readable validation messages instead of `[object Object]`.

### Added
- Documentation under `docs/`, README, contributing guide, security policy, code of conduct,
  roadmap, issue and pull request templates, CI workflows, Dependabot configuration, logo.
- Regression tests for the security fixes above.
- `scripts/build_utilities_css.py` (stylesheet generator) and `scripts/seed_demo_data.py`
  (clearly labelled sample data for UI work and screenshots).
- `examples/` with validated scan request bodies.
- `docs/licensing.md`: project license, vendored code, and how LynexPT relates to external
  scanners, including the Nmap Public Source License.

### Removed from the repository
- Internal planning documents, historical scan data, generated reports and editor tooling
  artifacts (kept privately by the maintainer).

## Pre-release history (reconstructed)

> The project had no version control before release preparation. This section is reconstructed
> from the maintainer's internal status notes and has not been verified against a commit
> history. Internal milestones were not published.

- **0.2.0** — FastAPI/Jinja2/HTMX application; targets with authorization and scope; scan
  pipeline for subfinder, httpx, nmap, nuclei and ffuf; scan profiles; JSON/HTML reports; CLI.
- **Milestone A** — domain model correction: assets, services, endpoints, observations and
  findings separated; nmap results stored as services/observations rather than findings.
- **Milestone B** — per-tool importers and a persister; raw artifact references.
- **Milestone C** — `ToolExecutionManager`: single execution path, cancellation, streaming,
  command-line redaction.
- **Milestone D** — artifact storage with SHA-256 integrity, size limits, retention metadata,
  evidence redaction and re-import.
- **Milestone E** — deduplication: per-object fingerprints, canonical findings with occurrences,
  idempotent re-import.
- **Milestone F (0.7.0 internal)** — opt-in LLM-assisted finding validation with scope-checked,
  non-destructive tools; nmap scan-quality heuristics.
