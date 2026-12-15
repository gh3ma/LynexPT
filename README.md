<p align="center">
  <img src="docs/assets/logo.svg" alt="LynexPT" width="360">
</p>

<h3 align="center">AI-Assisted Security Assessment Framework</h3>

<p align="center">
  An open-source framework for <b>authorized</b> security assessment: scanner orchestration,
  structured findings, reproducible evidence, and optional LLM-assisted finding validation.
</p>

<p align="center">
  <img alt="Version 0.7.0" src="https://img.shields.io/badge/version-0.7.0-BFFF00?labelColor=101010">
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-BFFF00?labelColor=101010">
  <img alt="Status: alpha" src="https://img.shields.io/badge/status-alpha-A1A1AA?labelColor=101010">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-A1A1AA?labelColor=101010"></a>
</p>

> [!IMPORTANT]
> LynexPT is a **local, single-user tool with no authentication**. Run it on your own machine,
> bound to `127.0.0.1`, and only against systems you are explicitly authorized to test.
> See [Responsible use](#responsible-use).

<p align="center">
  <img src="docs/assets/screenshots/dashboard.jpg" alt="LynexPT dashboard showing sample data" width="49%">
  <img src="docs/assets/screenshots/scan-detail.jpg" alt="LynexPT scan detail page showing sample data" width="49%">
  <br><sub>Screenshots use synthetic sample data from <code>scripts/seed_demo_data.py</code>.</sub>
</p>

---

## Contents

- [Why LynexPT](#why-lynexpt)
- [Features](#features)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Installation](#installation)
- [Configuration](#configuration)
- [Quick start](#quick-start)
- [Docker](#docker)
- [Supported integrations](#supported-integrations)
- [Validation workflow](#validation-workflow)
- [Evidence and reporting](#evidence-and-reporting)
- [Security and privacy](#security-and-privacy)
- [Testing](#testing)
- [Documentation](#documentation)
- [Known limitations](#known-limitations)
- [Roadmap](#roadmap) · [Contributing](#contributing) · [Security policy](#reporting-security-issues) · [License](#license)

## Why LynexPT

Running a set of reconnaissance and DAST tools against an authorized target is easy. Turning
their output into something you can trust and reproduce is harder:

- each tool has its own output format, severity scale and notion of "a finding";
- the same issue is reported again on every scan, by more than one tool;
- raw output is scattered across terminals and temporary files, so the evidence behind a
  finding is hard to find later — and often contains session cookies or API keys;
- scanner results include false positives (for example, every port "open" behind a WAF),
  and confirming them by hand is slow;
- nothing stops a mistyped hostname from sending traffic to a system you are not allowed to test.

LynexPT puts an explicit authorization gate and scope check in front of every scan, runs the
tools through one hardened execution path, stores every raw output with a SHA-256 integrity
hash, imports results into a normalized and deduplicated data model, and — only if you opt in —
asks an LLM to re-check high-severity findings using a small, scope-enforced, non-destructive
tool set.

## Features

**Implemented**

| Area | What it does |
| --- | --- |
| Authorization gate | A target cannot be scanned until it is explicitly authorized with a written acknowledgement and has a configured scope. |
| Scope enforcement | Every discovered host is checked against the target's scope and exclusion list before later stages use it. |
| Scan pipeline | subfinder → httpx → nmap → nuclei → ffuf → (optional) agent validation → normalization → deduplication → correlation → reporting. Missing tools are skipped and logged. |
| Scan profiles | `safe`, `balanced`, `deep` and `custom`, with per-tool overrides validated server-side. |
| Hardened execution | All binaries run through one manager: `exec` without a shell, argument metacharacter checks, timeouts, process-group cancellation, credential redaction in logged command lines. |
| Raw artifacts | Scanner output is stored atomically under `data/artifacts/` with SHA-256 integrity verification, size limits and retention metadata. |
| Importers | nmap, httpx, nuclei, subfinder and ffuf output is imported into assets, services, endpoints, observations, findings and evidence. Stored artifacts can be re-imported idempotently through the Python API (`lynexpt.artifacts.reimport`). |
| Deduplication | Deterministic per-object fingerprints (SHA-256); a canonical finding plus per-scan occurrences across scans. |
| Evidence redaction | Authorization headers, cookies, tokens and similar values are redacted from HTTP evidence before it is stored or shown. |
| Reporting | Per-scan JSON and self-contained HTML reports. |
| Web UI | Dashboard, targets, scans (live stage/log updates), findings — FastAPI + Jinja2 + HTMX. |
| CLI | `lynexpt web`, `target`, `scan`, `report`, `tools`. |
| REST API | `/api/v1/...` with OpenAPI docs at `/docs`. |

**Experimental (opt-in)**

| Area | What it does |
| --- | --- |
| LLM-assisted validation | For findings at or above a severity threshold, an Anthropic or OpenAI model may make a bounded number of scope-checked `GET`/`HEAD`/`POST` requests, TCP connects or DNS lookups, and must submit a structured verdict (`confirmed`, `false_positive`, `inconclusive`). Disabled in every profile by default. |

**Not implemented** — see [ROADMAP.md](ROADMAP.md): user accounts / multi-user access,
scheduling, IP/CIDR scope matching at scan time, ticketing integrations.

## Architecture

```mermaid
flowchart LR
    subgraph Clients
        UI["Web UI<br/>Jinja2 + HTMX"]
        CLI["CLI<br/>Typer"]
    end

    subgraph App["LynexPT (FastAPI, local only)"]
        MW["LocalAccessMiddleware<br/>Host allow-list · same-origin writes · CSP"]
        API["REST API /api/v1<br/>targets · scans · findings · assets · dashboard"]
        ENG["Scan engine<br/>orchestration/engine.py"]
        SCOPE["ScopeEngine<br/>authorization + scope"]
        EXEC["ToolExecutionManager<br/>exec, timeouts, cancellation, redaction"]
        STORE["ArtifactStorage<br/>SHA-256, atomic writes"]
        IMP["Importers + ImportPersister<br/>dedup resolvers"]
        AGENT["Agent validation (opt-in)<br/>FindingValidator + scoped tools"]
        REP["Reporting<br/>JSON · HTML"]
    end

    DB[("SQLite<br/>SQLAlchemy async")]
    FS[("data/artifacts<br/>reports/")]
    TOOLS["External tools<br/>subfinder · httpx · nmap · nuclei · ffuf"]
    LLM["LLM provider<br/>Anthropic / OpenAI"]
    TGT["Authorized target"]

    UI --> MW
    CLI --> DB
    MW --> API --> DB
    API -- "start scan" --> ENG
    ENG --> SCOPE
    ENG --> EXEC --> TOOLS --> TGT
    EXEC --> STORE --> FS
    STORE --> IMP --> DB
    ENG --> AGENT
    AGENT -- "redacted context" --> LLM
    AGENT -- "scope-checked probes" --> TGT
    ENG --> REP --> FS
```

More detail: [docs/architecture.md](docs/architecture.md).

## Technology stack

Python 3.12+ · FastAPI · Starlette · SQLAlchemy 2 (async) + aiosqlite · Pydantic v2 ·
Jinja2 · HTMX 1.9 · Typer + Rich · structlog · uv (dependency management) · pytest · Ruff.
Optional: `anthropic` and `openai` SDKs.

## Installation

**Prerequisites**

- macOS or Linux (process-group cancellation uses POSIX APIs; Windows is untested)
- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/)
- Optional — the scanners you want LynexPT to orchestrate, on your `PATH`:
  [nmap](https://nmap.org/), [subfinder](https://github.com/projectdiscovery/subfinder),
  [httpx](https://github.com/projectdiscovery/httpx) (ProjectDiscovery's, not the Python CLI of
  the same name), [nuclei](https://github.com/projectdiscovery/nuclei),
  [ffuf](https://github.com/ffuf/ffuf). Any missing tool's stage is skipped.

```bash
git clone https://github.com/gh3ma/LynexPT.git
```

```bash
cd LynexPT
```

```bash
uv sync
```

```bash
uv run lynexpt tools
```

To enable the optional LLM validation stage, install the extra provider SDKs:

```bash
uv sync --extra agent
```

Full guide: [docs/installation.md](docs/installation.md).

## Configuration

Configuration comes from environment variables or a `.env` file in the working directory.
Every setting has a safe default; nothing is required to start.

```bash
cp .env.example .env
```

Key settings: `HOST` (default `127.0.0.1`), `PORT`, `ALLOWED_HOSTS`, `DATABASE_URL`,
`*_PATH` for each tool, and — only for the optional agent — `AGENT_PROVIDER`,
`ANTHROPIC_API_KEY` / `OPENAI_API_KEY`. See [docs/configuration.md](docs/configuration.md).

## Quick start

```bash
uv run lynexpt web
```

Open <http://127.0.0.1:8000>, then:

1. **Targets → Add Target** — e.g. a staging host you own.
2. Open the target, **set its scope** (comma-separated domains; subdomains of a listed domain
   are included) and optional exclusions.
3. **Authorize** it by typing the acknowledgement
   `I confirm I am authorized to test this target`.
4. **Start a scan** with the `safe` profile and watch stages and logs update live.
5. Review findings and evidence on the scan page; download the JSON or HTML report.

The same flow is available over the REST API — see [docs/getting-started.md](docs/getting-started.md)
and the interactive API reference at <http://127.0.0.1:8000/docs>.

## Docker

```bash
docker compose up --build
```

The compose file publishes the port on `127.0.0.1` only, runs as an unprivileged user with a
read-only root filesystem, and keeps data in named volumes. The image contains LynexPT itself,
**not** the external scanners; stages whose tool is missing are skipped. See
[docs/installation.md#docker](docs/installation.md#docker).

> The Dockerfile and compose file have not yet been verified by an automated build; CI includes
> a Docker build job that will do so once the repository is public.

## Supported integrations

| Integration | Role | Notes |
| --- | --- | --- |
| subfinder | Passive subdomain discovery | Results filtered through scope |
| httpx (ProjectDiscovery) | HTTP probing, technology detection | The Python `httpx` CLI is detected and skipped |
| nmap | Port and service discovery | TCP connect scans only (enforced); scan-quality heuristics flag middlebox/WAF artefacts |
| nuclei | Template-based vulnerability detection | Evidence captured and redacted |
| ffuf | Content discovery | Requires a wordlist you supply |
| Anthropic API | Optional finding validation | Default model `claude-sonnet-5-5`, configurable |
| OpenAI API | Optional finding validation | Default model `gpt-4.1`, configurable |

## Validation workflow

Validation happens in layers, and none of them trust the LLM with authorization:

1. **Authorization** — explicit acknowledgement per target, only through
   `POST /api/v1/targets/{id}/authorize`.
2. **Scope** — the target must be inside its own scope; discovered hosts are filtered.
3. **Scanner evidence** — raw output stored with integrity hashes, imported, deduplicated.
4. **Quality checks** — e.g. nmap results with WAF-like signatures produce a quality warning.
5. **Optional agent validation** — bounded, scope-checked, non-destructive probes and a
   structured verdict, persisted as validation evidence.

Details: [docs/validation-workflow.md](docs/validation-workflow.md).

## Evidence and reporting

Raw artifacts live under `data/artifacts/scans/<scan_id>/<tool>/` and are referenced from the
database by relative path and SHA-256. Evidence excerpts are redacted on import. Reports are
written to `reports/` as `scan_<id>_report.json` and `scan_<id>_report.html`.
Details: [docs/evidence-management.md](docs/evidence-management.md).

## Security and privacy

- Local-first: binds to `127.0.0.1`; Host-header allow-list against DNS rebinding;
  cross-origin state-changing requests are rejected; strict security headers.
- No telemetry and no background network requests. The web UI loads no third-party
  resources; HTMX is vendored (only the optional `/docs` API reference uses a CDN).
- LLM providers receive data **only** if you enable the agent stage for a scan **and** configure
  an API key. What is sent and how it is redacted: [docs/privacy.md](docs/privacy.md).
- Threat model and hardening notes: [docs/security.md](docs/security.md).

## Testing

```bash
uv sync --extra dev
```

```bash
uv run pytest
```

```bash
uv run ruff check . && uv run ruff format --check .
```

The test suite uses in-memory SQLite, mocked providers and local fixtures. It never calls an
external LLM API and never scans external hosts.

## Documentation

| Guide | |
| --- | --- |
| [Getting started](docs/getting-started.md) | First target, first scan, API walkthrough |
| [Installation](docs/installation.md) | Local, tools, Docker |
| [Configuration](docs/configuration.md) | Every setting |
| [Architecture](docs/architecture.md) | Components and data model |
| [Validation workflow](docs/validation-workflow.md) | Authorization, scope, agent |
| [Evidence management](docs/evidence-management.md) | Artifacts, integrity, redaction, retention |
| [Security](docs/security.md) · [Privacy](docs/privacy.md) | Deployment model, LLM data flow |
| [Troubleshooting](docs/troubleshooting.md) · [FAQ](docs/faq.md) | |
| [Development](docs/development.md) | Contributing code |
| [Licensing](docs/licensing.md) | Apache-2.0, vendored code, external scanners (Nmap NPSL) |

## Known limitations

- No authentication or multi-user support — local use only.
- IP and CIDR targets can be created, but scan creation rejects them because scope entries are
  currently matched as domain names.
- Alembic revisions document historical schema changes but cannot build a database from empty;
  the application creates and upgrades its schema at startup.
- Scans run as in-process background tasks; a server restart marks running scans as interrupted.
- The Docker image does not bundle scanners.
- `mypy` reports existing type errors; type checking is informational in CI.

## Roadmap

See [ROADMAP.md](ROADMAP.md). Highlights: vendored front-end assets, IP/CIDR scope,
a consolidated migration baseline, typed codebase, and a plugin interface for importers.

## Contributing

Contributions are welcome — please read [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Never include real scan data, credentials or
third-party target information in issues or pull requests.

## Reporting security issues

Please do **not** open public issues for vulnerabilities in LynexPT. Follow
[SECURITY.md](SECURITY.md) to report privately.

## License

LynexPT is licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 Ghaith
Almadani. See also [NOTICE](NOTICE).

The external scanners LynexPT orchestrates (nmap, subfinder, httpx, nuclei, ffuf) are not part
of this project and are not distributed with it, including in the Docker image; each is
installed separately by you and governed by its own license. Nmap in particular is distributed
under the Nmap Public Source License, which has specific terms for software that runs Nmap and
parses its results. See [docs/licensing.md](docs/licensing.md) for details and the vendored
third-party files.

## Maintainer

LynexPT is an independent project maintained by [@gh3ma](https://github.com/gh3ma).

## Responsible use

LynexPT is intended for security testing of systems you own or have **written permission**
to test. Unauthorized scanning may be illegal in your jurisdiction. The authorization
acknowledgement and scope checks are safety rails, not legal permission. You are responsible
for how you use this software.
