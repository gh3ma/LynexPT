# Architecture

LynexPT is a single Python process: a FastAPI application that serves a server-rendered UI and a
JSON API, runs scans as background tasks, and stores everything in SQLite plus a directory of raw
artifacts.

```mermaid
flowchart TB
    subgraph HTTP["HTTP layer"]
        MW["core/web_security.py<br/>LocalAccessMiddleware"]
        WEB["api/web.py<br/>HTML pages"]
        REST["api/targets.py · scans.py · findings.py · assets.py · dashboard.py"]
    end
    subgraph Pipeline["Scan pipeline"]
        ENG["orchestration/engine.py<br/>run_scan()"]
        CANCEL["orchestration/cancellation.py"]
        RECOVER["orchestration/recovery.py"]
        SCOPE["core/scope.py<br/>ScopeEngine"]
        PROF["core/profiles.py"]
    end
    subgraph Exec["Execution"]
        SCN["scanners/*<br/>runner + parser per tool"]
        MGR["execution/manager.py<br/>ToolExecutionManager"]
        RED["execution/redaction.py"]
    end
    subgraph Data["Data"]
        ART["artifacts/<br/>storage · integrity · retention · reimport · evidence_redaction"]
        IMP["importers/<br/>per-tool importers + persister"]
        DEDUP["dedup/<br/>fingerprints + resolvers"]
        NORM["normalization/ · correlation/"]
        MOD["models/ (SQLAlchemy)"]
        REP["reporting/<br/>json · html"]
    end
    AG["agent/<br/>validator · tools · providers"]

    MW --> WEB & REST
    REST -- "POST /scans" --> ENG
    REST -- "POST /scans/{id}/cancel" --> CANCEL
    ENG --> PROF & SCOPE & SCN
    SCN --> MGR --> RED
    SCN --> ART --> IMP --> DEDUP --> MOD
    ENG --> AG
    ENG --> NORM --> MOD
    ENG --> REP
```

## Request path

1. `LocalAccessMiddleware` rejects requests whose `Host` header is not in `ALLOWED_HOSTS`, rejects
   cross-site state-changing requests (`Origin`/`Sec-Fetch-Site`), and adds security headers
   (CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy`).
2. Routers under `/api/v1` validate input with Pydantic (`schemas/`). HTML pages and HTMX partials
   use one shared Jinja2 environment (`api/templating.py`) with autoescaping.
3. Database sessions come from `core/database.get_session` (async SQLAlchemy, aiosqlite).

## Scan lifecycle

`POST /api/v1/scans/` checks, in order: the target exists, is authorized, has a scope, and its
own host is inside that scope; no other scan for the target is pending or running; the profile
and `stage_config` are valid. It then stores a `ScanConfiguration` snapshot and schedules
`run_scan()` as a background task.

`run_scan()` re-checks authorization and scope, then runs these stages
(`PIPELINE_STAGES` in `orchestration/engine.py`):

| # | Stage | Notes |
| --- | --- | --- |
| 1 | validation | Pre-flight checks (marked complete when they pass) |
| 2 | subfinder | Discovered subdomains are kept only if in scope |
| 3 | httpx | Probes the target and in-scope subdomains |
| 4 | nmap | TCP connect scan; quality heuristics attach warnings |
| 5 | nuclei | Findings with redacted request/response evidence |
| 6 | ffuf | Skipped without a configured wordlist |
| 7 | agent_validation | Opt-in LLM validation ([validation-workflow.md](validation-workflow.md)) |
| 8–10 | normalization, deduplication, correlation | Merge tool results into findings |
| 11 | reporting | JSON/HTML report generation |

A stage whose tool is not installed is marked *skipped* with a reason. Cancellation sets a flag
checked between stages and terminates running process groups (SIGTERM, then SIGKILL after a
grace period). On startup, scans left *pending* or *running* by a previous process are marked
*interrupted*.

## Execution layer

Every external binary runs through `ToolExecutionManager.execute()`:

- `asyncio.create_subprocess_exec` — never a shell;
- each argument is checked for shell metacharacters before spawn;
- timeouts, streaming or captured output, and a process registry for cancellation;
- command lines are redacted (`execution/redaction.py`) before they reach logs or the database.

## Data model

| Model | Meaning |
| --- | --- |
| `Target` | What the operator is authorized to test: target string, type, scope, exclusions, authorization flag |
| `Scan`, `ScanStage`, `ScanLog`, `ScanConfiguration` | One run, its stages, its log lines, and the frozen settings it used |
| `Asset` | A host (domain/subdomain/IP) with in-scope flag and reason |
| `Service` | An open port on an asset (protocol, port, product, version) |
| `Endpoint` | An HTTP endpoint (normalized URL, status, title, technologies) |
| `Observation` | Inventory facts that are not vulnerabilities (open port, technology, …) |
| `Finding` | A security issue: severity, confidence, status, fingerprint, canonical/occurrence link |
| `Evidence` | Redacted proof attached to a finding, optionally pointing into a raw artifact |
| `RawArtifact` | A stored scanner output file: relative path, SHA-256, size, truncation, retention |

### Deduplication

Each object type has its own identity rule (`dedup/`), hashed with SHA-256:

| Object | Identity |
| --- | --- |
| Finding (nuclei) | template id + matcher + normalized target + parameter |
| Service | asset + protocol + port |
| Endpoint | asset + normalized URL |
| Observation | type-specific semantic identity |
| Evidence | finding + type + normalized content hash |

Every scan keeps its own `Finding` rows. The first detection of an identity is *canonical*
(`original_finding_id` is null, `nb_occurrences` counts detections); later scans create
occurrence rows linked to it. Re-importing a byte-identical artifact into the same scan creates
nothing new.

## Schema management

`init_db()` runs at startup: `Base.metadata.create_all()` plus a list of additive
`ALTER TABLE`/`CREATE INDEX` statements that are ignored when already applied. Alembic revisions
in `alembic/versions/` mirror these changes for databases that predate them; they assume the
initial tables already exist. A consolidated baseline migration is on the roadmap.

## Front end

Server-rendered Jinja2 templates, HTMX 1.9 for polling and form submission, and two local
stylesheets: `static/css/lynexpt.css` (design tokens and components) and
`static/css/utilities.css` (generated by `scripts/build_utilities_css.py` from the classes used
in templates). No build step and no JavaScript framework.
