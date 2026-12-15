# Security model

This page describes how LynexPT protects itself and the people who run it. To report a
vulnerability in LynexPT, see [SECURITY.md](../SECURITY.md).

## Deployment model

LynexPT is a **local, single-user application**. It has no accounts, sessions or roles. Anyone
who can send HTTP requests to it can create targets, authorize them, and start scans from your
machine. The defaults are built around that:

| Control | Default |
| --- | --- |
| Bind address | `127.0.0.1` (`lynexpt web` warns when you choose anything else) |
| Docker | Port published on `127.0.0.1` only |
| Host-header allow-list | `ALLOWED_HOSTS=127.0.0.1,localhost` |
| Cross-site writes | Rejected (`Origin` / `Sec-Fetch-Site` checks on `POST`/`PATCH`/`DELETE`) |
| CORS | Not enabled; browsers block cross-origin reads |
| Security headers | CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, COOP |

**Do not expose LynexPT to a network you do not fully control**, and do not put it on the
internet. If you need remote access, use an SSH tunnel to the loopback port rather than binding
to `0.0.0.0`. Adding authentication is on the roadmap; until then, any non-local deployment is
unsupported.

### Why the Host allow-list matters

Without it, a malicious web page could use DNS rebinding (pointing its own domain at
`127.0.0.1`) to make same-origin requests to your local LynexPT and start scans against hosts
of its choosing. Requests whose `Host` is not in `ALLOWED_HOSTS` get HTTP 400.

## Authorization and scope

See [validation-workflow.md](validation-workflow.md). Summary: authorization requires an explicit
acknowledgement through one endpoint; create/update cannot set it; scope entries are validated;
scope is enforced when the scan is created, again when it starts, and for every discovered host
and every agent tool call.

## Process execution

- `asyncio.create_subprocess_exec` only; `shell=True` is never used.
- Arguments are checked for shell metacharacters (`; & | \` $ < > \`) before spawn.
- Target strings are validated (domain, IP, CIDR or http(s) URL) on input.
- Executables are resolved from `PATH` or configured paths; the ProjectDiscovery httpx resolver
  skips binaries inside virtual environments.
- Each tool runs in its own process group so cancellation terminates child processes too.
- Logged command lines are redacted.

## Files

- Artifact paths are constructed from validated identifiers and verified to resolve inside the
  artifact root (symlinks followed). `core/security.validate_path()` uses component-wise
  containment (`Path.is_relative_to`), not string prefixes.
- Temporary files: nmap XML output goes to a `NamedTemporaryFile` that is deleted in a `finally`
  block; artifact writes use same-directory temp files renamed atomically.
- Report file names are derived from the integer scan id.

## Web UI

- Jinja2 autoescaping is on for all templates.
- API responses are rendered into the page with `textContent`, never as HTML.
- HTML reports escape all scanner-derived text and contain no scripts.

## Secrets

- API keys come from the environment or `.env` only; `.env` is git-ignored and excluded from the
  Docker build context.
- Evidence and command lines are redacted before storage and logging.
- The test suite blanks provider keys so a developer's `.env` can never trigger a real API call.
- Raw artifacts under `data/` are unredacted tool output. Protect that directory.

## LLM prompt injection

Scanner output and target responses are attacker-influenced. The agent stage mitigates prompt
injection by design: the model's only capabilities are scope-checked, non-destructive tools with
a hard budget; the verdict is a structured tool call; finding data is framed as untrusted. See
[validation-workflow.md](validation-workflow.md#limits-you-should-know-about) for residual risk.

## Supply chain

- Dependencies are pinned in `uv.lock`; Docker builds use `uv sync --frozen`.
- CI runs `pip-audit`-style dependency auditing and gitleaks secret scanning.
- The UI loads no third-party scripts: HTMX 1.9.12 is vendored under `lynexpt/static/vendor/`
  (provenance and hashes in its `README.md`) and loaded with Subresource Integrity attributes.
  The CSP allows scripts from `'self'` only (plus inline handlers).

## Known gaps

- No authentication or audit trail of who performed an action.
- Scope matching is hostname-based; DNS answers are trusted.
- `SCAN_TIMEOUT` and `MAX_CONCURRENT_SCANS` are not enforced yet.
- Raw artifacts are not encrypted at rest.
