# Privacy and data flow

## What LynexPT stores locally

| Location | Contents | Sensitivity |
| --- | --- | --- |
| `data/lynexpt.db` | Targets, scope, scans, logs, assets, services, endpoints, findings, redacted evidence | High — describes real systems and their weaknesses |
| `data/artifacts/` | Unmodified scanner output | High — may contain cookies, tokens, personal data returned by the target |
| `reports/` | Generated JSON/HTML reports | High |
| `.env` | Configuration and API keys | Secret |

All of these are git-ignored. Back them up and delete them deliberately.

## Network activity

LynexPT makes **no** telemetry, analytics, update-check or other background requests. Network
traffic happens only when:

1. **A scan runs** — the external tools you installed contact the target (and, for subfinder,
   the passive data sources it is configured to use).
2. **The agent stage is enabled for a scan** — LynexPT calls your chosen LLM provider and makes
   scope-checked probe requests to the target.
3. **You open `/docs` or `/redoc`** — FastAPI's API reference loads Swagger UI / ReDoc assets
   from `cdn.jsdelivr.net`.

The web UI itself loads all of its scripts, styles and images from the LynexPT server (HTMX is
bundled under `lynexpt/static/vendor/`), so opening the UI makes no third-party requests.

## LLM providers (optional)

Nothing is sent to Anthropic or OpenAI unless **both** are true: the scan's `stage_config` enables
the `agent` stage, and an API key for the provider is configured.

When enabled, for each selected finding the provider receives:

- the system prompt and tool definitions (static text);
- finding metadata: tool, title, severity, host, URL, template and matcher names, and the
  scanner's description;
- up to five redacted evidence excerpts (≤ 500 characters each);
- results of the model's tool calls: HTTP status, response headers with sensitive values
  redacted, the first 4 KB of the response body after redaction, TCP connect outcomes and DNS
  answers.

Redaction (`lynexpt/artifacts/evidence_redaction.py`) removes known secret-bearing headers,
URL credentials, sensitive query/body fields, bearer tokens and JWTs. It is pattern-based and
cannot recognise every kind of sensitive data — for example personal data inside an HTML page.

What you should do before enabling it:

- Check that your agreement with the system owner allows sharing findings and response
  excerpts with a third-party processor.
- Read the provider's data-usage and retention terms for API traffic, and your account
  settings.
- Use a dedicated API key with spending limits.
- Prefer `min_severity: high` and a small `max_findings`.

API keys are read from the environment or `.env`, are never written to the database, logs,
artifacts or reports, and are only sent to the provider's own API endpoint by its official SDK.
