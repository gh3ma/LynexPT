# Configuration

LynexPT reads settings from environment variables, then from a `.env` file in the current
working directory (`lynexpt/core/config.py`, pydantic-settings). Variable names are
case-insensitive. Start from the template:

```bash
cp .env.example .env
```

`.env` is git-ignored. Never commit it.

## Storage

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite+aiosqlite:///./data/lynexpt.db` | SQLAlchemy async URL. Only SQLite is tested. |
| `DATA_DIRECTORY` | `./data` | Created at startup |
| `REPORT_DIRECTORY` | `./reports` | Generated JSON/HTML reports |
| `ARTIFACTS_DIRECTORY` | `./data/artifacts` | Raw scanner output |
| `MAX_ARTIFACT_BYTES` | `52428800` (50 MB) | Larger output is stored truncated and flagged |
| `ARTIFACT_HARD_LIMIT_BYTES` | `524288000` (500 MB) | Larger output is refused |
| `MAX_EVIDENCE_EXCERPT_BYTES` | `16384` | Size of the redacted excerpt stored in the database |
| `ARTIFACT_RETENTION_DAYS` | `30` | Retention metadata; nothing is deleted automatically |

## Web server

| Variable | Default | Description |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Informational; `lynexpt web --host` controls the bind address |
| `PORT` | `8000` | Informational; `lynexpt web --port` controls the port |
| `ALLOWED_HOSTS` | `127.0.0.1,localhost` | Host-header allow-list (DNS-rebinding protection). `*` disables the check — don't. |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |

## Scanners

| Variable | Default | Description |
| --- | --- | --- |
| `NMAP_PATH`, `SUBFINDER_PATH`, `HTTPX_PATH`, `NUCLEI_PATH`, `FFUF_PATH` | tool name | Executable name or absolute path |
| `SCAN_TIMEOUT` | `3600` | Reserved — not enforced yet; per-tool timeouts come from the profile |
| `MAX_CONCURRENT_SCANS` | `3` | Reserved — not enforced yet; one active scan **per target** is enforced |

Per-tool behaviour (timeouts, rate limits, ports, severities, wordlist) is set by the scan
profile and optional per-scan `stage_config`; see `lynexpt/core/profiles.py`. Example:

```json
{
  "target_id": 1,
  "profile": "custom",
  "stage_config": {
    "nmap": {"port_profile": "common", "service_detection": false},
    "nuclei": {"severities": ["critical", "high"], "rate_limit": 10},
    "ffuf": {"enabled": false}
  }
}
```

Invalid values are rejected with HTTP 422 by `validate_stage_config()`.

## Optional LLM validation

| Variable | Default | Description |
| --- | --- | --- |
| `AGENT_PROVIDER` | `anthropic` | `anthropic` or `openai` |
| `AGENT_MODEL` | provider default | `claude-sonnet-5-5` (Anthropic) or `gpt-4.1` (OpenAI) |
| `ANTHROPIC_API_KEY` | unset | Required when the provider is `anthropic` |
| `OPENAI_API_KEY` | unset | Required when the provider is `openai` |
| `AGENT_MAX_TOOL_CALLS` | `8` | Global ceiling no profile can exceed |
| `AGENT_TOOL_TIMEOUT_SECONDS` | `15` | Per tool call |

The stage runs only when a scan's `stage_config` contains `"agent": {"enabled": true}` **and** a
key for the selected provider is set. Read [privacy.md](privacy.md) first.

```json
{"agent": {"enabled": true, "provider": "anthropic", "min_severity": "high", "max_findings": 3}}
```
