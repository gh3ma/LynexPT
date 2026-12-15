# Examples

Request bodies for `POST /api/v1/scans/`. Replace `target_id` with an authorized target of yours.
All examples assume LynexPT runs locally on `127.0.0.1:8000`.

| File | Purpose |
| --- | --- |
| `scan-safe.json` | Lightest built-in profile |
| `scan-custom-no-fuzzing.json` | Custom profile: common ports, high/critical templates, no ffuf |
| `scan-with-agent-validation.json` | Opt-in LLM validation of high-severity findings (needs an API key; read `docs/privacy.md`) |

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/scans/ -H 'Content-Type: application/json' -d @examples/scan-safe.json
```
