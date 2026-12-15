# Getting started

This guide takes you from a fresh checkout to a first scan of a system you are authorized to
test. It assumes LynexPT is installed ([installation.md](installation.md)).

> Only scan systems you own or have written permission to test. A local lab target — for
> example a deliberately vulnerable application running in a container on your machine — is the
> safest way to try LynexPT.

## 1. Check your tools

```bash
uv run lynexpt tools
```

The table shows which of subfinder, httpx, nmap, nuclei and ffuf were found. Missing tools are
fine: their pipeline stages are skipped and the scan log says so.

## 2. Start the web UI

```bash
uv run lynexpt web
```

Open <http://127.0.0.1:8000>. The server binds to `127.0.0.1` by default. Do not change that
unless you understand [security.md](security.md).

## 3. Add a target

**Targets → Add Target.** A target is a domain (`app.example.com`), a URL
(`https://app.example.com/`), an IP address or a CIDR range.

> IP and CIDR targets can be stored but cannot be scanned yet — see
> [Known limitations](../README.md#known-limitations).

## 4. Set the scope

Open the target. Under **Scope**, list the hosts the scan may touch, comma-separated:

```text
app.example.com, api.example.com
```

- A listed domain also includes its subdomains (`app.example.com` covers `x.app.example.com`).
- `*.example.com` is accepted and means the same as `example.com`.
- Bare top-level labels (`com`) and lone wildcards (`*`) are rejected.
- **Excluded hosts** always win over scope.

For URL targets, if you leave the scope empty when creating the target, LynexPT sets it to the
URL's exact hostname.

## 5. Authorize the target

Type the acknowledgement exactly as shown in the UI:

```text
I confirm I am authorized to test this target
```

Authorization can only be granted through this step (the `/authorize` endpoint). The create and
update endpoints refuse `authorized: true`.

## 6. Run a scan

Click **Start scan**, or use **Scans → New scan** to pick a profile:

| Profile | Intended use |
| --- | --- |
| `safe` | Light connect scan of common ports, nuclei `critical`/`high` only, ffuf off |
| `balanced` | Default; top-100 ports with light version detection, nuclei up to `medium`, ffuf on (needs a wordlist) |
| `deep` | Broader port and template coverage; slower and noisier |
| `custom` | Your own per-tool overrides, validated by the server |

The scan page updates stage status and logs live. You can cancel a running scan; running tools
are terminated.

## 7. Review results

The scan page separates:

- **Findings** — security issues with severity, confidence, status and redacted evidence;
- **Services** and **Observations** — inventory (open ports, technologies, endpoints), which are
  not vulnerabilities;
- **Artifacts** — every raw output file with its integrity status.

Download **JSON** or **HTML** reports from the scan page. They are also written to `reports/`.

## Using the REST API

Interactive reference: <http://127.0.0.1:8000/docs>. The same flow with `curl`:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/targets/ \
  -H 'Content-Type: application/json' \
  -d '{"name": "Staging app", "target": "app.example.com", "target_type": "domain", "scope": "app.example.com"}'
```

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/targets/1/authorize \
  -H 'Content-Type: application/json' \
  -d '{"authorized": true, "acknowledgement": "I confirm I am authorized to test this target"}'
```

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/scans/ \
  -H 'Content-Type: application/json' \
  -d '{"target_id": 1, "profile": "safe"}'
```

```bash
curl -s http://127.0.0.1:8000/api/v1/scans/1
```

## Using the CLI

```bash
uv run lynexpt target list
```

```bash
uv run lynexpt scan list
```

```bash
uv run lynexpt scan status 1
```

```bash
uv run lynexpt report 1 --format html
```

Scans are started from the web UI or the API; the CLI does not start scans.
