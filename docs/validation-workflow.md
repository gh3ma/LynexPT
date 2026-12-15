# Validation workflow

LynexPT treats "is this allowed?" and "is this real?" as separate questions, answered by code
rather than by any model's judgement.

## 1. Authorization

A new target is always unauthorized. The only way to authorize it is
`POST /api/v1/targets/{id}/authorize` with `authorized: true` and an acknowledgement containing
`I confirm I am authorized to test this target`. Creating or updating a target with
`authorized: true` is rejected (HTTP 422). Authorization can be revoked with
`PATCH /api/v1/targets/{id}` and `{"authorized": false}`.

The acknowledgement is a deliberate speed bump and an audit signal. It is **not** legal
permission — obtain that in writing from the system owner.

## 2. Scope

- Scope is a comma-separated list of fully qualified domains (optionally `*.`-prefixed), IPs or
  CIDR ranges. Bare TLDs and lone wildcards are rejected.
- A listed domain includes its subdomains; a sibling (`other.example.net` when scope is
  `app.example.net`) or parent (`example.net`) is out of scope.
- Exclusions override scope.
- Scan creation fails unless the target's own host is in scope.
- During the scan, subdomains from subfinder and hosts in tool output are checked before later
  stages use them; out-of-scope assets are recorded with a reason but not probed.

Known limitation: IP and CIDR scope entries are accepted but not yet matched at scan time, so IP
and CIDR targets cannot be scanned.

## 3. Scanner evidence and quality signals

Raw output is stored with a SHA-256 hash before it is parsed. Importers turn it into structured
objects; evidence is redacted on the way in. Some results carry quality warnings — for example,
an nmap result where nearly every port looks open, a common sign of a WAF or middlebox rather
than real services. Those warnings appear on the stage and as a quality finding.

## 4. Optional agent validation (experimental)

Off in every profile. Enable per scan:

```json
{"agent": {"enabled": true, "provider": "anthropic", "min_severity": "high", "max_findings": 3, "max_tool_calls": 6}}
```

and set the provider's API key. For each finding at or above `min_severity` (up to
`max_findings`), `FindingValidator` runs a bounded loop:

| Guarantee | Where it is enforced |
| --- | --- |
| Every host the model asks to touch passes `ScopeEngine.check()` | `agent/tools.py` |
| Only `http_request` (`GET`, `HEAD`, `POST`), `tcp_connect`, `dns_lookup` exist | `agent/tools.py` |
| Redirects are reported, never followed automatically | `agent/tools.py` |
| Request bodies ≤ 8 KB; response bodies truncated to 4 KB and redacted | `agent/tools.py` |
| Hard tool-call budget per finding, capped globally by `AGENT_MAX_TOOL_CALLS` | `agent/validator.py`, `core/config.py` |
| ≥ 0.3 s between calls | `agent/tools.py` |
| Verdict only via a structured `submit_verdict` call, never parsed from text | `agent/validator.py` |
| Finding data and tool output are framed as untrusted data, not instructions | `agent/validator.py` |
| Every call is logged before its result is known | `agent/tools.py` |

Results:

| Verdict | Effect on the finding |
| --- | --- |
| `confirmed` | `status = confirmed`, `confidence = confirmed` |
| `false_positive` | `status = false_positive` |
| `inconclusive` | unchanged (`open`) |

Every run adds an `Evidence` row (`validated = true`, source `agent:<provider>`) with the
reasoning and a summary of tool calls.

### Limits you should know about

- The model can still be wrong. Treat `confirmed` as strong evidence that a human should look at,
  not as proof.
- Prompt injection through target content is mitigated (data framing, scoped tools, structured
  verdicts), not eliminated. The worst a successful injection can do is waste the call budget on
  in-scope, non-destructive requests or produce a misleading verdict.
- Scope is checked on hostnames. If an in-scope hostname resolves to an address you did not
  expect (for example via DNS changes), requests follow DNS.
- Calls cost money with your provider; budgets keep them bounded.
