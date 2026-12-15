# Security Policy

This policy covers vulnerabilities **in LynexPT itself**. LynexPT is a tool for authorized
testing; please do not report findings about third-party systems here.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.7.x (latest) | Yes |
| < 0.7 | No (never publicly released) |

Only the latest release receives fixes while the project is in 0.x.

## Reporting a vulnerability

Please **do not open a public issue**.

Report privately through GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on the repository page
(`https://github.com/gh3ma/LynexPT/security/advisories/new`).

If that is unavailable, open a public issue that says only that you have a security report and
asks the maintainer for a private contact channel — without any details.

### What to include

- Affected version (`lynexpt --version`) or commit.
- Component (for example: web middleware, artifact storage, agent tools, execution manager).
- Impact, and the conditions an attacker needs (local access, a malicious web page, a malicious
  scan target, crafted scanner output, …).
- Steps to reproduce using a **local or test environment you control**. Do not include real
  target data, credentials or scan output.
- Any suggested fix.

## What to expect

This is a volunteer-maintained project; these are goals, not guarantees:

- Acknowledgement within 7 days.
- An initial assessment within 14 days.
- Coordinated disclosure: we agree on a timeline, publish a fix and a GitHub Security Advisory,
  and credit you if you wish.

## Scope notes

In scope: bypasses of the authorization gate or scope checks, the Host/Origin protections,
command or path injection, secret leakage through logs, evidence, reports or LLM requests,
XSS in the UI or reports, and prompt-injection paths that let target content trigger actions
outside the documented agent limits.

Out of scope: risks inherent to running LynexPT on an untrusted network without authentication
(documented as unsupported), vulnerabilities in the external scanners themselves, and
findings that require an attacker who already controls the local machine.
