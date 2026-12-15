# Troubleshooting

**`Invalid Host header` (HTTP 400)**
You reached LynexPT through a hostname that is not in `ALLOWED_HOSTS`. Use
`http://127.0.0.1:8000` or `http://localhost:8000`, or add the name you actually use (only one
you control) to `ALLOWED_HOSTS`.

**`Cross-origin request blocked` (HTTP 403)**
A state-changing request came from another origin (for example a page on a different port or
host). Use the UI from the same origin as the API, or call the API from a non-browser client
(curl, scripts) which does not send `Origin`.

**`Targets can only be authorized through POST /api/v1/targets/{id}/authorize`**
Create the target without `authorized`, then call the authorize endpoint with the
acknowledgement text.

**`Scope is required before scanning` / `not within the configured scope`**
Set the target's scope on its detail page so it includes the target host itself.

**Scans of IP or CIDR targets are rejected**
Known limitation: scope matching currently handles domain names only. Use a hostname that
resolves to the address, if you are authorized for it.

**A stage shows `skipped — <tool> not installed`**
Install the tool or set its `*_PATH`. Run `uv run lynexpt tools` to see what was found. For
httpx, make sure it is ProjectDiscovery's binary.

**ffuf is always skipped**
ffuf needs a wordlist: set `stage_config.ffuf.wordlist` to a file path.

**nmap reports almost every port open**
Typical of a WAF, load balancer or middlebox answering on all ports. LynexPT flags this with a
scan-quality warning. Treat such results as unverified; the optional agent stage's
`tcp_connect` can cross-check them.

**A scan stays `interrupted`**
The server stopped while the scan was running. Interrupted scans are not resumed; start a new
one.

**Agent stage does nothing**
It needs `"agent": {"enabled": true}` in the scan's `stage_config`, `uv sync --extra agent`, and
the provider's API key. The scan log explains which condition was missing.

**`uv run` uses the wrong Python / broken virtualenv after moving the folder**
Virtualenvs store absolute paths. Delete `.venv/` and run `uv sync` again.

**Database errors after upgrading**
Back up `data/`, then start LynexPT once: additive schema changes are applied at startup.
