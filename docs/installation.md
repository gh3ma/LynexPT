# Installation

## Requirements

| Requirement | Notes |
| --- | --- |
| OS | macOS or Linux. Windows is untested (scan cancellation relies on POSIX process groups). |
| Python | 3.12 or newer |
| [uv](https://docs.astral.sh/uv/) | Dependency and virtual-environment manager; `uv.lock` pins every dependency |
| Disk | Raw scanner output is kept under `data/artifacts/`; plan for it to grow |

## Install from source

```bash
git clone https://github.com/gh3ma/LynexPT.git
```

```bash
cd LynexPT
```

```bash
uv sync
```

Optional extras:

```bash
uv sync --extra agent
```

```bash
uv sync --extra dev
```

`agent` installs the Anthropic and OpenAI SDKs for the optional validation stage. `dev` installs
pytest, Ruff and mypy.

Verify:

```bash
uv run lynexpt --version
```

## External tools

LynexPT orchestrates these programs; it does not download or install them for you. Install the
ones you need with your system package manager or from the projects' official releases, and
make sure they are on `PATH` (or set the matching `*_PATH` variable).

| Tool | Variable | Used for |
| --- | --- | --- |
| [subfinder](https://github.com/projectdiscovery/subfinder) | `SUBFINDER_PATH` | Subdomain discovery |
| [httpx](https://github.com/projectdiscovery/httpx) | `HTTPX_PATH` | HTTP probing |
| [nmap](https://nmap.org/) | `NMAP_PATH` | Port/service discovery (TCP connect scans) |
| [nuclei](https://github.com/projectdiscovery/nuclei) | `NUCLEI_PATH` | Vulnerability templates |
| [ffuf](https://github.com/ffuf/ffuf) | `FFUF_PATH` | Content discovery (needs a wordlist) |

**httpx name clash:** the Python package `httpx` (a LynexPT dependency) also ships a CLI called
`httpx`. LynexPT detects the ProjectDiscovery binary specifically and ignores executables inside
virtual environments. If detection fails, set `HTTPX_PATH` to the absolute path.

Check what LynexPT sees:

```bash
uv run lynexpt tools
```

## Docker

```bash
docker compose up --build
```

Then open <http://127.0.0.1:8000>.

What the image provides:

- LynexPT (web UI, API, importers, deduplication, reporting) installed from `uv.lock`
  with `--frozen`.
- Runs as an unprivileged user (`uid 10001`).
- Compose publishes the port on `127.0.0.1` only, mounts a read-only root filesystem with a
  `tmpfs` at `/tmp`, drops all Linux capabilities and sets `no-new-privileges`.
- Data in named volumes `lynexpt-data` and `lynexpt-reports`.
- An optional `.env` file is passed as environment variables (Compose v2.24+ for
  `required: false`).
- A health check against `/health`.

What it does **not** provide: the external scanners. Without them, stages are skipped. If you
need scanners in a container, build your own image `FROM lynexpt:local` and install the tools
from their official, verified releases. Such an image contains those tools, so if you
**distribute** it, their licenses apply to that distribution — for nmap, the Nmap Public Source
License (see [licensing.md](licensing.md)). LynexPT's own image does not include them. Note that raw-socket nmap scan types are not used by
LynexPT, so no extra capabilities are needed for nmap's connect scan.

> Verified for 0.7.0 with Docker Engine 29.8.0 (linux/arm64) and Compose v5.5.1: the image builds,
> runs as `uid 10001` with no capabilities and a read-only root filesystem, reports `healthy`,
> publishes only `127.0.0.1:8000`, keeps data across container re-creation, and shuts down
> cleanly on `SIGTERM`. linux/amd64 has not been built locally; the CI Docker job builds it.

## Upgrading

LynexPT creates its SQLite schema on first start and applies additive column changes on every
start (`lynexpt/core/database.py`). Back up `data/` before upgrading. The Alembic revisions in
`alembic/` record the same historical changes for existing databases; they cannot build a schema
from an empty database (see [ROADMAP.md](../ROADMAP.md)).

## Uninstalling

Stop the server and delete the checkout. Your data lives in `data/` (database and raw artifacts)
and `reports/` — delete those deliberately; they may contain sensitive scan results.
