# Licensing

> This page describes how LynexPT is licensed and how it relates to the third-party software it
> uses. It is a factual description of the integration, not legal advice and not a statement of
> legal compatibility. If licensing matters for your use or distribution, consult a lawyer.

## LynexPT

LynexPT's own source code is licensed under the [Apache License, Version 2.0](../LICENSE).
Copyright 2026 Ghaith Almadani. See [NOTICE](../NOTICE).

## Python dependencies

Python dependencies are installed by `uv` from `uv.lock`; they are not copied into this
repository. At release preparation, all locked dependencies were under permissive licenses (MIT,
BSD, Apache-2.0, ISC, PSF-2.0) or MPL-2.0 (`certifi`, `pathspec`, used unmodified). The Docker
image installs these packages, and each package's own license files are installed with it.

## Vendored front-end code

| Component | Location | License |
| --- | --- | --- |
| htmx 1.9.12 and its `json-enc` extension | `lynexpt/static/vendor/htmx-1.9.12/` | Zero-Clause BSD (`LICENSE` in that folder) |

The files are unmodified copies from the official npm package; provenance and hashes are in the
folder's `README.md`.

## External scanners (not distributed)

LynexPT orchestrates five command-line tools: **nmap, subfinder, httpx (ProjectDiscovery),
nuclei and ffuf**. LynexPT does **not** include, bundle, download or install any of them:

- they are not in this repository, the Python package (wheel/sdist), or the Docker image;
- no script, Makefile target or CI job in this repository installs them for end users;
- you install them yourself, and LynexPT runs whatever executable is on your `PATH` or configured
  through `*_PATH` variables;
- each tool is governed by its own license, which you accept when you obtain it.

### Nmap

Nmap is distributed under the **Nmap Public Source License (NPSL)**, not under a standard
open-source license. Read it yourself before relying on this summary:

- <https://nmap.org/npsl/>
- <https://nmap.org/npsl/npsl-annotated.html> (annotated version)

**How LynexPT uses Nmap.** When the nmap stage runs, LynexPT executes the user-installed `nmap`
binary as a separate process (TCP connect scan, XML output to a temporary file) and parses the
XML result. LynexPT does not link to Nmap, does not contain Nmap source code, and does not read
Nmap's data files (such as `nmap-os-db`, `nmap-service-probes` or NSE scripts). The importers can
also parse Nmap XML files that a user produced separately.

**What the NPSL says that is relevant** (version 0.95, as read during release preparation):

- Section 3 uses a broad definition of "derivative work" that lists, among other things, software
  designed specifically to execute Nmap and parse its results. LynexPT's nmap stage matches that
  description.
- The same section says that this definition applies to parties who accept the NPSL in exchange
  for its rights, that obligations attach to distributing such works, and that the licensor does
  not seek to control software that does not need the rights the license grants.
- The annotations give, as examples of software that is generally not bound by the license,
  programs that rely on a user's existing copy of Nmap and tools that import a user's own Nmap
  results — qualified with "depending on the specific circumstances" and the extent to which
  doctrines such as fair use apply.
- The annotations state that products which include Nmap — explicitly naming Docker containers,
  virtual machines and installers, including installers that fetch Nmap at install time — are
  covered when distributed.
- Section 6 ("External Deployment") asks that when Nmap is used to provide services to others
  (the example given is a website that runs Nmap scans for users), the system and its
  documentation display, where technically feasible, a notice that it uses the Nmap Security
  Scanner, with a link to <https://nmap.org/>.

**Remaining uncertainty.** The following points are not settled by the license text and were not
reviewed by a lawyer:

1. Whether LynexPT, distributed **without** Nmap under Apache-2.0, is unaffected by the NPSL's
   derivative-work definition. The annotations suggest programs relying on a user's existing
   copy of Nmap are generally not bound, but they make this conditional.
2. Whether running LynexPT as a hosted service for other people counts as "External Deployment"
   under Section 6. LynexPT is designed as a local, single-user tool. If you nevertheless host it
   for others with Nmap enabled, display a notice crediting the Nmap Security Scanner
   (<https://nmap.org/>) in the service and its documentation.
3. Whether a third party's image or installer that adds Nmap to LynexPT would be a covered
   product. The annotations indicate yes for distributed containers and installers. LynexPT does
   not provide one, and anyone who builds and **distributes** such an image is responsible for
   complying with the NPSL (or obtaining a commercial Nmap OEM license).

To stay clear of these questions, the project keeps Nmap strictly as an optional, independently
installed tool and will not add Nmap binaries, source, data files or installers to the
repository, the package, or the official Docker image.

### Other scanners

subfinder, httpx, nuclei and ffuf are published under their own licenses on their project pages
(linked in [installation.md](installation.md)). Check them before redistributing any image or
bundle that contains those tools.
