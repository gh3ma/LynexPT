# FAQ

**Is LynexPT a scanner?**
No. It orchestrates established open-source tools, stores their output as verifiable evidence,
and turns it into a deduplicated findings database with reports. The optional agent stage
re-checks findings; it does not exploit them.

**Does it need an LLM?**
No. Everything except the opt-in agent validation stage works without any API key.

**Can I run it on a server for my team?**
Not safely today: there is no authentication. Run it locally, or reach a remote instance
through an SSH tunnel to its loopback port.

**Which operating systems are supported?**
macOS and Linux. Windows is untested.

**Does it send data anywhere?**
Only as described in [privacy.md](privacy.md): your tools contact the target during scans, the
optional `/docs` API reference loads Swagger UI from a CDN, and — only if you enable it — the
agent stage calls your LLM provider. The web UI itself makes no third-party requests.

**Why does the scan page show "observations" separately from findings?**
Open ports and detected technologies are inventory, not vulnerabilities. Keeping them separate
keeps finding counts meaningful.

**Why was a finding marked `false_positive` automatically?**
Only the agent stage changes status automatically, and only when you enabled it. Its reasoning
is stored as validation evidence on the finding.

**Can I import results from a scan I ran outside LynexPT?**
Importers exist for nmap XML, httpx/nuclei JSONL, subfinder and ffuf JSON, but there is no
import UI or CLI command yet. See [ROADMAP.md](../ROADMAP.md).

**What does the version number mean?**
0.x: the project is in active development and interfaces may change between minor versions.
