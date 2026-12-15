import json
from typing import Any


def parse_subfinder_output(stdout: str) -> list[dict[str, Any]]:
    """Parse subfinder -json output into structured dicts."""
    findings = []
    for line in stdout.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
            # subfinder JSON fields: host, input, source
            findings.append(
                {
                    "hostname": record.get("host") or record.get("subdomain", ""),
                    "source": record.get("source", "subfinder"),
                    "input": record.get("input", ""),
                }
            )
        except json.JSONDecodeError:
            # Fallback: plain line = just hostname
            if line and "." in line:
                findings.append({"hostname": line, "source": "subfinder", "input": ""})
    return findings
