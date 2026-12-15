import json
from typing import Any


def parse_httpx_output(stdout: str) -> list[dict[str, Any]]:
    """Parse httpx JSON output."""
    findings = []
    for line in stdout.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
            finding = {
                "url": record.get("url", ""),
                "host": record.get("host", ""),
                "ip": record.get("ip", ""),
                "port": record.get("port", ""),
                "status_code": record.get("status-code") or record.get("status_code"),
                "title": record.get("title", ""),
                "web_server": record.get("webserver") or record.get("web-server", ""),
                "technologies": record.get("technologies") or record.get("tech", []),
                "content_length": record.get("content-length") or record.get("content_length"),
                "redirect_url": record.get("final-url") or record.get("redirect_location", ""),
                "tls": record.get("tls", {}),
                "scheme": record.get("scheme", ""),
            }
            findings.append(finding)
        except json.JSONDecodeError:
            continue
    return findings
