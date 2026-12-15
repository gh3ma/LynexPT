import json
from typing import Any


def parse_ffuf_output(stdout: str) -> list[dict[str, Any]]:
    """Parse ffuf JSON output."""
    if not stdout.strip():
        return []
    try:
        data = json.loads(stdout)
        results = data.get("results", [])
        findings = []
        for r in results:
            findings.append(
                {
                    "url": r.get("url", ""),
                    "input": r.get("input", {}).get("FUZZ", ""),
                    "position": r.get("position", 0),
                    "status_code": r.get("status", 0),
                    "length": r.get("length", 0),
                    "words": r.get("words", 0),
                    "lines": r.get("lines", 0),
                    "content_type": r.get("content-type", ""),
                    "redirect_location": r.get("redirectlocation", ""),
                    "duration": r.get("duration", 0),
                }
            )
        return findings
    except json.JSONDecodeError:
        return []
