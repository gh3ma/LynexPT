import json
from typing import Any


def parse_nuclei_output(stdout: str) -> list[dict[str, Any]]:
    """Parse nuclei -jsonl output into structured finding dicts."""
    findings = []
    for line in stdout.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
            info = record.get("info", {})
            classification = info.get("classification", {})

            finding = {
                "template_id": record.get("template-id", ""),
                "template_path": record.get("template", ""),
                "name": info.get("name", record.get("template-id", "")),
                "description": info.get("description", ""),
                "severity": info.get("severity", "info").lower(),
                "tags": info.get("tags", []),
                "reference": info.get("reference", []),
                "cve": _extract_cve(classification),
                "cwe": _extract_cwe(classification),
                "host": record.get("host", ""),
                "matched_at": record.get("matched-at", ""),
                "url": record.get("url", record.get("matched-at", "")),
                "ip": record.get("ip", ""),
                "timestamp": record.get("timestamp", ""),
                "matcher_name": record.get("matcher-name", ""),
                "extracted_results": record.get("extracted-results", []),
                "request": record.get("request", ""),
                "response": record.get("response", ""),
                "curl_command": record.get("curl-command", ""),
            }
            findings.append(finding)
        except json.JSONDecodeError:
            continue
    return findings


def _extract_cve(classification: dict) -> str | None:
    cve_ids = classification.get("cve-id", [])
    if isinstance(cve_ids, list) and cve_ids:
        return cve_ids[0]
    if isinstance(cve_ids, str):
        return cve_ids or None
    return None


def _extract_cwe(classification: dict) -> str | None:
    cwe_ids = classification.get("cwe-id", [])
    if isinstance(cwe_ids, list) and cwe_ids:
        return cwe_ids[0]
    if isinstance(cwe_ids, str):
        return cwe_ids or None
    return None
