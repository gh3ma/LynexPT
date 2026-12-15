from lynexpt.normalization.normalizer import NormalizedFinding


def deduplicate_findings(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """Remove duplicate findings based on fingerprint. Keep first occurrence."""
    seen: set[str] = set()
    unique: list[NormalizedFinding] = []
    for finding in findings:
        if finding.fingerprint not in seen:
            seen.add(finding.fingerprint)
            unique.append(finding)
    return unique


def group_by_fingerprint(findings: list[NormalizedFinding]) -> dict[str, list[NormalizedFinding]]:
    """Group findings that share the same fingerprint (detected by multiple tools)."""
    groups: dict[str, list[NormalizedFinding]] = {}
    for finding in findings:
        groups.setdefault(finding.fingerprint, []).append(finding)
    return groups
