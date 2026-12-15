from dataclasses import dataclass, field
from typing import Any

from lynexpt.correlation.deduplicator import group_by_fingerprint
from lynexpt.models.finding import Confidence
from lynexpt.normalization.normalizer import NormalizedFinding


@dataclass
class CorrelatedFinding:
    primary: NormalizedFinding
    duplicates: list[NormalizedFinding] = field(default_factory=list)
    detected_by: list[str] = field(default_factory=list)

    @property
    def all_evidence(self) -> list[dict[str, Any]]:
        evs = list(self.primary.evidence)
        for dup in self.duplicates:
            evs.extend(dup.evidence)
        return evs

    @property
    def confidence(self) -> Confidence:
        """More tools = higher confidence."""
        count = len(self.detected_by)
        if count >= 3:
            return Confidence.CONFIRMED
        if count == 2:
            return Confidence.HIGH
        return self.primary.confidence


class Correlator:
    def correlate(self, findings: list[NormalizedFinding]) -> list[CorrelatedFinding]:
        groups = group_by_fingerprint(findings)
        correlated = []
        for fingerprint, group in groups.items():
            primary = group[0]
            duplicates = group[1:]
            detected_by = list({f.tool for f in group})
            correlated.append(
                CorrelatedFinding(
                    primary=primary,
                    duplicates=duplicates,
                    detected_by=detected_by,
                )
            )
        return correlated
