"""BaseImporter contract for all scanner-specific importers."""

from abc import ABC, abstractmethod

from lynexpt.importers.result import ImportResult
from lynexpt.scanners.base import ScannerResult


class BaseImporter(ABC):
    """
    Converts raw scanner output (ScannerResult) into a typed ImportResult.

    Contract:
    - MUST NOT execute external subprocesses
    - MUST NOT enforce authorization or scope policy
    - MUST NOT directly manage database sessions
    - MAY parse and normalize scanner output
    - MAY classify domain objects (Asset, Service, Endpoint, Observation, Finding)
    - MAY prepare evidence metadata
    - MAY produce RawArtifactRecord for artifact retention
    """

    tool: str

    @abstractmethod
    def build_import_result(
        self,
        scanner_result: ScannerResult,
        target: str = "",
    ) -> ImportResult:
        """
        Parse a ScannerResult and return a fully typed ImportResult.

        Zero findings/results is not an error — return an empty ImportResult
        with appropriate metadata. Use `warnings` for unexpected records and
        `errors` for fatal parse failures.
        """
        ...
