from typing import Any

from lynexpt.scanners.base import BaseScanner, ScannerResult
from lynexpt.scanners.nuclei.parser import parse_nuclei_output


class NucleiScanner(BaseScanner):
    name = "nuclei"
    binary_name = "nuclei"
    default_timeout = 600

    def build_command(self, target: str, **kwargs) -> list[str]:
        severity = kwargs.get("severity", "low,medium,high,critical")
        rate_limit = str(kwargs.get("rate_limit", 150))
        cmd = [
            self.binary_path,
            "-u",
            target,
            "-jsonl",
            "-silent",
            "-severity",
            severity,
            "-rate-limit",
            rate_limit,
            "-no-color",
        ]
        templates = kwargs.get("templates")
        if templates:
            cmd.extend(["-t", templates])
        return cmd

    def parse(self, result: ScannerResult) -> list[dict[str, Any]]:
        return parse_nuclei_output(result.stdout)
