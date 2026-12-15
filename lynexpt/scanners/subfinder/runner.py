from typing import Any

from lynexpt.scanners.base import BaseScanner, ScannerResult
from lynexpt.scanners.subfinder.parser import parse_subfinder_output


class SubfinderScanner(BaseScanner):
    name = "subfinder"
    binary_name = "subfinder"
    default_timeout = 120

    def build_command(self, target: str, **kwargs) -> list[str]:
        cmd = [self.binary_path, "-d", target, "-silent", "-json"]
        if kwargs.get("all_sources"):
            cmd.append("-all")
        return cmd

    def parse(self, result: ScannerResult) -> list[dict[str, Any]]:
        return parse_subfinder_output(result.stdout)
