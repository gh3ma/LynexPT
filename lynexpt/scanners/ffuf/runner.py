from typing import Any

from lynexpt.scanners.base import BaseScanner, ScannerResult
from lynexpt.scanners.ffuf.parser import parse_ffuf_output


class FfufScanner(BaseScanner):
    name = "ffuf"
    binary_name = "ffuf"
    default_timeout = 300

    def build_command(self, target: str, **kwargs) -> list[str]:
        wordlist = kwargs.get("wordlist", "/usr/share/seclists/Discovery/Web-Content/common.txt")
        rate = str(kwargs.get("rate", 50))  # conservative default
        threads = str(kwargs.get("threads", 10))
        # Ensure target ends with FUZZ
        url = target if "FUZZ" in target else target.rstrip("/") + "/FUZZ"
        cmd = [
            self.binary_path,
            "-u",
            url,
            "-w",
            wordlist,
            "-of",
            "json",
            "-o",
            "/dev/stdout",
            "-rate",
            rate,
            "-t",
            threads,
            "-mc",
            "200,204,301,302,307,401,403",
            "-s",  # silent - no banner
        ]
        return cmd

    def parse(self, result: ScannerResult) -> list[dict[str, Any]]:
        return parse_ffuf_output(result.stdout)
