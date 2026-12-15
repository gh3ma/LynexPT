from typing import Any

from lynexpt.scanners.base import BaseScanner, ScannerResult
from lynexpt.scanners.httpx.parser import parse_httpx_output


class HttpxScanner(BaseScanner):
    name = "httpx"
    binary_name = "httpx"
    default_timeout = 120

    def build_command(self, target: str, **kwargs) -> list[str]:
        return [
            self.binary_path,
            "-u",
            target,
            "-json",
            "-silent",
            "-title",
            "-status-code",
            "-tech-detect",
            "-web-server",
            "-content-length",
            "-follow-redirects",
            "-tls-grab",
            "-ip",
        ]

    def parse(self, result: ScannerResult) -> list[dict[str, Any]]:
        return parse_httpx_output(result.stdout)

    async def run(self, target: str, **kwargs) -> ScannerResult:
        # Resolution stays in the existing resolver layer; the execution manager
        # receives an already-verified absolute path.
        from lynexpt.core.binary_resolver import resolve_pd_httpx

        resolved = await resolve_pd_httpx(self.binary_path)
        if not resolved:
            return ScannerResult(
                tool=self.name,
                command=[],
                exit_code=-1,
                stdout="",
                stderr="",
                execution_time=0.0,
                error=(
                    "ProjectDiscovery httpx not found. "
                    "Install: go install github.com/projectdiscovery/httpx/cmd/httpx@latest "
                    "or set HTTPX_PATH in .env"
                ),
            )
        self.binary_path = resolved
        return await super().run(target, **kwargs)
