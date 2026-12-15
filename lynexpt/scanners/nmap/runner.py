import tempfile
from pathlib import Path
from typing import Any

from lynexpt.execution.manager import get_execution_manager
from lynexpt.execution.models import OutputMode
from lynexpt.scanners.base import BaseScanner, ScannerResult
from lynexpt.scanners.nmap.parser import parse_nmap_xml


class NmapScanner(BaseScanner):
    name = "nmap"
    binary_name = "nmap"
    default_timeout = 300

    def build_command(self, target: str, **kwargs) -> list[str]:
        output_file = kwargs.get("output_file", "")
        port_profile = kwargs.get("port_profile", "top100")
        service_detection = kwargs.get("service_detection", True)
        version_light = kwargs.get("version_light", False)
        host_timeout = kwargs.get("host_timeout")

        port_args: list[str] = []
        if port_profile == "common":
            port_args = ["--top-ports", "20"]
        elif port_profile == "top100":
            port_args = ["--top-ports", "100"]
        elif port_profile == "top1000":
            port_args = ["--top-ports", "1000"]

        cmd = [self.binary_path]

        # Explicit TCP connect scan. Without this flag nmap picks -sT when
        # unprivileged and -sS when run as root; being explicit keeps behaviour
        # identical either way and never attempts raw sockets.
        cmd.append("-sT")

        if service_detection:
            cmd.append("-sV")
            # Probe intensity 2 instead of the default 7. Full-intensity probing
            # across many apparently-open ports is what exhausted the Balanced
            # budget against a host that accepted every connection.
            if version_light:
                cmd.append("--version-light")

        cmd += ["--open", "-T4"]
        cmd += port_args

        # Let nmap give up on the host and write the results it already has,
        # rather than being killed by the execution manager and losing them all.
        if host_timeout:
            cmd += ["--host-timeout", f"{int(host_timeout)}s"]

        cmd += ["-oX", output_file, target]
        return cmd

    async def run(
        self,
        target: str,
        *,
        scan_id: int | None = None,
        stage_name: str | None = None,
        event_callback=None,
        output_mode: OutputMode = OutputMode.CAPTURE,
        **kwargs,
    ) -> ScannerResult:
        """
        Nmap writes XML to a file rather than stdout, so this adapter manages a
        temp file and substitutes its contents as `stdout` for the parser.
        Subprocess lifecycle is still owned by ToolExecutionManager.
        """
        if not self.is_installed():
            return ScannerResult(
                tool=self.name,
                command=[],
                exit_code=-1,
                stdout="",
                stderr="",
                execution_time=0.0,
                error=f"Tool {self.name!r} is not installed",
            )

        with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as f:
            xml_path = Path(f.name)

        try:
            request = self.build_request(
                target,
                scan_id=scan_id,
                stage_name=stage_name,
                output_mode=output_mode,
                output_file=str(xml_path),
                **kwargs,
            )
            exec_result = await get_execution_manager().execute(request, event_callback)
            result = ScannerResult.from_execution(self.name, exec_result)

            # The XML file holds the findings; nmap's stdout is progress chatter.
            if xml_path.exists():
                result.stdout = xml_path.read_text(encoding="utf-8", errors="replace")

            if not result.cancelled and not result.timed_out:
                result.raw_findings = self.parse(result)
            return result

        finally:
            xml_path.unlink(missing_ok=True)

    def parse(self, result: ScannerResult) -> list[dict[str, Any]]:
        return parse_nmap_xml(result.stdout)
