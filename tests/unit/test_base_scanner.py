from typing import Any

import pytest

from lynexpt.scanners.base import BaseScanner, ScannerResult


class MockScanner(BaseScanner):
    name = "mock"
    binary_name = "echo"  # always available

    def build_command(self, target: str, **kwargs) -> list[str]:
        return ["echo", f"scanning {target}"]

    def parse(self, result: ScannerResult) -> list[dict[str, Any]]:
        return [{"raw": result.stdout.strip()}]


class MissingScanner(BaseScanner):
    name = "missing_tool"
    binary_name = "this_tool_does_not_exist_abc123"

    def build_command(self, target: str, **kwargs) -> list[str]:
        return [self.binary_path, target]

    def parse(self, result: ScannerResult) -> list[dict[str, Any]]:
        return []


def test_is_installed_true():
    scanner = MockScanner()
    assert scanner.is_installed() is True


def test_is_installed_false():
    scanner = MissingScanner()
    assert scanner.is_installed() is False


@pytest.mark.asyncio
async def test_run_success():
    scanner = MockScanner()
    result = await scanner.run("example.com")
    assert result.exit_code == 0
    assert "scanning example.com" in result.stdout
    assert len(result.raw_findings) == 1


@pytest.mark.asyncio
async def test_run_missing_tool():
    scanner = MissingScanner()
    result = await scanner.run("example.com")
    assert result.exit_code == -1
    assert result.error is not None
    assert "not installed" in result.error


@pytest.mark.asyncio
async def test_health_check_installed():
    scanner = MockScanner()
    status = await scanner.health_check()
    assert status["installed"] is True


@pytest.mark.asyncio
async def test_health_check_missing():
    scanner = MissingScanner()
    status = await scanner.health_check()
    assert status["installed"] is False
