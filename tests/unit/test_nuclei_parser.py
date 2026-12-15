from pathlib import Path

FIXTURES = Path(__file__).parent.parent / "fixtures"


def test_nuclei_parser():
    from lynexpt.scanners.nuclei.parser import parse_nuclei_output

    content = (FIXTURES / "nuclei_output.jsonl").read_text()
    results = parse_nuclei_output(content)
    assert len(results) == 2
    # First finding: Log4Shell
    log4j = results[0]
    assert log4j["template_id"] == "cve-2021-44228"
    assert log4j["cve"] == "CVE-2021-44228"
    assert log4j["cwe"] == "CWE-502"
    assert log4j["severity"] == "critical"
    assert log4j["matcher_name"] == "log4j-fuzz-string"
    assert "POST" in log4j["request"]


def test_nuclei_parser_empty():
    from lynexpt.scanners.nuclei.parser import parse_nuclei_output

    assert parse_nuclei_output("") == []


def test_nuclei_parser_invalid_line():
    from lynexpt.scanners.nuclei.parser import parse_nuclei_output

    results = parse_nuclei_output(
        'not json\n{"template-id":"test","info":{"name":"T","severity":"low"},"host":"h"}'
    )
    assert len(results) == 1


def test_ffuf_parser():
    from lynexpt.scanners.ffuf.parser import parse_ffuf_output

    content = (FIXTURES / "ffuf_output.json").read_text()
    results = parse_ffuf_output(content)
    assert len(results) == 2
    assert results[0]["url"] == "https://example.com/admin"
    assert results[0]["status_code"] == 200
    assert results[0]["input"] == "admin"
    assert results[1]["redirect_location"] == "https://example.com/auth/login"


def test_ffuf_parser_empty():
    from lynexpt.scanners.ffuf.parser import parse_ffuf_output

    assert parse_ffuf_output("") == []
