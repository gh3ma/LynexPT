from pathlib import Path

FIXTURES = Path(__file__).parent.parent / "fixtures"


def test_subfinder_parser():
    from lynexpt.scanners.subfinder.parser import parse_subfinder_output

    content = (FIXTURES / "subfinder_output.json").read_text()
    results = parse_subfinder_output(content)
    assert len(results) == 3
    hostnames = [r["hostname"] for r in results]
    assert "sub1.example.com" in hostnames
    assert "mail.example.com" in hostnames
    sources = [r["source"] for r in results]
    assert "subfinder" in sources
    assert "crtsh" in sources


def test_subfinder_parser_empty():
    from lynexpt.scanners.subfinder.parser import parse_subfinder_output

    results = parse_subfinder_output("")
    assert results == []


def test_subfinder_parser_plain_lines():
    from lynexpt.scanners.subfinder.parser import parse_subfinder_output

    content = "api.example.com\ndev.example.com\n"
    results = parse_subfinder_output(content)
    assert len(results) == 2
    assert results[0]["hostname"] == "api.example.com"


def test_httpx_parser():
    from lynexpt.scanners.httpx.parser import parse_httpx_output

    content = (FIXTURES / "httpx_output.json").read_text()
    results = parse_httpx_output(content)
    assert len(results) == 2
    urls = [r["url"] for r in results]
    assert "https://sub1.example.com" in urls
    # Check field parsing
    r0 = results[0]
    assert r0["status_code"] == 200
    assert r0["title"] == "Example Domain"
    assert r0["web_server"] == "nginx"
    assert "Bootstrap" in r0["technologies"]


def test_httpx_parser_empty():
    from lynexpt.scanners.httpx.parser import parse_httpx_output

    results = parse_httpx_output("")
    assert results == []


def test_nmap_parser():
    from lynexpt.scanners.nmap.parser import parse_nmap_xml

    content = (FIXTURES / "nmap_output.xml").read_text()
    results = parse_nmap_xml(content)
    assert len(results) == 3
    ports = [r["port"] for r in results]
    assert 80 in ports
    assert 443 in ports
    assert 22 in ports
    # Check service fields
    ssh = next(r for r in results if r["port"] == 22)
    assert ssh["service_name"] == "ssh"
    assert ssh["product"] == "OpenSSH"
    assert ssh["state"] == "open"
    assert ssh["ip"] == "93.184.216.34"
    assert ssh["hostname"] == "example.com"


def test_nmap_parser_empty():
    from lynexpt.scanners.nmap.parser import parse_nmap_xml

    results = parse_nmap_xml("")
    assert results == []


def test_nmap_parser_invalid_xml():
    from lynexpt.scanners.nmap.parser import parse_nmap_xml

    results = parse_nmap_xml("not xml at all")
    assert results == []
