from lynexpt.core.scope import ScopeEngine


def test_domain_in_scope():
    engine = ScopeEngine(["example.com"], [], [])
    result = engine.check("sub.example.com")
    assert result.in_scope
    assert "example.com" in result.reason


def test_domain_out_of_scope():
    engine = ScopeEngine(["example.com"], [], [])
    result = engine.check("evil.com")
    assert not result.in_scope


def test_ip_in_cidr():
    engine = ScopeEngine([], ["192.168.1.0/24"], [])
    result = engine.check("192.168.1.50")
    assert result.in_scope


def test_ip_out_of_cidr():
    engine = ScopeEngine([], ["192.168.1.0/24"], [])
    result = engine.check("10.0.0.1")
    assert not result.in_scope


def test_excluded_host():
    engine = ScopeEngine(["example.com"], [], ["excluded.example.com"])
    result = engine.check("excluded.example.com")
    assert not result.in_scope


def test_exact_domain_match():
    engine = ScopeEngine(["example.com"], [], [])
    result = engine.check("example.com")
    assert result.in_scope


# Regression: URL target exact-hostname scope
def test_exact_host_in_scope():
    engine = ScopeEngine(["crm-demo.example.net"], [], [])
    assert engine.check("crm-demo.example.net").in_scope


def test_sibling_host_not_in_scope():
    engine = ScopeEngine(["crm-demo.example.net"], [], [])
    assert not engine.check("another.example.net").in_scope


def test_parent_domain_not_in_scope():
    engine = ScopeEngine(["crm-demo.example.net"], [], [])
    assert not engine.check("example.net").in_scope


def test_subdomain_of_exact_host_is_in_scope():
    # Subdomains of an allowed domain are also in scope (standard pentest behavior)
    engine = ScopeEngine(["crm-demo.example.net"], [], [])
    assert engine.check("api.crm-demo.example.net").in_scope
