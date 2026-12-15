import pytest

from lynexpt.core.security import is_valid_target, redact_sensitive_headers, sanitize_command_arg


def test_valid_domain():
    assert is_valid_target("example.com")
    assert is_valid_target("sub.example.com")


def test_valid_ip():
    assert is_valid_target("192.168.1.1")
    assert is_valid_target("10.0.0.1")


def test_valid_url_stripped():
    assert is_valid_target("https://example.com")
    assert is_valid_target("http://example.com")


def test_invalid_target():
    assert not is_valid_target("not a target!!")
    assert not is_valid_target("")


def test_sanitize_safe():
    assert sanitize_command_arg("example.com") == "example.com"
    assert sanitize_command_arg("-sV") == "-sV"


def test_sanitize_unsafe():
    with pytest.raises(ValueError):
        sanitize_command_arg("example.com; rm -rf /")
    with pytest.raises(ValueError):
        sanitize_command_arg("$(evil)")


def test_redact_headers():
    headers = {
        "Authorization": "Bearer secret",
        "Cookie": "session=abc",
        "Content-Type": "application/json",
        "X-API-Key": "mykey",
    }
    redacted = redact_sensitive_headers(headers)
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["Cookie"] == "[REDACTED]"
    assert redacted["Content-Type"] == "application/json"
    assert redacted["X-API-Key"] == "[REDACTED]"
