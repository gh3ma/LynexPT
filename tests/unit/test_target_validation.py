import pytest
from pydantic import ValidationError

from lynexpt.core.security import is_valid_target
from lynexpt.models.target import TargetType
from lynexpt.schemas.target import TargetAuthorize, TargetCreate


def test_valid_target_create():
    t = TargetCreate(name="Test", target="example.com", target_type=TargetType.DOMAIN)
    assert t.target == "example.com"


def test_invalid_target_create():
    with pytest.raises(ValidationError):
        TargetCreate(name="Bad", target="not!valid@target", target_type=TargetType.DOMAIN)


def test_authorization_requires_ack():
    auth = TargetAuthorize(
        authorized=True, acknowledgement="I confirm I am authorized to test this target"
    )
    assert auth.authorized


def test_authorization_bad_ack():
    with pytest.raises(ValidationError):
        TargetAuthorize(authorized=True, acknowledgement="yes")


# Regression: URL-type targets must be accepted (previously caused 422 when
# json-enc extension was missing from base.html — the API itself was always valid)
def test_url_target_create_https():
    t = TargetCreate(
        name="my crm",
        target="https://crm-demo.example.net/",
        target_type="url",
        description="Example web application used as a test fixture.",
    )
    assert t.target == "https://crm-demo.example.net/"
    assert t.target_type == TargetType.URL


def test_url_target_create_http():
    t = TargetCreate(name="Lab App", target="http://192.168.1.10/", target_type=TargetType.URL)
    assert t.target_type == TargetType.URL


def test_url_target_create_no_trailing_slash():
    t = TargetCreate(name="API", target="https://api.example.com", target_type=TargetType.URL)
    assert t.target_type == TargetType.URL


def test_is_valid_target_accepts_https_url():
    assert is_valid_target("https://crm-demo.example.net/") is True


def test_is_valid_target_accepts_http_url():
    assert is_valid_target("http://app.internal.example.com/login") is True


def test_is_valid_target_rejects_shell_metacharacters():
    assert is_valid_target("example.com; rm -rf /") is False
