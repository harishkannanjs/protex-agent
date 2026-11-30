"""SSRF regression tests for the shared egress guard."""

import pytest

from app.fetcher import _next_redirect
from app.net_guard import BlockedTargetError, is_url_allowed


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/privacy",
        "http://192.168.1.1/privacy",
        "http://[::1]/privacy",
        "http://metadata.google.internal/privacy",
    ],
)
def test_private_and_metadata_targets_are_blocked_by_default(monkeypatch, url):
    monkeypatch.delenv("PROTEX_ALLOW_PRIVATE", raising=False)
    assert is_url_allowed(url) is False


def test_localhost_is_allowed_for_the_trap_pack_demo(monkeypatch):
    monkeypatch.setenv("PROTEX_ALLOW_PRIVATE", "1")
    assert is_url_allowed("http://127.0.0.1:8000/privacy") is True
    assert is_url_allowed("http://localhost:8000/privacy") is True


def test_metadata_stays_blocked_even_in_demo_mode(monkeypatch):
    monkeypatch.setenv("PROTEX_ALLOW_PRIVATE", "1")
    assert is_url_allowed("http://169.254.169.254/latest/meta-data/") is False


def test_bare_public_ip_is_rejected(monkeypatch):
    monkeypatch.delenv("PROTEX_ALLOW_PRIVATE", raising=False)
    assert is_url_allowed("http://8.8.8.8/") is False


def test_https_to_http_redirect_is_rejected():
    with pytest.raises(BlockedTargetError):
        _next_redirect("https://acme.com/privacy", "http://acme.com/privacy")
