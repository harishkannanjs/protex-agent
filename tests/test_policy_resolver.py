"""Unit tests for privacy-policy URL resolution."""

import asyncio
from unittest.mock import AsyncMock, patch

from app.fetcher import FetchResult
from app.policy_resolver import resolve_policy_url


def policy_html():
    return (
        "<html><head><title>Privacy Policy</title></head><body>"
        "<main><h1>Privacy Policy</h1><p>"
        + ("We collect personal information and share it with partners. " * 20)
        + "</p></main></body></html>"
    )


def result(
    url,
    html="<html><body>Not found</body></html>",
    *,
    status=404,
    final_url=None,
):
    return FetchResult(
        html=html,
        method="httpx",
        status_code=status,
        final_url=final_url or url,
    )


def test_returns_input_when_it_is_already_a_policy_url():
    with patch("app.policy_resolver.fetch_document", new=AsyncMock()) as fetch:
        resolved = asyncio.run(
            resolve_policy_url("https://acme.com/legal/privacy")
        )

    assert resolved == "https://acme.com/legal/privacy"
    fetch.assert_not_called()


def test_known_path_is_resolved():
    async def fake_fetch(url):
        if url == "https://acme.com/privacy-policy":
            return result(url, policy_html(), status=200)
        return result(url)

    with patch(
        "app.policy_resolver.fetch_document", new=AsyncMock(side_effect=fake_fetch)
    ):
        resolved = asyncio.run(resolve_policy_url("https://acme.com/about"))

    assert resolved == "https://acme.com/privacy-policy"


def test_homepage_link_is_followed():
    homepage_html = (
        '<html><body><a href="/legal/privacy-policy">Privacy Policy</a>'
        "</body></html>"
    )

    async def fake_fetch(url):
        if url == "https://acme.com/":
            return result(url, homepage_html, status=200)
        if url == "https://acme.com/legal/privacy-policy":
            return result(url, policy_html(), status=200)
        return result(url)

    with patch(
        "app.policy_resolver.fetch_document", new=AsyncMock(side_effect=fake_fetch)
    ):
        resolved = asyncio.run(resolve_policy_url("https://acme.com/about"))

    assert resolved == "https://acme.com/legal/privacy-policy"


def test_returns_original_when_nothing_matches():
    async def fake_fetch(url):
        return result(url)

    with patch(
        "app.policy_resolver.fetch_document", new=AsyncMock(side_effect=fake_fetch)
    ):
        resolved = asyncio.run(resolve_policy_url("https://acme.com/about"))

    assert resolved == "https://acme.com/about"


def test_rejects_soft_redirect_to_homepage():
    homepage_html = "<html><body><a href='/about'>About</a></body></html>"

    async def fake_fetch(url):
        if url == "https://acme.com/privacy-policy":
            return result(
                url,
                policy_html(),
                status=200,
                final_url="https://acme.com/",
            )
        if url == "https://acme.com/":
            return result(url, homepage_html, status=200)
        return result(url)

    with patch(
        "app.policy_resolver.fetch_document", new=AsyncMock(side_effect=fake_fetch)
    ):
        resolved = asyncio.run(resolve_policy_url("https://acme.com/about"))

    assert resolved == "https://acme.com/about"


def test_ignores_privacy_settings_links():
    homepage_html = (
        '<html><body><a href="/privacy-settings">Privacy Settings</a>'
        "</body></html>"
    )

    async def fake_fetch(url):
        if url == "https://acme.com/":
            return result(url, homepage_html, status=200)
        return result(url)

    with patch(
        "app.policy_resolver.fetch_document", new=AsyncMock(side_effect=fake_fetch)
    ):
        resolved = asyncio.run(resolve_policy_url("https://acme.com/about"))

    assert resolved == "https://acme.com/about"


def test_rejects_short_soft_404_page():
    async def fake_fetch(url):
        if url == "https://acme.com/privacy-policy":
            return result(
                url,
                "<html><body>Privacy policy not found</body></html>",
                status=200,
            )
        return result(url)

    with patch(
        "app.policy_resolver.fetch_document", new=AsyncMock(side_effect=fake_fetch)
    ):
        resolved = asyncio.run(resolve_policy_url("https://acme.com/about"))

    assert resolved == "https://acme.com/about"
