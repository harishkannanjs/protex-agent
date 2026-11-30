"""Unit tests for the two-tier fetch ladder."""

import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from app import fetcher
from app.fetcher import (
    MAX_BYTES,
    FetchResult,
    _looks_like_js_shell,
    _read_capped,
    close_fetch_clients,
    fetch_document,
)


def result(
    html="<html>ok</html>",
    *,
    method="httpx",
    status=200,
    url="https://acme.com/privacy",
    truncated=False,
):
    return FetchResult(
        html=html,
        method=method,
        status_code=status,
        final_url=url,
        truncated=truncated,
    )


def test_prefers_tier_one_when_healthy():
    primary = result()
    with patch(
        "app.fetcher._fetch_with_httpx", new=AsyncMock(return_value=primary)
    ), patch("app.fetcher._fetch_with_curl", new=AsyncMock()) as curl:
        fetched = asyncio.run(fetch_document("https://acme.com/privacy"))

    assert fetched is primary
    curl.assert_not_called()


@pytest.mark.parametrize("status", [403, 429])
def test_escalates_on_bot_challenge(status):
    primary = result("<html>blocked</html>", status=status)
    secondary = result("<html>policy</html>", method="curl_cffi")
    with patch(
        "app.fetcher._fetch_with_httpx", new=AsyncMock(return_value=primary)
    ), patch(
        "app.fetcher._fetch_with_curl", new=AsyncMock(return_value=secondary)
    ) as curl:
        fetched = asyncio.run(fetch_document("https://acme.com/privacy"))

    assert fetched is secondary
    assert fetched.method == "curl_cffi"
    curl.assert_awaited_once()


def test_does_not_escalate_on_js_shell():
    shell = (
        '<html><body><div id="__next"></div>'
        '<script src="/app.js"></script></body></html>'
    )
    primary = result(shell)
    secondary = result(
        "<html><body>" + ("policy text " * 100) + "</body></html>",
        method="curl_cffi",
    )
    with patch(
        "app.fetcher._fetch_with_httpx", new=AsyncMock(return_value=primary)
    ), patch(
        "app.fetcher._fetch_with_curl", new=AsyncMock(return_value=secondary)
    ) as curl:
        fetched = asyncio.run(fetch_document("https://acme.com/privacy"))

    assert fetched is primary
    curl.assert_not_called()


def test_escalates_when_tier_one_returns_an_empty_body():
    primary = result("")
    secondary = result("<html>policy</html>", method="curl_cffi")
    with patch(
        "app.fetcher._fetch_with_httpx", new=AsyncMock(return_value=primary)
    ), patch("app.fetcher._fetch_with_curl", new=AsyncMock(return_value=secondary)):
        fetched = asyncio.run(fetch_document("https://acme.com/privacy"))

    assert fetched is secondary


def test_does_not_escalate_on_404():
    primary = result("<html><body>Not found</body></html>", status=404)
    with patch(
        "app.fetcher._fetch_with_httpx", new=AsyncMock(return_value=primary)
    ), patch("app.fetcher._fetch_with_curl", new=AsyncMock()) as curl:
        fetched = asyncio.run(fetch_document("https://acme.com/missing"))

    assert fetched is primary
    curl.assert_not_called()


def test_keeps_primary_when_escalation_fails():
    primary = result("<html>blocked</html>", status=403)
    with patch(
        "app.fetcher._fetch_with_httpx", new=AsyncMock(return_value=primary)
    ), patch("app.fetcher._fetch_with_curl", new=AsyncMock(return_value=None)):
        fetched = asyncio.run(fetch_document("https://acme.com/privacy"))

    assert fetched is primary


def test_returns_none_when_both_tiers_fail():
    with patch(
        "app.fetcher._fetch_with_httpx", new=AsyncMock(return_value=None)
    ), patch("app.fetcher._fetch_with_curl", new=AsyncMock(return_value=None)):
        fetched = asyncio.run(fetch_document("https://acme.com/privacy"))

    assert fetched is None


def test_read_capped_stops_one_byte_past_the_limit():
    async def chunks():
        yield b"x" * (MAX_BYTES + 5)
        yield b"y"

    body, truncated = asyncio.run(_read_capped(chunks()))

    assert len(body) == MAX_BYTES + 1
    assert truncated is True


def test_read_capped_keeps_small_bodies():
    async def chunks():
        yield b"abc"

    assert asyncio.run(_read_capped(chunks())) == (b"abc", False)


def test_looks_like_js_shell_detects_noscript_requirement():
    html = (
        "<html><body><noscript>Please enable JavaScript to continue."
        "</noscript></body></html>"
    )
    assert _looks_like_js_shell(html) is True


def test_looks_like_js_shell_detects_spa_root():
    html = (
        '<html><body><div id="app"></div>'
        '<script src="/bundle.js"></script></body></html>'
    )
    assert _looks_like_js_shell(html) is True


def test_looks_like_js_shell_ignores_policy_pages():
    html = (
        "<html><body><h1>Privacy Policy</h1><p>"
        + ("We collect only what is necessary. " * 100)
        + '</p><script src="/app.js"></script></body></html>'
    )
    assert _looks_like_js_shell(html) is False


def test_httpx_client_is_reused_within_a_loop():
    async def scenario():
        first = fetcher._httpx_client()
        second = fetcher._httpx_client()
        assert first is second
        await close_fetch_clients()
        assert first.is_closed is True

    asyncio.run(scenario())
