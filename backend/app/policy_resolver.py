"""Resolve the privacy-policy URL for a site before analysis.

Resolution is deliberately conservative: a candidate only wins when it returns
a 2xx document whose main text actually reads like a privacy policy. When every
probe fails, an empty URL is returned; ordinary pages are not policy evidence.

Candidate probes are raced with ``asyncio.wait(FIRST_COMPLETED)``. The first
usable policy wins and every slower probe is cancelled, so one slow host cannot
serialize resolution behind a 12-25 second timeout. Every candidate is also
filtered through the shared egress guard before a request is scheduled.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any, Awaitable, Callable
from urllib.parse import ParseResult, urldefrag, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup

from .extractor import extract_main_text
from .fetcher import (
    CanaryDetectedError as PolicyCanaryDetected,
    FetchResult,
    fetch_document,
    run_parsing,
)
from .net_guard import is_url_allowed
from .platform_finder import extract_platform_info, generate_policy_candidates
from .sanitizer import check_canary, sanitize_html

logger = logging.getLogger("protex.policy")

# Candidates match the fetch ladder's concurrency budget, covering both
# domain and subdomain for /policy and standard privacy endpoints.
_KNOWN_PATHS = (
    "/policy",
    "/policies",
    "/policies/privacy",
    "/privacy-policy",
    "/legal/privacy",
    "/privacy",
    "/privacy-notice",
    "/terms/privacy",
    "/data-privacy",
)

# Links that contain a policy word but are not the policy itself.
_EXCLUDED_HINTS = (
    "settings",
    "preferences",
    "consent",
    "choices",
    "do-not-sell",
    "opt-out",
    "manage",
)

# Policy wording across the languages a global scanner commonly encounters.
# Matching is substring-based because URLs and labels are short.
_POLICY_HINTS = (
    "privacy",
    "policy",
    "policies",
    "datenschutz",
    "confidentialit",
    "privacidad",
    "privacybeleid",
    "personvern",
    "隱私",
    "隐私",
    "プライバシー",
    "개인정보",
)

_POLICY_MARKERS = (
    "privacy policy",
    "privacy notice",
    "policy",
    "policies",
    "datenschutzerklärung",
    "politique de confidentialité",
    "política de privacidad",
    "privacybeleid",
    "personal data",
    "personal information",
    "personenbezogene daten",
    "données personnelles",
    "datos personales",
    "persoonsgegevens",
    "we collect",
    "information we",
)

_TOS_HINTS = (
    "terms of service",
    "terms and conditions",
    "acceptable use",
    "refund policy",
)

_TITLE_PATTERN = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

_MIN_POLICY_TEXT = 250
_MAX_LINK_CANDIDATES = 3

# A scan must not hang on a site with many slow policy paths. The budget covers
# the known-path wave, the homepage fetch, and the discovered-link wave.
_RESOLVER_BUDGET = 25.0
_Parsing = Callable[..., Awaitable[Any]]


async def _default_parsing(factory, *, security: bool = False):
    """Standalone resolver parsing; scan-owned callers add phase checks."""
    return await run_parsing(factory)


async def resolve_policy_url(
    url: str,
    *,
    fetch: Callable[[str], Awaitable[FetchResult | None]] | None = None,
    on_limit: Callable[[str], None] | None = None,
    parse: _Parsing | None = None,
    homepage_html: str | None = None,
    fallback_to_input: bool = True,
) -> str:
    """Return a retrieved policy URL, or empty/input URL when none is located.

    A coordinator can inject a scan-owned loader to reuse fetched documents and
    enforce cancellation/kill checks before each new retrieval.
    """
    if not is_url_allowed(url):
        return url if fallback_to_input else ""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return url if fallback_to_input else ""
    loader = fetch or fetch_document
    parser = parse or _default_parsing

    try:
        async with asyncio.timeout(_RESOLVER_BUDGET):
            if _is_policy_url(parsed):
                return url
            resolved = await _resolve(
                url,
                parsed,
                loader,
                parser,
                homepage_html=homepage_html,
            )
            if resolved:
                return resolved
            return url if fallback_to_input else ""
    except TimeoutError:
        logger.info("Policy resolution reached its time limit")
        if on_limit is not None:
            on_limit("Policy discovery reached the 25-second resolver limit.")
        return url if fallback_to_input else ""


async def _resolve(
    url: str,
    parsed: ParseResult,
    fetch: Callable[[str], Awaitable[FetchResult | None]],
    parse: _Parsing,
    homepage_html: str | None = None,
) -> str:
    platform_info = extract_platform_info(url, html=homepage_html)
    candidates: list[str] = []

    # 1. Inspect links on current page if provided
    if homepage_html:
        try:
            page_links = (await parse(
                lambda: asyncio.to_thread(_privacy_links, homepage_html, url)
            ))[:_MAX_LINK_CANDIDATES]
            candidates.extend(page_links)
        except Exception as err:
            logger.debug("Failed extracting links from current page: %s", err)

    # 2. Add candidates checking both subdomain and apex domain for /policy and legal paths
    domain_subdomain_candidates = generate_policy_candidates(url, paths=_KNOWN_PATHS)
    candidates.extend(domain_subdomain_candidates)

    resolved = await _first_usable(candidates, fetch=fetch, parse=parse)
    if resolved:
        return resolved

    # 3. If no candidate resolved, fetch the apex origin (or host origin) homepage and parse its links
    scheme = parsed.scheme if parsed.scheme in ("http", "https") else "https"
    apex_origin = f"{scheme}://{platform_info.apex_domain}" if platform_info.apex_domain else urlunparse((parsed.scheme, parsed.netloc, "/", "", "", ""))
    homepage = await fetch(apex_origin)
    if homepage is not None and await parse(lambda: asyncio.to_thread(check_canary, homepage.html), security=True):
        raise PolicyCanaryDetected(homepage)
    if homepage is None or not homepage.ok:
        # Also try subdomain origin if different and apex failed
        host_origin = urlunparse((parsed.scheme, parsed.netloc, "/", "", "", ""))
        if host_origin != apex_origin:
            homepage = await fetch(host_origin)
            if homepage is not None and await parse(lambda: asyncio.to_thread(check_canary, homepage.html), security=True):
                raise PolicyCanaryDetected(homepage)

    if homepage is not None and homepage.ok:
        base_url = homepage.final_url or apex_origin
        links = (await parse(
            lambda: asyncio.to_thread(_privacy_links, homepage.html, base_url)
        ))[:_MAX_LINK_CANDIDATES]
        resolved = await _first_usable(links, fetch=fetch, parse=parse)
        if resolved:
            return resolved

    return ""


def _has_policy_hint(text: str) -> bool:
    lowered = (text or "").lower()
    return any(hint in lowered for hint in _POLICY_HINTS)


def _is_policy_url(parsed: ParseResult) -> bool:
    """True when the requested URL already points at a policy document."""
    path = parsed.path.lower()
    if any(hint in path for hint in _EXCLUDED_HINTS):
        return False
    if _has_policy_hint(path):
        return True
    host = (parsed.hostname or "").lower()
    return host.startswith(("privacy.", "policy."))


async def _first_usable(
    candidates: list[str],
    *,
    fetch: Callable[[str], Awaitable[FetchResult | None]] | None = None,
    parse: _Parsing | None = None,
) -> str:
    """Race candidates and return the first usable policy URL.

    ``asyncio.gather`` waits for the slowest probe even after a valid policy
    has been found. This implementation waits only for the first completion,
    returns immediately on a winner, and cancels every pending probe so its
    socket and semaphore slot are released.
    """
    unique = [
        candidate
        for candidate in dict.fromkeys(candidates)
        if candidate and is_url_allowed(candidate)
    ]
    if not unique:
        return ""
    parser = parse or _default_parsing

    async def probe(candidate: str) -> FetchResult | None:
        result = await (fetch or fetch_document)(candidate)
        if result is None:
            return None
        if await parser(lambda: asyncio.to_thread(check_canary, result.html), security=True):
            # Do not discard a tripwire and subsequently refetch a clean body.
            raise PolicyCanaryDetected(result)
        usable = await parser(
            lambda: asyncio.to_thread(_is_usable_policy, result, candidate)
        )
        return result if usable else None

    tasks: dict[asyncio.Task, str] = {
        asyncio.create_task(probe(candidate)): candidate
        for candidate in unique
    }
    pending: set[asyncio.Task] = set(tasks)

    try:
        while pending:
            done, pending = await asyncio.wait(
                pending, return_when=asyncio.FIRST_COMPLETED
            )
            # Tripwires take precedence over a simultaneous ordinary winner.
            for task in done:
                if not task.cancelled():
                    error = task.exception()
                    if isinstance(error, PolicyCanaryDetected):
                        raise error
            for task in tasks:
                if task not in done:
                    continue
                candidate = tasks[task]
                try:
                    result = task.result()
                except asyncio.CancelledError:
                    continue
                except Exception:
                    # A blocked or failed candidate must not abort the race.
                    continue

                if result is not None:
                    # The requested URL identifies the exact validated body.
                    # Several requests can redirect to the same final URL yet
                    # yield different documents; do not collapse that identity.
                    return candidate
    finally:
        for task in pending:
            task.cancel()
        # Consume all outcomes, including exceptions from simultaneously
        # completed tasks that were not visited after finding the winner.
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
        for outcome in outcomes:
            if isinstance(outcome, PolicyCanaryDetected):
                raise outcome

    return ""


def _is_usable_policy(result: FetchResult, candidate: str) -> bool:
    """Reject error pages, soft 404s, ToS pages, and homepage redirects."""
    if not result.ok or result.truncated:
        return False

    candidate_path = urlparse(candidate).path.rstrip("/") or "/"
    final_path = urlparse(result.final_url).path.rstrip("/") or "/"
    # A soft redirect back to the homepage is not a policy page, even when the
    # homepage mentions "privacy" in its navigation.
    if final_path == "/" and candidate_path != "/":
        return False

    if not _has_policy_hint(result.html):
        return False

    # A ToS page that merely links to a privacy policy in its footer is a
    # common false positive. Reject when the page title is exclusively legal
    # terms; real policies almost always carry a policy word in the title.
    title_match = _TITLE_PATTERN.search(result.html)
    if title_match is not None:
        title = re.sub(r"\s+", " ", title_match.group(1)).strip().lower()
        if any(hint in title for hint in _TOS_HINTS) and not _has_policy_hint(
            title
        ):
            return False

    text = extract_main_text(sanitize_html(result.html))
    if len(text) < _MIN_POLICY_TEXT:
        return False

    lowered = text.lower()
    if not _has_policy_hint(lowered):
        return False
    return any(marker in lowered for marker in _POLICY_MARKERS)


def _privacy_links(html_text: str, base_url: str) -> list[str]:
    """Return candidate policy links from a homepage, best match first."""
    soup = BeautifulSoup(html_text or "", "html.parser")

    base_tag = soup.find("base", href=True)
    if base_tag is not None:
        base_url = urljoin(base_url, str(base_tag["href"]))

    base_host = (urlparse(base_url).hostname or "").lower()
    ranked: list[tuple[int, int, str]] = []
    seen: set[str] = set()

    for index, anchor in enumerate(soup.find_all("a", href=True)):
        href = str(anchor.get("href") or "").strip()
        if not href or href.startswith(
            ("#", "mailto:", "tel:", "javascript:", "data:")
        ):
            continue

        label = anchor.get_text(" ", strip=True).lower()
        href_lower = href.lower()
        if not _has_policy_hint(href_lower) and not _has_policy_hint(label):
            continue
        if any(hint in href_lower or hint in label for hint in _EXCLUDED_HINTS):
            continue

        absolute = urldefrag(urljoin(base_url, href))[0]
        parsed = urlparse(absolute)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue
        if not is_url_allowed(absolute):
            continue
        if absolute in seen:
            continue
        seen.add(absolute)

        score = 0
        if _has_policy_hint(href_lower):
            score += 4
        if "policy" in href_lower or "policy" in label:
            score += 2
        if (parsed.hostname or "").lower() == base_host:
            score += 1
        ranked.append((-score, index, absolute))

    ranked.sort()
    return [candidate for _, _, candidate in ranked]
