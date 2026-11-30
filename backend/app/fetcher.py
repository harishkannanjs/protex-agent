"""Two-tier HTTP fetch ladder for untrusted pages.

Tier 1 uses ``httpx.AsyncClient``. When a site answers with a bot
challenge (403/429) or an empty body, the ladder escalates to ``curl_cffi``
with a Chrome TLS fingerprint. Neither tier renders JavaScript. Every fetch is
bounded to 2 MB and the process-wide concurrency budget is four requests.

Every URL -- the initial request and each redirect hop -- passes through
``net_guard`` before a socket is opened. Redirects are followed manually so a
public page cannot bounce the scanner into a private network.
"""

from __future__ import annotations

import asyncio
import html as html_lib
import ipaddress
import logging
import os
import re
import zlib
from dataclasses import dataclass
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import AsyncIterator, Awaitable, Callable, TypeVar
from urllib.parse import urljoin, urlsplit

import httpx

from .net_guard import BlockedTargetError, ensure_safe_url, validate_url
from .sanitizer import check_canary
from .scan_budget import ScanBudget, ScanBudgetExceeded

try:  # Optional at import time so a missing wheel degrades to Tier 1 only.
    from curl_cffi import CurlOpt
    from curl_cffi.curl import CURL_WRITEFUNC_ERROR
    from curl_cffi.requests import AsyncSession
except ImportError:  # pragma: no cover - only when curl_cffi is absent
    AsyncSession = None  # type: ignore[assignment]

logger = logging.getLogger("protex.fetcher")

# /scan refuses documents above this size. The ladder reads one byte past the
# cap so callers can distinguish "exactly 2 MB" from "too big".
MAX_BYTES = 2_000_000
FETCH_TIMEOUT = 12.0
TIER_TWO_TIMEOUT = 4.0
MAX_CONCURRENT_FETCHES = 4
MAX_REDIRECTS = 5

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

# Policy pages are HTML or plain text. XML is allowed for sitemap discovery;
# a PDF/image decoded as text wastes the LLM budget and produces nonsense, so
# anything else is rejected before the body is read.
_ALLOWED_CONTENT_TYPES = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
        "text/plain",
        "application/xml",
        "text/xml",
        "application/pdf",
    }
)

_ALLOWED_CONTENT_ENCODINGS = frozenset({"", "identity", "gzip", "x-gzip", "deflate"})

_REQUEST_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    # Decode only the bounded gzip/deflate forms below; the ladder never lets
    # an HTTP client decompress an unbounded body automatically.
    "Accept-Encoding": "gzip, deflate",
}


class _RejectCookies(DefaultCookiePolicy):
    """Pinned numeric URLs must never share cookies between virtual hosts."""

    def set_ok(self, cookie, request) -> bool:
        return False

    def return_ok(self, cookie, request) -> bool:
        return False

# One limit per event loop. Production runs one loop per worker, so this is the
# required global Semaphore(4). Keying by loop keeps sequential test loops and
# embedded runners from tripping asyncio's cross-loop guard; uvloop's Cython
# Loop does not support weak references, so identity-checked ids are used.
class _LoopState:
    """Concurrency limit and pooled client owned by one event loop."""

    __slots__ = ("loop", "semaphore", "parse_semaphore", "client", "host_semaphores")

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.semaphore = asyncio.Semaphore(MAX_CONCURRENT_FETCHES)
        self.parse_semaphore = asyncio.Semaphore(max(1, min(os.cpu_count() or 1, 2)))
        self.client: httpx.AsyncClient | None = None
        self.host_semaphores: dict[str, asyncio.Semaphore] = {}


_LOOP_STATES: dict[int, _LoopState] = {}
_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class FetchResult:
    """One document retrieved by the ladder."""

    html: str
    method: str  # "httpx" or "curl_cffi"
    status_code: int
    final_url: str
    truncated: bool = False
    content_type: str = ""
    charset: str = ""
    encoding: str = ""
    wire_bytes: int = 0
    byte_count: int = 0
    error_detail: str = ""
    raw_bytes: bytes = b""

    @property
    def ok(self) -> bool:
        """True when the response is a usable 2xx document."""
        return 200 <= self.status_code < 300 and (bool(self.html.strip()) or bool(self.raw_bytes))


class CanaryDetectedError(Exception):
    """Preserve observed tripwire evidence across tier and resolver races."""

    def __init__(self, document: FetchResult):
        super().__init__("Canary detected in fetched document.")
        self.document = document


class FetchSchedulingStopped(Exception):
    """A scan-owned gate refused additional outbound work."""

    def __init__(self, reason: Exception):
        super().__init__("Outbound scheduling was stopped.")
        self.reason = reason


def _checkpoint(checkpoint: Callable[[], None] | None) -> None:
    if checkpoint is not None:
        try:
            checkpoint()
        except Exception as exc:
            # Tier error handling must not turn cancellation/kill/deadline
            # decisions into a retry or an ordinary transport failure.
            raise FetchSchedulingStopped(exc) from exc


def _prune_closed_loops() -> None:
    """Drop state for loops that have shut down (tests, embedded runners)."""
    for key, state in list(_LOOP_STATES.items()):
        if state.loop.is_closed():
            _LOOP_STATES.pop(key, None)


def _loop_state() -> _LoopState:
    loop = asyncio.get_running_loop()
    key = id(loop)
    state = _LOOP_STATES.get(key)
    if state is None or state.loop is not loop:
        _prune_closed_loops()
        state = _LoopState(loop)
        _LOOP_STATES[key] = state
    return state


def _semaphore() -> asyncio.Semaphore:
    return _loop_state().semaphore


def _host_semaphore(url: str) -> asyncio.Semaphore | None:
    """Bound concurrent document fetches per host to two."""
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        return None
    state = _loop_state()
    slot = state.host_semaphores.get(host)
    if slot is None:
        # A scan touches few hosts. Clearing an unusually large map keeps the
        # structure bounded; active slots for old hosts finish independently.
        if len(state.host_semaphores) >= 128:
            state.host_semaphores.clear()
        slot = asyncio.Semaphore(2)
        state.host_semaphores[host] = slot
    return slot


def parsing_slot() -> asyncio.Semaphore:
    """Shared loop-owned budget for scan and resolver DOM allocations."""
    return _loop_state().parse_semaphore


async def run_parsing(work: Callable[[], Awaitable[_T]]) -> _T:
    """Keep a parse permit until the worker really finishes, even on cancellation.

    Cancelling asyncio.to_thread cannot stop an already-running parser. Shield
    its owning task and release from its completion callback, not from the
    cancelled request/probe. No new parse starts without acquiring a permit.
    """
    slots = parsing_slot()
    await slots.acquire()

    async def run() -> _T:
        return await work()

    try:
        worker = asyncio.create_task(run())
    except BaseException:
        slots.release()
        raise

    def finished(task: asyncio.Task) -> None:
        slots.release()
        if not task.cancelled():
            task.exception()  # Consume errors if its original caller departed.

    worker.add_done_callback(finished)
    return await asyncio.shield(worker)


def _httpx_client() -> httpx.AsyncClient:
    """Return the pooled client owned by the running event loop."""
    state = _loop_state()
    if state.client is None or state.client.is_closed:
        state.client = httpx.AsyncClient(
            timeout=httpx.Timeout(FETCH_TIMEOUT),
            limits=httpx.Limits(
                max_connections=MAX_CONCURRENT_FETCHES * 2,
                # Requests use pinned IP URLs with the original TLS name.
                # Never reuse a TLS connection for a different virtual host
                # sharing that IP (httpcore pools by connection URL).
                max_keepalive_connections=0,
            ),
            headers=_REQUEST_HEADERS,
            cookies=CookieJar(policy=_RejectCookies()),
            # Redirects are followed manually so every hop is re-validated.
            follow_redirects=False,
            trust_env=False,
        )
    return state.client


async def close_fetch_clients() -> None:
    """Close the pooled client owned by the current event loop."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:  # pragma: no cover - shutdown outside a loop
        return
    state = _LOOP_STATES.get(id(loop))
    if state is None or state.loop is not loop:
        return
    _LOOP_STATES.pop(id(loop), None)
    if state.client is not None and not state.client.is_closed:
        try:
            await state.client.aclose()
        except Exception as exc:  # pragma: no cover - shutdown must not crash
            logger.warning("Failed to close the pooled HTTP client: %s", exc)


async def _read_capped(chunks: AsyncIterator[bytes]) -> tuple[bytes, bool]:
    """Collect at most ``MAX_BYTES + 1`` bytes and report truncation."""
    buffer = bytearray()
    truncated = False
    async for chunk in chunks:
        if not chunk:
            continue
        remaining = MAX_BYTES + 1 - len(buffer)
        if remaining <= 0:
            truncated = True
            break
        buffer.extend(chunk[:remaining])
        if len(buffer) > MAX_BYTES:
            truncated = True
            break
    return bytes(buffer), truncated


def _decode(body: bytes, encoding: str | None) -> str:
    codec = (encoding or "utf-8").strip() or "utf-8"
    try:
        return body.decode(codec, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def _inflate(data: bytes, wbits: int) -> tuple[bytes, bool]:
    """Inflate at most MAX_BYTES + 1 of output.

    A truncated wire stream is reported as truncated rather than raised; a
    corrupt stream raises so the caller can reject it without escalation.
    """
    decompressor = zlib.decompressobj(wbits)
    output = decompressor.decompress(data, MAX_BYTES + 1)
    if len(output) > MAX_BYTES:
        return output[:MAX_BYTES], True
    if decompressor.unconsumed_tail:
        return output, True
    try:
        output += decompressor.flush(MAX_BYTES + 1 - len(output))
    except zlib.error:
        return output[:MAX_BYTES], True
    if len(output) > MAX_BYTES:
        return output[:MAX_BYTES], True
    return output, False


def _decompress(body: bytes, encoding: str | None) -> tuple[bytes, bool] | None:
    normalized = (encoding or "").strip().lower()
    if normalized in {"", "identity"}:
        return body, len(body) > MAX_BYTES
    try:
        if normalized in {"gzip", "x-gzip"}:
            return _inflate(body, 16 + zlib.MAX_WBITS)
        if normalized == "deflate":
            try:
                return _inflate(body, zlib.MAX_WBITS)
            except zlib.error:
                # Some servers send raw DEFLATE without the zlib wrapper.
                return _inflate(body, -zlib.MAX_WBITS)
    except zlib.error:
        return None
    return None


def _content_type_allowed(value: str | None) -> bool:
    """Allow only HTML/XHTML/plain text/XML; reject binaries and media."""
    if not value:
        return False
    media_type = value.split(";", 1)[0].strip().lower()
    return media_type in _ALLOWED_CONTENT_TYPES


def _content_encoding_allowed(value: str | None) -> bool:
    return (value or "").strip().lower() in _ALLOWED_CONTENT_ENCODINGS


def _next_redirect(current_url: str, location: str) -> str:
    """Resolve one redirect hop and reject unsafe targets immediately."""
    next_url = urljoin(current_url, location.strip())
    current_scheme = urlsplit(current_url).scheme.lower()
    next_scheme = urlsplit(next_url).scheme.lower()
    if current_scheme == "https" and next_scheme == "http":
        raise BlockedTargetError("HTTPS-to-HTTP redirect downgrade is not allowed.")
    validate_url(next_url)
    return next_url


def _content_length(headers) -> int | None:
    raw = headers.get("content-length") if headers is not None else None
    if not raw:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


_TAG_PATTERN = re.compile(r"<[^<>]+>")
_SCRIPT_BLOCK_PATTERN = re.compile(
    r"<(script|style)\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL
)
_SCRIPT_TAG_PATTERN = re.compile(r"<script\b", re.IGNORECASE)
_JS_REQUIRED_PATTERN = re.compile(
    r"enable javascript|javascript is (?:disabled|required|not enabled)|"
    r"requires javascript|turn on javascript|checking your browser|just a moment",
    re.IGNORECASE,
)
_SPA_ROOT_PATTERN = re.compile(
    r"<div[^>]+id=[\"'](?:root|app|__next|__nuxt)[\"'][^>]*>\s*</div>",
    re.IGNORECASE,
)
_WHITESPACE_PATTERN = re.compile(r"\s+")

# A real policy page is always longer than this. Below the threshold the page
# is treated as a shell only when it also carries script or challenge markers.
_MIN_SHELL_TEXT = 400


def _visible_text_length(html_text: str) -> int:
    text = _SCRIPT_BLOCK_PATTERN.sub(" ", html_text)
    text = _TAG_PATTERN.sub(" ", text)
    text = html_lib.unescape(text)
    return len(_WHITESPACE_PATTERN.sub(" ", text).strip())


def _looks_like_js_shell(html_text: str) -> bool:
    """True when the document is a client-rendered shell with no policy body."""
    if not html_text or not html_text.strip():
        return False
    if _visible_text_length(html_text) >= _MIN_SHELL_TEXT:
        return False
    if _JS_REQUIRED_PATTERN.search(html_text):
        return True
    if _SPA_ROOT_PATTERN.search(html_text):
        return True
    return _SCRIPT_TAG_PATTERN.search(html_text) is not None


def _needs_escalation(result: FetchResult) -> bool:
    if result.truncated:
        # The document is already over the scan cap; a second fetch cannot
        # make it smaller.
        return False
    if result.status_code == 415:
        # The server sent a binary/media type. curl_cffi would receive the
        # same body, so escalation is wasted work.
        return False
    if result.status_code in (403, 429):
        return True
    if result.status_code >= 400:
        # A 404/410 page will not turn into a policy behind a different TLS
        # fingerprint; do not spend a Tier 2 request on it.
        return False
    if not result.html.strip():
        return True
    # Neither HTTP client executes JavaScript. Do not pay for a second fetch
    # of an SPA shell, or run script-stripping regexes on attacker HTML here.
    return False


async def _fetch_with_httpx(
    url: str, *, checkpoint: Callable[[], None] | None = None, budget: ScanBudget | None = None
) -> FetchResult | None:
    """Tier 1: pooled httpx fetch with manual, re-validated redirects."""
    try:
        client = _httpx_client()
        current_url = url
        async with asyncio.timeout(FETCH_TIMEOUT):
            for hop in range(MAX_REDIRECTS + 1):
                _checkpoint(checkpoint)
                addresses = await ensure_safe_url(current_url)
                _checkpoint(checkpoint)
                if budget is not None:
                    budget.reserve_attempt()
                logical_url = httpx.URL(current_url)
                pinned_url = logical_url.copy_with(host=addresses[0])
                async with client.stream(
                    "GET", pinned_url, follow_redirects=False,
                    headers={"Host": logical_url.netloc.decode("ascii")},
                    extensions={"sni_hostname": logical_url.raw_host.decode("ascii")},
                ) as response:
                    content_type = response.headers.get("content-type") or ""
                    content_encoding = (response.headers.get("content-encoding") or "").strip().lower()
                    if response.status_code in _REDIRECT_STATUSES:
                        location = response.headers.get("location")
                        if not location:
                            return FetchResult(
                                html="",
                                method="httpx",
                                status_code=response.status_code,
                                final_url=current_url,
                                content_type=content_type,
                                encoding=content_encoding,
                            )
                        if hop >= MAX_REDIRECTS:
                            raise BlockedTargetError("Too many redirects.")
                        current_url = _next_redirect(current_url, location)
                        continue

                    if not _content_type_allowed(content_type) or not _content_encoding_allowed(content_encoding):
                        return FetchResult(
                            html="",
                            method="httpx",
                            status_code=415,
                            final_url=current_url,
                            content_type=content_type,
                            encoding=content_encoding,
                            error_detail="Unsupported content type or content encoding.",
                        )

                    declared_length = _content_length(response.headers)
                    if declared_length is not None and declared_length > MAX_BYTES:
                        return FetchResult(
                            html="",
                            method="httpx",
                            status_code=response.status_code,
                            final_url=current_url,
                            truncated=True,
                            content_type=content_type,
                            charset=response.encoding or "",
                            encoding=content_encoding,
                            error_detail="Declared content length exceeds the 2 MB document cap.",
                        )

                    body, truncated = await _read_capped(response.aiter_raw())
                    decoded = _decompress(body, content_encoding)
                    if decoded is None:
                        if budget is not None:
                            budget.account_bytes(len(body), 0)
                        return FetchResult(
                            html="",
                            method="httpx",
                            status_code=415,
                            final_url=current_url,
                            content_type=content_type,
                            charset=response.encoding or "",
                            encoding=content_encoding,
                            wire_bytes=len(body),
                            error_detail="Content decompression failed.",
                        )
                    decoded_body, decode_truncated = decoded
                    if budget is not None:
                        budget.account_bytes(len(body), len(decoded_body))
                    is_pdf = content_type.strip().lower().startswith("application/pdf")
                    return FetchResult(
                        html="" if is_pdf else _decode(decoded_body, response.encoding),
                        raw_bytes=decoded_body if is_pdf else b"",
                        method="httpx",
                        status_code=response.status_code,
                        final_url=current_url,
                        truncated=truncated or decode_truncated,
                        content_type=content_type,
                        charset=response.encoding or "",
                        encoding=content_encoding,
                        wire_bytes=len(body),
                        byte_count=len(decoded_body),
                    )
    except (BlockedTargetError, FetchSchedulingStopped, ScanBudgetExceeded):
        # Never hide an egress violation or a scan limit behind the generic
        # failure path.
        raise
    except Exception as exc:
        # A single site failure must never abort the ladder or /scan.
        logger.warning("httpx fetch failed for %s: %s", url, exc)
        return None


async def _fetch_with_curl(
    url: str, *, checkpoint: Callable[[], None] | None = None, budget: ScanBudget | None = None
) -> FetchResult | None:
    """Tier 2: pinned, capped Chrome-impersonating fetch within four seconds."""
    if AsyncSession is None:
        logger.warning("curl_cffi is not installed; cannot escalate %s", url)
        return None

    try:
        current_url = url
        async with AsyncSession(impersonate="chrome", trust_env=False) as session:
            async with asyncio.timeout(TIER_TWO_TIMEOUT):
                for hop in range(MAX_REDIRECTS + 1):
                    _checkpoint(checkpoint)
                    addresses = await ensure_safe_url(current_url)
                    _checkpoint(checkpoint)
                    if budget is not None:
                        budget.reserve_attempt()
                    logical_url = httpx.URL(current_url)
                    host = logical_url.raw_host.decode("ascii")
                    port = logical_url.port or (443 if logical_url.scheme == "https" else 80)
                    address = addresses[0]
                    if ":" in address:
                        address = f"[{address}]"
                    # CURLOPT_RESOLVE keeps the URL/Host/TLS verification name
                    # intact while connecting only to an already-validated IP.
                    try:
                        ipaddress.ip_address(host)
                    except ValueError:
                        session.curl_options[CurlOpt.RESOLVE] = [f"{host}:{port}:{address}"]
                    else:
                        # Literal loopback URLs already identify the validated
                        # socket; CURLOPT_RESOLVE expects a DNS name, not ::1.
                        session.curl_options[CurlOpt.RESOLVE] = []
                    session.curl_options[CurlOpt.PROXY] = ""
                    session.curl_options[CurlOpt.HTTP_CONTENT_DECODING] = 0
                    buffer = bytearray()
                    truncated = False

                    def receive(chunk: bytes) -> int:
                        nonlocal truncated
                        remaining = MAX_BYTES + 1 - len(buffer)
                        buffer.extend(chunk[:max(0, remaining)])
                        if len(buffer) > MAX_BYTES:
                            truncated = True
                            # Abort in libcurl's write callback. Its async
                            # stream otherwise queues the whole response even
                            # after the consumer has stopped reading.
                            return CURL_WRITEFUNC_ERROR
                        return len(chunk)

                    try:
                        response = await session.get(
                            current_url, timeout=TIER_TWO_TIMEOUT,
                            allow_redirects=False, content_callback=receive,
                            headers=_REQUEST_HEADERS, accept_encoding="gzip, deflate",
                        )
                    except Exception as exc:
                        response = getattr(exc, "response", None)
                        if not truncated or response is None:
                            raise

                    content_type = response.headers.get("content-type") or ""
                    content_encoding = (response.headers.get("content-encoding") or "").strip().lower()
                    if response.status_code in _REDIRECT_STATUSES:
                        location = response.headers.get("location")
                        if not location:
                            return None
                        if hop >= MAX_REDIRECTS:
                            raise BlockedTargetError("Too many redirects.")
                        current_url = _next_redirect(current_url, location)
                        continue

                    raw = bytes(buffer)
                    if not _content_type_allowed(content_type) or not _content_encoding_allowed(content_encoding):
                        if budget is not None:
                            budget.account_bytes(len(raw), 0)
                        return FetchResult(
                            html="",
                            method="curl_cffi",
                            status_code=415,
                            final_url=current_url,
                            content_type=content_type,
                            encoding=content_encoding,
                            wire_bytes=len(raw),
                            error_detail="Unsupported content type or content encoding.",
                        )
                    decoded = _decompress(raw, content_encoding)
                    if decoded is None:
                        if budget is not None:
                            budget.account_bytes(len(raw), 0)
                        return FetchResult(
                            html="",
                            method="curl_cffi",
                            status_code=415,
                            final_url=current_url,
                            content_type=content_type,
                            charset=getattr(response, "encoding", "") or "",
                            encoding=content_encoding,
                            wire_bytes=len(raw),
                            error_detail="Content decompression failed.",
                        )
                    decoded_body, decode_truncated = decoded
                    if budget is not None:
                        budget.account_bytes(len(raw), len(decoded_body))
                    declared_length = _content_length(response.headers)
                    is_pdf = content_type.strip().lower().startswith("application/pdf")
                    return FetchResult(
                        html="" if is_pdf else _decode(decoded_body, getattr(response, "encoding", None)),
                        raw_bytes=decoded_body if is_pdf else b"",
                        method="curl_cffi",
                        status_code=response.status_code,
                        final_url=current_url,
                        truncated=truncated or decode_truncated or (
                            declared_length is not None and declared_length > MAX_BYTES
                        ),
                        content_type=content_type,
                        charset=getattr(response, "encoding", "") or "",
                        encoding=content_encoding,
                        wire_bytes=len(raw),
                        byte_count=len(decoded_body),
                    )
    except (BlockedTargetError, FetchSchedulingStopped, ScanBudgetExceeded):
        raise
    except Exception as exc:
        logger.warning("curl_cffi fetch failed for %s: %s", url, exc)
        return None


async def fetch_document(
    url: str,
    *,
    checkpoint: Callable[[], None] | None = None,
    budget: ScanBudget | None = None,
) -> FetchResult | None:
    """Fetch one document through the ladder.

    Tier 2 runs only when Tier 1 fails, is blocked (403/429), or returns an
    empty body. Tier 1's result is kept as a fallback so a
    failed escalation never discards a usable document. ``None`` means both
    tiers failed. A blocked target raises :class:`BlockedTargetError`; a
    per-scan limit raises :class:`ScanBudgetExceeded`.
    """
    # DNS resolution happens inside each tier immediately before connecting.
    validate_url(url)

    async def run_ladder() -> FetchResult | None:
        _checkpoint(checkpoint)
        primary = await _fetch_with_httpx(url, checkpoint=checkpoint, budget=budget)
        if primary is not None and await asyncio.to_thread(check_canary, primary.html):
            # A benign Tier 2 result must never erase the primary tripwire.
            raise CanaryDetectedError(primary)
        if primary is not None and not _needs_escalation(primary):
            return primary

        logger.info(
            "Escalating %s to curl_cffi (status=%s, body=%d bytes)",
            url,
            primary.status_code if primary is not None else "error",
            len(primary.html) if primary is not None else 0,
        )

        _checkpoint(checkpoint)
        secondary = await _fetch_with_curl(url, checkpoint=checkpoint, budget=budget)
        if secondary is not None and await asyncio.to_thread(check_canary, secondary.html):
            raise CanaryDetectedError(secondary)
        if secondary is not None and secondary.html.strip():
            return secondary
        return primary

    async with _semaphore():
        host_slot = _host_semaphore(url)
        if host_slot is None:
            return await run_ladder()
        async with host_slot:
            return await run_ladder()
