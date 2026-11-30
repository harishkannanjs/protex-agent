"""Real domain breach lookup backed by the free XposedOrNot API."""

import hashlib
import json
import logging
import threading
import time
from dataclasses import dataclass

from xposedornot import Breach, NotFoundError, XposedOrNot

from . import config

logger = logging.getLogger("protex.exposure")

# A short timeout keeps a slow third-party API from stalling /scan. The
# XposedOrNot SDK applies this to every HTTP request it makes.
_TIMEOUT_SECONDS = max(0.1, config.BREACH_LOOKUP_TIMEOUT)
_CACHE_TTL_SECONDS = max(0.0, config.BREACH_CACHE_TTL)
_CACHE_MAX_ENTRIES = 1024

# Keep the report small enough for an API response and audit line. The total
# incident count is preserved even when the name/tag lists are truncated.
_MAX_REPORT_NAMES = 20
_MAX_REPORT_TAGS = 20

# One client for the process: httpx.Client pools connections and is safe to
# share across FastAPI's worker threads.
xon = XposedOrNot(timeout=_TIMEOUT_SECONDS)

# The free API allows roughly one request per second. The SDK's default three
# retries add 1s + 2s + 4s of backoff on a persistent 429, which can stall a
# scan for far longer than the per-request timeout. One retry keeps a
# transient rate limit recoverable without letting the breach feed dominate
# /scan latency.
xon.MAX_RETRIES = 1


@dataclass(frozen=True)
class BreachReport:
    """Normalized breach evidence shared by the response, cache, and audit log."""

    found: bool = False
    count: int = 0
    names: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    latest_year: str = ""
    exposed_records: int = 0
    checksum: str = ""
    error: bool = False


# domain -> (report, monotonic expiry). Only successful API responses are
# cached; a transient error must not poison the next lookup.
_breach_cache: dict[str, tuple[BreachReport, float]] = {}
_cache_lock = threading.Lock()


def _cache_get(domain: str) -> BreachReport | None:
    """Return a cached report, or None when the entry is absent/expired."""
    with _cache_lock:
        entry = _breach_cache.get(domain)
        if entry is None:
            return None
        report, expires_at = entry
        if time.monotonic() >= expires_at:
            _breach_cache.pop(domain, None)
            return None
        return report


def _cache_set(domain: str, report: BreachReport) -> None:
    """Cache a successful lookup, evicting expired/oldest entries if needed."""
    if _CACHE_TTL_SECONDS <= 0 or _CACHE_MAX_ENTRIES <= 0:
        return

    now = time.monotonic()
    with _cache_lock:
        if len(_breach_cache) >= _CACHE_MAX_ENTRIES:
            expired = [
                key
                for key, (_, expires_at) in _breach_cache.items()
                if expires_at <= now
            ]
            for key in expired:
                _breach_cache.pop(key, None)
            while len(_breach_cache) >= _CACHE_MAX_ENTRIES:
                _breach_cache.pop(next(iter(_breach_cache)), None)
        _breach_cache[domain] = (report, now + _CACHE_TTL_SECONDS)


def clear_cache() -> None:
    """Drop every cached breach report (used by tests and manual resets)."""
    with _cache_lock:
        _breach_cache.clear()


def _build_report(domain: str, breaches: list[Breach]) -> BreachReport:
    """Summarize XposedOrNot incidents into deterministic, UI-friendly evidence."""
    names: list[str] = []
    tags: list[str] = []
    years: list[str] = []
    exposed_records = 0

    for breach in breaches:
        name = str(getattr(breach, "breach_id", "") or "").strip()
        if name and name not in names:
            names.append(name)

        exposed = getattr(breach, "exposed_data", []) or []
        if isinstance(exposed, str):
            exposed = [exposed]
        for item in exposed:
            tag = str(item).strip()
            if tag and tag not in tags:
                tags.append(tag)

        breached_date = str(getattr(breach, "breached_date", "") or "")
        if len(breached_date) >= 4 and breached_date[:4].isdigit():
            years.append(breached_date[:4])

        try:
            exposed_records += int(getattr(breach, "exposed_records", 0) or 0)
        except (TypeError, ValueError):
            continue

    latest_year = max(years) if years else ""

    # Hash the complete, order-independent evidence set. The lists stored on
    # the report may be truncated, but the checksum still covers every item.
    payload = json.dumps(
        {
            "domain": domain,
            "count": len(breaches),
            "names": sorted(names),
            "tags": sorted(tags),
            "latest_year": latest_year,
            "exposed_records": exposed_records,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    checksum = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    return BreachReport(
        found=bool(breaches),
        count=len(breaches),
        names=tuple(names[:_MAX_REPORT_NAMES]),
        tags=tuple(tags[:_MAX_REPORT_TAGS]),
        latest_year=latest_year,
        exposed_records=exposed_records,
        checksum=checksum,
    )


def _fetch_breaches(domain: str) -> list[Breach]:
    """Call the SDK, treating its known empty-payload response as clean.

    xposedornot 1.1.0 does ``for b in data.get("exposedBreaches", [])`` without
    a None guard. The live API answers a clean domain with
    ``{"status": "Not Found", "exposedBreaches": null}``, so the SDK raises
    ``TypeError`` instead of returning an empty list. A 404 from the
    domain-filtered endpoint means the same thing.
    """
    try:
        breaches = xon.get_breaches(domain=domain)
    except NotFoundError:
        return []
    except TypeError as exc:
        if "NoneType" not in str(exc):
            raise
        logger.debug("XposedOrNot returned a null breach list for %s", domain)
        return []
    return list(breaches or [])


def lookup_breaches(domain: str) -> BreachReport:
    """Return normalized breach evidence for a domain.

    Empty domains are rejected locally: the SDK omits the ``domain`` query
    parameter when it is falsy, which would fetch the entire breach corpus.
    Any lookup failure -- rate limit, timeout, malformed response -- returns
    an explicit error report, never a successful "no breaches" result.
    """
    normalized = str(domain or "").strip().lower().rstrip(".")
    if not normalized:
        return BreachReport()
    if normalized.startswith("www."):
        normalized = normalized[4:]

    cached = _cache_get(normalized)
    if cached is not None:
        return cached

    try:
        breaches = _fetch_breaches(normalized)
    except Exception as exc:
        logger.warning("XposedOrNot breach lookup failed for %s: %s", normalized, exc)
        return BreachReport(error=True)

    try:
        report = _build_report(normalized, breaches)
    except Exception as exc:
        logger.warning(
            "XposedOrNot breach normalization failed for %s: %s", normalized, exc
        )
        return BreachReport(error=True)

    _cache_set(normalized, report)
    return report


def check_breaches(domain: str) -> bool:
    """Return True when XposedOrNot reports at least one breach for a domain.

    This is the legacy boolean API. Call :func:`lookup_breaches` when the
    response or audit log needs the structured evidence.
    """
    return lookup_breaches(domain).found
