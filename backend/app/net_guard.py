"""Outbound URL guard: block SSRF targets before any socket is opened.

The guard is applied to the initial scan URL, every redirect hop, every
resolver candidate, and every link extracted from a homepage. Private and
loopback targets are denied by default; the local Trap Pack demo can opt in
with ``PROTEX_ALLOW_PRIVATE=1``.

Link-local space (169.254.0.0/16, fe80::/10) is always blocked, even in demo
mode, because it is the cloud metadata endpoint range. DNS is resolved and
every returned address is checked so a hostname cannot mix a public and a
private answer to slip past the guard.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
from contextlib import contextmanager
from contextvars import ContextVar
from urllib.parse import SplitResult, urlsplit

logger = logging.getLogger("protex.net_guard")

_PUBLIC_TARGETS_ONLY: ContextVar[bool] = ContextVar("protex_public_targets_only", default=False)


@contextmanager
def public_only_targets():
    """Keep unattended jobs public-only even when manual Trap Pack mode is on.

    Tasks and asyncio.to_thread inherit this context, including redirect and
    candidate fetches; the process-wide environment is never mutated.
    """
    token = _PUBLIC_TARGETS_ONLY.set(True)
    try:
        yield
    finally:
        _PUBLIC_TARGETS_ONLY.reset(token)

_ALLOWED_PORTS = frozenset({80, 443})

# Ranges that are not public unicast. Kept explicit for readability and to
# avoid depending on version-specific ipaddress.is_private behavior.
_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2002::/16",
        "2001::/32",
    )
)

# Never allowed, even with PROTEX_ALLOW_PRIVATE=1.
_ALWAYS_BLOCKED = tuple(
    ipaddress.ip_network(network)
    for network in (
        "169.254.0.0/16", "fe80::/10", "ff00::/8", "fd00:ec2::254/128",
        "100.100.100.200/32",
        "168.63.129.16/32",
    )
)

_DEMO_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "::1/128", "fc00::/7",
    )
)

_BLOCKED_HOSTS = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)

_BLOCKED_HOST_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".localdomain",
    ".home.arpa",
)

_LOOPBACK_HOSTS = frozenset({"localhost", "localhost.localdomain"})


class BlockedTargetError(ValueError):
    """Raised when a URL points at a blocked network target."""


def allow_private() -> bool:
    """True when the local demo explicitly opted into private targets."""
    return not _PUBLIC_TARGETS_ONLY.get() and os.getenv("PROTEX_ALLOW_PRIVATE", "").strip() == "1"


def _normalize_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def _as_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP literal, unwrapping IPv4-mapped IPv6 addresses."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def _is_always_blocked(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(address in network for network in _ALWAYS_BLOCKED)


def _is_local_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(address in network for network in _DEMO_NETWORKS)


def _is_blocked_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True when the address must not be contacted."""
    if _is_always_blocked(address):
        return True
    if address.is_multicast or address.is_unspecified:
        return True
    if allow_private() and _is_local_address(address):
        return False
    if any(address in network for network in _BLOCKED_NETWORKS):
        return True
    # Deny documentation, reserved, transition and other special-use ranges.
    return not address.is_global


def validate_url(url: str) -> SplitResult:
    """Validate one URL synchronously and return its parsed form.

    DNS is not consulted here; :func:`ensure_safe_url` performs the async
    resolution check immediately before a request. This function is used to
    cheaply drop obvious candidates (IP literals, bad ports, credentials)
    from resolver link lists.
    """
    if not isinstance(url, str) or "\\" in url or any(
        ord(char) <= 32 or ord(char) == 127 for char in url
    ):
        raise BlockedTargetError("Target URL contains invalid characters.")
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise BlockedTargetError("Malformed target URL.") from exc

    if parsed.scheme not in ("http", "https"):
        raise BlockedTargetError("Only http:// and https:// targets are allowed.")
    if parsed.username is not None or parsed.password is not None:
        raise BlockedTargetError("Target URLs with embedded credentials are not allowed.")

    host = _normalize_host(parsed.hostname or "")
    if not host:
        raise BlockedTargetError("Target URL must include a hostname.")
    if "%" in host:
        raise BlockedTargetError("Scoped IPv6 target addresses are not allowed.")
    is_loopback_name = host in _LOOPBACK_HOSTS or host.endswith(".localhost")
    if host in _BLOCKED_HOSTS or (not is_loopback_name and any(
        host == suffix.lstrip(".") or host.endswith(suffix)
        for suffix in _BLOCKED_HOST_SUFFIXES
    )):
        raise BlockedTargetError("Internal hostnames are not allowed.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise BlockedTargetError("Target URL has an invalid port.") from exc
    port = port if port is not None else (443 if parsed.scheme == "https" else 80)

    address = _as_ip(host)
    if is_loopback_name and not allow_private():
        raise BlockedTargetError(
            "Localhost targets are disabled. Set PROTEX_ALLOW_PRIVATE=1 "
            "to run the local Trap Pack demo."
        )

    if address is not None:
        if _is_blocked_ip(address):
            raise BlockedTargetError("Private, loopback, or metadata IPs are not allowed.")
        # A bare public IP is a common SSRF pivot and is never needed by the
        # scanner; hostnames are required outside the local demo.
        if not (allow_private() and _is_local_address(address)):
            raise BlockedTargetError("Bare IP addresses are not allowed.")

    if port not in _ALLOWED_PORTS:
        local_demo = allow_private() and (
            is_loopback_name
            or (address is not None and _is_local_address(address))
        )
        if not local_demo:
            raise BlockedTargetError("Only ports 80 and 443 are allowed.")

    return parsed


async def ensure_safe_url(url: str) -> tuple[str, ...]:
    """Validate a URL and every address its hostname resolves to.

    Return validated addresses for connection pinning. Fail closed on DNS
    errors; the HTTP clients must never perform a second hostname lookup.
    """
    parsed = validate_url(url)
    host = _normalize_host(parsed.hostname or "")
    if _as_ip(host) is not None:
        return (host,)

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        async with asyncio.timeout(3.0):
            infos = await asyncio.get_running_loop().getaddrinfo(
                host, port, type=socket.SOCK_STREAM
            )
    except (OSError, TimeoutError, UnicodeError) as exc:
        raise BlockedTargetError("Target hostname could not be resolved safely.") from exc

    addresses: list[str] = []
    for info in infos:
        raw_address = str(info[4][0]).split("%", 1)[0]
        address = _as_ip(raw_address)
        if address is None or _is_blocked_ip(address):
            raise BlockedTargetError(
                f"Target host {host!r} resolves to a blocked address."
            )
        canonical = str(address)
        if canonical not in addresses:
            addresses.append(canonical)
    if not addresses:
        raise BlockedTargetError("Target hostname has no usable addresses.")
    # Prefer IPv4 on developer machines without working IPv6 egress. Every
    # returned address has still been validated, including unused answers.
    return tuple(sorted(addresses, key=lambda value: ":" in value))


def is_url_allowed(url: str) -> bool:
    """Best-effort synchronous allowlist check for resolver candidates."""
    try:
        validate_url(url)
    except BlockedTargetError:
        return False
    return True
