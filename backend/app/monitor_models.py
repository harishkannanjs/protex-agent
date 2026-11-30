"""Local public-policy monitoring contracts; no personal exposure or mail claims."""

from __future__ import annotations

import ipaddress
import re
from datetime import timedelta, timezone, tzinfo
from urllib.parse import urlsplit, urlunsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import PolicyContext
from .net_guard import validate_url

LIMITS = {"daily_jobs": 20, "daily_model_calls": 10, "pending_jobs": 20}
TERMINAL = frozenset({"completed", "failed", "cancelled", "interrupted"})
CANONICAL_REVISION = "protex-policy-v1"
ANALYZER_REVISION = "legacy-excerpt-v1"
CAPABILITIES = {
    "personal_exposure": {
        "available": False,
        "reason": "Personal exposure ownership/consent/provider setup not implemented.",
    },
    "email_followup": {"available": False, "reason": "Email follow-up OAuth not implemented."},
}


def public_origin(value: str) -> str:
    """Discard navigation paths, never merge www/subdomains, reject local demos."""
    if len(value) > 8192:
        raise ValueError("URL is too long.")
    parsed = validate_url(value)
    host = (parsed.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Public hostnames, not IP literals, are required.")
    if (
        "." not in host or len(host) > 253
        or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split("."))
        or host in {"localhost.localdomain", "metadata.google.internal", "home.arpa"}
        or host.endswith((".local", ".localhost", ".internal", ".localdomain", ".home.arpa", ".test", ".invalid", ".example", ".onion", ".arpa"))
        or (parsed.port is not None and parsed.port not in {80, 443})
    ):
        raise ValueError("Only public HTTP(S) origins on ports 80/443 are supported.")
    port = parsed.port
    default = 443 if parsed.scheme == "https" else 80
    authority = host if port in {None, default} else f"{host}:{port}"
    origin = f"{parsed.scheme}://{authority}"
    validate_url(origin)
    return origin


def policy_source(value: str) -> str:
    """Public policy provenance only; remove credentials, queries and fragments."""
    origin = public_origin(value)
    parsed = urlsplit(value)
    return urlunsplit((*urlsplit(origin)[:2], parsed.path[:4096], "", ""))


def configured_timezone(value: str) -> tzinfo:
    if value == "UTC":
        return timezone.utc
    match = re.fullmatch(r"UTC([+-])(\d{2}):(\d{2})", value)
    if match:
        hours, minutes = int(match[2]), int(match[3])
        if hours > 23 or minutes > 59:
            raise ValueError("Invalid UTC offset.")
        offset = timedelta(hours=hours, minutes=minutes)
        return timezone(offset if match[1] == "+" else -offset)
    try:
        return ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError("Unknown timezone; UTC or UTC+05:30 works without tzdata.") from exc


class MonitorSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    passive_enabled: bool = False
    scheduled_enabled: bool = False
    timezone: str = Field(default="UTC", min_length=1, max_length=100)
    excluded_sites: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("timezone")
    @classmethod
    def valid_timezone(cls, value: str) -> str:
        configured_timezone(value)
        return value

    @field_validator("excluded_sites")
    @classmethod
    def valid_exclusions(cls, values: list[str]) -> list[str]:
        return sorted({public_origin(value) for value in values})


class MonitorSetupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    token: str = Field(min_length=32, max_length=512)


class MonitorJobRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    url: str = Field(min_length=1, max_length=8192)
    trigger: str = Field(default="visit", pattern=r"^(visit|signup_hint|manual|schedule)$")
    context: PolicyContext = Field(default_factory=PolicyContext)
    force: bool = False

    @field_validator("url")
    @classmethod
    def valid_origin(cls, value: str) -> str:
        return public_origin(value)


def job_summary(job: dict) -> dict:
    fields = (
        "job_id", "site", "url", "activity_date", "timezone", "trigger", "state",
        "attempts", "created_at", "updated_at", "next_attempt_at", "error_code",
        "policy_change", "summary", "coverage",
    )
    return {key: job.get(key) for key in fields}
