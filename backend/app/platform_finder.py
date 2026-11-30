"""Platform and domain extraction utilities for Protex.

Provides robust decomposition of URLs into hostname, subdomain, apex domain,
and human-friendly platform branding (e.g. "Google", "Slack", "GitHub", "AWS").
Generates candidate policy probe URLs covering both domain and subdomain.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Sequence
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup


# Multi-part public suffixes (two-part ccTLDs and common secondary TLDs)
MULTI_PART_TLDS = {
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "ac.uk", "sch.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "gov.in", "ac.in", "edu.in",
    "com.br", "net.br", "org.br", "gov.br",
    "com.sg", "net.sg", "org.sg", "gov.sg",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.tr", "org.tr", "gov.tr",
    "com.hk", "org.hk", "gov.hk", "edu.hk",
    "co.za", "org.za", "gov.za",
    "com.tw", "org.tw", "gov.tw",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "co.kr", "ne.kr", "or.kr", "re.kr", "go.kr",
}

# Known platform casing and canonical branding mapping
KNOWN_PLATFORMS = {
    "google": "Google",
    "github": "GitHub",
    "slack": "Slack",
    "amazon": "Amazon",
    "microsoft": "Microsoft",
    "apple": "Apple",
    "netflix": "Netflix",
    "spotify": "Spotify",
    "openai": "OpenAI",
    "chatgpt": "ChatGPT",
    "deepseek": "DeepSeek",
    "notion": "Notion",
    "reddit": "Reddit",
    "twitter": "X (Twitter)",
    "x": "X (Twitter)",
    "facebook": "Facebook",
    "meta": "Meta",
    "instagram": "Instagram",
    "tiktok": "TikTok",
    "linkedin": "LinkedIn",
    "youtube": "YouTube",
    "discord": "Discord",
    "zoom": "Zoom",
    "dropbox": "Dropbox",
    "stripe": "Stripe",
    "paypal": "PayPal",
    "ebay": "eBay",
    "adobe": "Adobe",
    "uber": "Uber",
    "lyft": "Lyft",
    "cloudflare": "Cloudflare",
    "salesforce": "Salesforce",
    "gitlab": "GitLab",
    "stackoverflow": "Stack Overflow",
    "steampowered": "Steam",
    "steamcommunity": "Steam Community",
    "live": "Microsoft Live",
    "office": "Microsoft Office",
    "bing": "Microsoft Bing",
    "yahoo": "Yahoo",
    "twitch": "Twitch",
    "medium": "Medium",
    "pinterest": "Pinterest",
    "whatsapp": "WhatsApp",
    "telegram": "Telegram",
    "signal": "Signal",
    "canva": "Canva",
    "figma": "Figma",
    "airbnb": "Airbnb",
    "booking": "Booking.com",
    "wikipedia": "Wikipedia",
    "quora": "Quora",
    "bbc": "BBC",
    "cnn": "CNN",
    "nytimes": "The New York Times",
}

# Standard policy endpoints to check on both domain and subdomain
POLICY_PATHS: tuple[str, ...] = (
    "/policy",
    "/policies",
    "/policies/privacy",
    "/privacy",
    "/privacy-policy",
    "/privacy-notice",
    "/legal/privacy",
    "/legal",
    "/terms/privacy",
    "/data-privacy",
)


@dataclass(frozen=True)
class PlatformInfo:
    """Decomposed platform and domain identity."""

    url: str
    hostname: str
    apex_domain: str
    subdomain: str | None
    platform_name: str
    is_subdomain: bool


def extract_platform_info(url: str, html: str | None = None) -> PlatformInfo:
    """Extract domain, subdomain, and platform name from URL and optional HTML."""
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        return PlatformInfo(
            url=url,
            hostname="",
            apex_domain="",
            subdomain=None,
            platform_name="Unknown",
            is_subdomain=False,
        )

    parts = hostname.split(".")
    if len(parts) == 1:
        # e.g. localhost, single-word intranet host
        name = hostname.capitalize()
        return PlatformInfo(
            url=url,
            hostname=hostname,
            apex_domain=hostname,
            subdomain=None,
            platform_name=name,
            is_subdomain=False,
        )

    # Check for multi-part ccTLDs (e.g. .co.uk, .com.au)
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in MULTI_PART_TLDS:
        sld = parts[-3]
        tld = f"{parts[-2]}.{parts[-1]}"
        apex_domain = f"{sld}.{tld}"
        subdomain = ".".join(parts[:-3]) if len(parts) > 3 else None
    else:
        sld = parts[-2]
        tld = parts[-1]
        apex_domain = f"{sld}.{tld}"
        subdomain = ".".join(parts[:-2]) if len(parts) > 2 else None

    # Determine base platform name
    if sld in KNOWN_PLATFORMS:
        platform_name = KNOWN_PLATFORMS[sld]
    else:
        # Clean title case: convert hyphens/underscores to spaces
        clean_sld = re.sub(r"[-_]+", " ", sld).strip()
        platform_name = clean_sld.title()

    # If page HTML is available, check for authoritative og:site_name metadata
    if html:
        try:
            soup = BeautifulSoup(html[:15000], "html.parser")
            og_tag = soup.find("meta", property="og:site_name") or soup.find("meta", attrs={"name": "application-name"})
            if og_tag and og_tag.get("content"):
                site_name = str(og_tag["content"]).strip()
                if 2 <= len(site_name) <= 40 and "http" not in site_name:
                    platform_name = site_name
        except Exception:
            pass

    return PlatformInfo(
        url=url,
        hostname=hostname,
        apex_domain=apex_domain,
        subdomain=subdomain,
        platform_name=platform_name,
        is_subdomain=bool(subdomain),
    )


def generate_policy_candidates(
    url: str,
    paths: Sequence[str] = POLICY_PATHS,
) -> list[str]:
    """Generate prioritized policy candidates checking both subdomain and domain."""
    parsed = urlparse(url)
    scheme = parsed.scheme if parsed.scheme in ("http", "https") else "https"
    info = extract_platform_info(url)

    if not info.hostname:
        return []

    candidates: list[str] = []
    seen: set[str] = set()

    def add(target_url: str):
        normalized = target_url.rstrip("/")
        if normalized and normalized not in seen:
            seen.add(normalized)
            candidates.append(normalized)

    # 1. If currently on a subdomain (e.g. mail.google.com, app.slack.com):
    # Check subdomain-specific policy endpoints first
    if info.is_subdomain and info.hostname != info.apex_domain:
        sub_origin = f"{scheme}://{info.hostname}"
        for path in paths:
            add(urljoin(sub_origin, path.lstrip("/")))

    # 2. Check apex/root domain policy endpoints (e.g. google.com/policy, slack.com/privacy)
    if info.apex_domain:
        apex_origin = f"{scheme}://{info.apex_domain}"
        for path in paths:
            add(urljoin(apex_origin, path.lstrip("/")))

        # 3. Check www. domain policy endpoints if apex domain is not www
        if not info.apex_domain.startswith("www."):
            www_origin = f"{scheme}://www.{info.apex_domain}"
            for path in paths:
                add(urljoin(www_origin, path.lstrip("/")))

        # 4. Check dedicated policy subdomains (e.g. policies.google.com, privacy.example.com)
        add(f"{scheme}://policies.{info.apex_domain}/privacy")
        add(f"{scheme}://policies.{info.apex_domain}/policy")
        add(f"{scheme}://privacy.{info.apex_domain}")
        add(f"{scheme}://legal.{info.apex_domain}/privacy")

    return candidates
