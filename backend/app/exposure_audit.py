"""Evidence-grounded multi-vector personal data exposure audit engine.

Orchestrated by the Protex Agent, executed by deterministic zero-hallucination tools:
1. XposedOrNot live breach analytics & paste disclosures
2. OSINT public handle and profile presence enumeration
3. Card BIN / financial leak correlation
4. Gravatar & avatar digital footprint detection
5. Gemini 2.5 Flash strategic correlation and remediation synthesis
"""

import asyncio
import hashlib
import json
import logging
import re
from typing import Literal

import httpx
from xposedornot import NotFoundError, XposedOrNot

from . import config
from .analyzer import _get_client, _MODEL_NAME
from .models import (
    AvatarExposureResult,
    BreachExposureItem,
    ExposureAuditRequest,
    ExposureAuditResponse,
    FinancialExposureResult,
    FootprintItem,
)

logger = logging.getLogger("protex.exposure_audit")

_TIMEOUT_SECONDS = max(1.0, config.BREACH_LOOKUP_TIMEOUT * 2)
_xon_client = XposedOrNot(timeout=_TIMEOUT_SECONDS)
_xon_client.MAX_RETRIES = 1

# High-profile public platforms to audit for username registration and exposure
_OSINT_PLATFORMS = [
    {
        "name": "GitHub",
        "url": "https://github.com/{username}",
        "check_url": "https://api.github.com/users/{username}",
        "category": "developer_platform",
    },
    {
        "name": "GitLab",
        "url": "https://gitlab.com/{username}",
        "check_url": "https://gitlab.com/{username}",
        "category": "developer_platform",
    },
    {
        "name": "Reddit",
        "url": "https://www.reddit.com/user/{username}",
        "check_url": "https://www.reddit.com/user/{username}/about.json",
        "category": "social_forum",
    },
    {
        "name": "Telegram",
        "url": "https://t.me/{username}",
        "check_url": "https://t.me/{username}",
        "category": "messaging",
    },
    {
        "name": "Keybase",
        "url": "https://keybase.io/{username}",
        "check_url": "https://keybase.io/{username}",
        "category": "identity_crypto",
    },
    {
        "name": "HackerNews",
        "url": "https://news.ycombinator.com/user?id={username}",
        "check_url": "https://news.ycombinator.com/user?id={username}",
        "category": "developer_forum",
    },
    {
        "name": "Dev.to",
        "url": "https://dev.to/{username}",
        "check_url": "https://dev.to/api/users/by_username?url={username}",
        "category": "developer_platform",
    },
    {
        "name": "Chess.com",
        "url": "https://www.chess.com/member/{username}",
        "check_url": "https://api.chess.com/pub/player/{username}",
        "category": "gaming_network",
    },
    {
        "name": "Pastebin",
        "url": "https://pastebin.com/u/{username}",
        "check_url": "https://pastebin.com/u/{username}",
        "category": "paste_repository",
    },
    {
        "name": "Medium",
        "url": "https://medium.com/@{username}",
        "check_url": "https://medium.com/@{username}",
        "category": "publishing",
    },
]

# Sensitive data tags in breach databases that indicate financial/credential compromise
_FINANCIAL_DATA_TAGS = {
    "credit cards",
    "credit card numbers",
    "bank account numbers",
    "financial transactions",
    "cvv",
    "card expiration dates",
    "payment history",
    "iban",
    "salaries",
}

_CREDENTIAL_DATA_TAGS = {
    "passwords",
    "password hashes",
    "auth tokens",
    "api keys",
    "security questions",
}

# Thematic vector rotations for autonomous hourly agent scans
HOURLY_THEMES = [
    {
        "cycle": 0,
        "name": "Credentials & Authentication Infiltration",
        "desc": "Auditing exposed passwords, plaintext credentials, password hashes, auth tokens, and security questions.",
        "tags": _CREDENTIAL_DATA_TAGS,
        "platform_categories": {"developer_platform", "identity_crypto", "developer_forum"},
        "remediation": [
            "Rotate primary passwords on any compromised platforms immediately and audit for password re-use.",
            "Deploy FIDO2 WebAuthn hardware security keys or authenticator apps (TOTP) in place of SMS-based 2FA.",
            "Check that password manager master vaults do not share passwords with historical breach targets.",
        ],
    },
    {
        "cycle": 1,
        "name": "Financial, Banking & Merchant Compromises",
        "desc": "Auditing payment cards, transaction ledgers, bank records, and merchant billing databases.",
        "tags": _FINANCIAL_DATA_TAGS | {"billing address", "transactions", "payment history"},
        "platform_categories": {"publishing", "tech_community"},
        "remediation": [
            "Review bank and credit card statement transactions for micro-charges from merchant breach domains.",
            "Request a replacement card with a new CVV and card number if physical card details were disclosed.",
            "Use virtual single-use cards (e.g. Privacy.com or Apple Pay) for unverified online merchants.",
        ],
    },
    {
        "cycle": 2,
        "name": "Social Networks, Forums & Public Handles",
        "desc": "Auditing public profile correlations, discussion boards, messaging channels, and account footprints.",
        "tags": {"chat logs", "messages", "social connections", "usernames", "interests", "personal interests"},
        "platform_categories": {"social_forum", "messaging", "social_media", "comment_network", "gaming_network"},
        "remediation": [
            "Decouple public online handles from your primary email and real name across social platforms.",
            "Audit third-party OAuth authorized applications on GitHub, Reddit, and Discord, revoking unused access.",
            "Toggle account privacy settings to hide profile activity feeds and personal contact indicators.",
        ],
    },
    {
        "cycle": 3,
        "name": "Telecom, Location & Identity Registers",
        "desc": "Auditing telephone numbers, physical addresses, dates of birth, IP registries, and identity profiles.",
        "tags": {"phone numbers", "ip addresses", "physical addresses", "dates of birth", "names", "device information", "locations"},
        "platform_categories": {"paste_repository", "media_sharing"},
        "remediation": [
            "Set up a verbal carrier port-out PIN with your cellular provider to prevent SIM-swap hijacking.",
            "Remove personal phone numbers and home addresses from public bio descriptions and forum signatures.",
            "Employ encrypted VoIP aliases (e.g. MySudo, Google Voice) for untrusted registrations.",
        ],
    },
    {
        "cycle": 4,
        "name": "Enterprise, Developer & Archival Portals",
        "desc": "Auditing developer repositories, workplace credentials, API keys, and corporate historical breaches.",
        "tags": {"api keys", "auth tokens", "work emails", "corporate credentials", "system logs"},
        "platform_categories": {"developer_platform", "identity_crypto"},
        "remediation": [
            "Rotate developer personal access tokens, GitHub/GitLab SSH deploy keys, and cloud API credentials.",
            "Enforce commit signing (GPG/SSH) to guarantee authenticity across public developer repositories.",
            "Separate personal open-source handles from corporate SSO and enterprise identity portals.",
        ],
    },
]


def _resolve_card_brand(bin_digits: str) -> tuple[str, str]:
    """Identify card brand and type from IIN/BIN prefix."""
    if not bin_digits:
        return "Unknown", "Unknown"

    if bin_digits.startswith("4"):
        return "Visa", "Credit/Debit"
    if bin_digits[:2] in ("51", "52", "53", "54", "55") or (
        len(bin_digits) >= 4 and 2221 <= int(bin_digits[:4]) <= 2720
    ):
        return "Mastercard", "Credit/Debit"
    if bin_digits[:2] in ("34", "37"):
        return "American Express", "Credit"
    if bin_digits.startswith("6011") or bin_digits[:2] == "65" or (
        len(bin_digits) >= 3 and 644 <= int(bin_digits[:3]) <= 649
    ):
        return "Discover", "Credit"
    if len(bin_digits) >= 4 and 3528 <= int(bin_digits[:4]) <= 3589:
        return "JCB", "Credit"
    if bin_digits.startswith("62"):
        return "UnionPay", "Credit/Debit"

    return "Unknown Scheme", "Payment Card"


async def audit_email_and_pastes(
    email: str,
) -> tuple[list[BreachExposureItem], int]:
    """Query XposedOrNot for real breach disclosures and public paste leaks."""
    normalized = str(email or "").strip().lower()
    if not normalized or "@" not in normalized:
        return [], 0

    breach_items: list[BreachExposureItem] = []
    pastes_count = 0

    try:
        # breach_analytics provides full details with exposed data tags & paste summaries
        analytics = await asyncio.to_thread(_xon_client.breach_analytics, normalized)
        if analytics:
            pastes_count = int(getattr(analytics, "pastes_count", 0) or 0)
            details_list = getattr(analytics, "breaches_details", []) or []

            for b in details_list:
                name = str(getattr(b, "breach", "") or "").strip()
                if not name:
                    continue

                raw_tags = getattr(b, "xposed_data", "") or ""
                if isinstance(raw_tags, str):
                    tags = [t.strip() for t in raw_tags.split(";") if t.strip()]
                elif isinstance(raw_tags, (list, tuple)):
                    tags = [str(t).strip() for t in raw_tags if str(t).strip()]
                else:
                    tags = []

                year = str(getattr(b, "xposed_date", "") or "").strip()
                try:
                    records = int(getattr(b, "xposed_records", 0) or 0)
                except (ValueError, TypeError):
                    records = 0

                breach_items.append(
                    BreachExposureItem(
                        breach=name,
                        domain=str(getattr(b, "domain", "") or "").strip(),
                        year=year,
                        records=records,
                        data_classes=tags,
                        details=str(getattr(b, "details", "") or "").strip(),
                        references=str(getattr(b, "references", "") or "").strip(),
                        password_risk=str(getattr(b, "password_risk", "unknown") or "unknown").strip(),
                        verified=str(getattr(b, "verified", "No") or "No").strip(),
                    )
                )

            # If analytics returned breach names but empty details, construct items
            if not breach_items and getattr(analytics, "breach_names", None):
                for b_name in analytics.breach_names:
                    breach_items.append(
                        BreachExposureItem(
                            breach=str(b_name).strip(),
                            data_classes=["Email address"],
                        )
                    )

    except NotFoundError:
        logger.debug("No breaches found for email %s", normalized)
        return [], 0
    except Exception as exc:
        logger.warning("breach_analytics check failed for %s: %s; trying check_email", normalized, exc)
        try:
            res = await asyncio.to_thread(_xon_client.check_email, normalized)
            if res and getattr(res, "breaches", None):
                for b_name in res.breaches:
                    breach_items.append(
                        BreachExposureItem(
                            breach=str(b_name).strip(),
                            data_classes=["Email address"],
                        )
                    )
        except Exception as fallback_exc:
            logger.warning("check_email fallback failed for %s: %s", normalized, fallback_exc)

    return breach_items, pastes_count


async def _check_single_platform(
    client: httpx.AsyncClient, platform: dict, username: str
) -> FootprintItem | None:
    """Check if a specific platform account or handle exists for the username."""
    check_url = platform["check_url"].format(username=username)
    profile_url = platform["url"].format(username=username)
    name = platform["name"]
    category = platform["category"]

    try:
        response = await client.get(check_url, follow_redirects=True)
        if response.status_code == 200:
            if name == "Reddit":
                try:
                    data = response.json().get("data", {})
                    if not data or data.get("is_suspended") is True:
                        return None
                except Exception:
                    return None
            elif name == "HackerNews":
                if "No such user" in response.text:
                    return None
            elif name == "Telegram":
                # t.me returns 200 even for non-existent users, with a specific prompt
                if "If you have Telegram, you can view and join" not in response.text and "tgme_page_title" in response.text:
                    pass
                else:
                    return None
            elif name == "Pastebin":
                if "Page Not Found" in response.text or "Not Found" in response.text:
                    return None
            elif name == "Dev.to":
                try:
                    if not response.json().get("username"):
                        return None
                except Exception:
                    return None
            elif name == "Chess.com":
                try:
                    if not response.json().get("url"):
                        return None
                except Exception:
                    return None
            elif name == "GitLab":
                if "The page you're looking for could not be found" in response.text:
                    return None

            return FootprintItem(
                platform=name,
                url=profile_url,
                exists=True,
                category=category,
            )
    except Exception:
        pass
    return None


async def audit_username_footprint(username: str) -> list[FootprintItem]:
    """Audit public platforms for active account presence and handle exposure."""
    cleaned = re.sub(r"[^a-zA-Z0-9_\-\.]", "", str(username or "").strip())
    if not cleaned or len(cleaned) < 2:
        return []

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/json,application/xhtml+xml",
    }

    results: list[FootprintItem] = []
    async with httpx.AsyncClient(timeout=4.0, headers=headers) as client:
        tasks = [
            _check_single_platform(client, platform, cleaned)
            for platform in _OSINT_PLATFORMS
        ]
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
        for out in outcomes:
            if isinstance(out, FootprintItem) and out.exists:
                results.append(out)

    return results


def audit_financial_exposure(
    card_bin: str, card_last4: str, breaches: list[BreachExposureItem]
) -> FinancialExposureResult | None:
    """Analyze card brand, BIN info, and cross-reference financial data breach classes."""
    bin_clean = re.sub(r"\D", "", str(card_bin or "").strip())[:8]
    last4_clean = re.sub(r"\D", "", str(card_last4 or "").strip())[:4]

    if not bin_clean and not last4_clean:
        return None

    brand, card_type = _resolve_card_brand(bin_clean)

    # Check whether any breach disclosed financial records or credit cards
    compromised_breaches: list[str] = []
    for b in breaches:
        lower_tags = {tag.lower() for tag in b.data_classes}
        if lower_tags & _FINANCIAL_DATA_TAGS:
            compromised_breaches.append(b.breach)

    return FinancialExposureResult(
        bin=bin_clean,
        last4=last4_clean,
        brand=brand,
        issuer="Card Issuer",
        card_type=card_type,
        country="International / Domestic",
        compromised_in_breaches=bool(compromised_breaches),
        compromised_breach_names=compromised_breaches,
    )


async def audit_avatar_exposure(email: str) -> AvatarExposureResult | None:
    """Check whether public avatar and profile are exposed on Gravatar/WordPress networks."""
    normalized = str(email or "").strip().lower()
    if not normalized or "@" not in normalized:
        return None

    md5_hash = hashlib.md5(normalized.encode("utf-8")).hexdigest()
    avatar_url = f"https://www.gravatar.com/avatar/{md5_hash}?d=404"
    profile_url = f"https://en.gravatar.com/{md5_hash}.json"

    avatar_found = False
    profile_found = False

    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(avatar_url)
            if resp.status_code == 200:
                avatar_found = True

            prof_resp = await client.get(profile_url)
            if prof_resp.status_code == 200:
                profile_found = True
    except Exception:
        pass

    if avatar_found or profile_found:
        return AvatarExposureResult(
            avatar_found=avatar_found,
            avatar_url=avatar_url if avatar_found else "",
            profile_found=profile_found,
            profile_url=f"https://en.gravatar.com/{md5_hash}" if profile_found else "",
        )
    return None


async def agent_synthesize_exposure(
    request: ExposureAuditRequest,
    breaches: list[BreachExposureItem],
    pastes_count: int,
    footprints: list[FootprintItem],
    financial: FinancialExposureResult | None,
    avatar: AvatarExposureResult | None,
    checked_targets: list[str],
    hour_cycle: int = 0,
    cycle_theme: str = "All Vectors",
    cycle_info: dict | None = None,
    hourly_rotation_info: str = "",
) -> ExposureAuditResponse:
    """Agent orchestrator: correlates raw multi-source evidence and synthesizes actionable verdict."""
    total_breaches = len(breaches)
    total_footprints = len(footprints)

    # 1. Zero findings across all tools: Safe state
    has_compromise = (
        total_breaches > 0
        or pastes_count > 0
        or (financial is not None and financial.compromised_in_breaches)
    )

    if not has_compromise and total_footprints == 0 and (avatar is None or not avatar.avatar_found):
        recs = (
            cycle_info["remediation"]
            if cycle_info and "remediation" in cycle_info
            else [
                "Maintain strong, unique passwords with a password manager.",
                "Ensure multi-factor authentication (MFA/2FA) is active on your primary email and accounts.",
                "Keep autonomous agent monitoring active for continuous hourly surveillance.",
            ]
        )
        return ExposureAuditResponse(
            safe=True,
            overall_risk="SAFE",
            verdict="You are safe still now.",
            summary=(
                f"Hour #{hour_cycle + 1} autonomous scan ({cycle_theme}): No active exposures detected across "
                "surveyed breach ledgers, paste repositories, or indexed public profiles."
            ),
            total_breaches=0,
            total_pastes=0,
            total_footprints=0,
            breaches=[],
            footprints=[],
            financial=financial,
            avatar=avatar,
            agent_recommendations=recs,
            checked_targets=checked_targets,
            hour_cycle=hour_cycle,
            cycle_theme=cycle_theme,
            hourly_rotation_info=hourly_rotation_info,
        )

    # 2. Compute risk level from evidence
    risk_level: Literal["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"] = "LOW"
    all_data_classes: set[str] = set()
    for b in breaches:
        all_data_classes.update(tag.lower() for tag in b.data_classes)

    has_financial_leak = (
        bool(all_data_classes & _FINANCIAL_DATA_TAGS)
        or (financial is not None and financial.compromised_in_breaches)
    )
    has_credential_leak = bool(all_data_classes & _CREDENTIAL_DATA_TAGS)

    if has_financial_leak or (has_credential_leak and total_breaches >= 3):
        risk_level = "CRITICAL"
    elif has_credential_leak or total_breaches >= 1 or pastes_count >= 1:
        risk_level = "HIGH"
    elif total_breaches > 0:
        risk_level = "MEDIUM"
    elif total_footprints > 0:
        risk_level = "LOW"

    # Default rule-based recommendations tailored to this hourly cycle
    recommendations: list[str] = []
    if cycle_info and "remediation" in cycle_info:
        recommendations.extend(cycle_info["remediation"][:2])
    if has_financial_leak:
        card_label = f" ending in {financial.last4}" if financial and financial.last4 else ""
        recommendations.append(
            f"Review recent transactions on your payment card{card_label} immediately; financial data was exposed in historical breaches."
        )
    if has_credential_leak:
        recommendations.append(
            "Change passwords on any services where you reused passwords from compromised platforms (e.g. "
            + ", ".join([b.breach for b in breaches[:3]])
            + ")."
        )
    if footprints and len(recommendations) < 3:
        recommendations.append(
            f"Audit your public visibility and privacy settings on {len(footprints)} indexed platforms: "
            + ", ".join([f.platform for f in footprints[:4]])
            + "."
        )
    if avatar and avatar.avatar_found and len(recommendations) < 3:
        recommendations.append(
            "Your profile image is publicly indexed on Gravatar/WordPress networks, linking your email to public posts."
        )
    if not recommendations:
        recommendations = [
            "Enable multi-factor authentication (MFA/2FA) on all primary email and identity accounts.",
            "Use a password manager to maintain unique, high-entropy passwords across all services.",
            "Monitor your credit reports and set a fraud alert with national credit bureaus.",
        ]

    verdict_text = f"Data Exposure Detected ({risk_level} Risk • Hour {hour_cycle + 1})"
    summary_text = (
        f"Hour #{hour_cycle + 1} vector scan ({cycle_theme}) identified exposure across "
        f"{total_breaches} verified data breaches, {pastes_count} public paste dumps, "
        f"and {total_footprints} public platform profiles."
    )

    # 3. Attempt Gemini Agent Synthesis for deep contextual reasoning
    client = _get_client()
    if client is not None:
        try:
            evidence_digest = {
                "hourly_cycle": hour_cycle + 1,
                "investigation_vector": cycle_theme,
                "user_criteria": {
                    "name": request.name,
                    "email": request.email,
                    "username": request.username,
                    "card_bin": request.card_bin,
                    "card_last4": request.card_last4,
                },
                "total_breaches": total_breaches,
                "breaches": [
                    {
                        "name": b.breach,
                        "year": b.year,
                        "data_classes": b.data_classes,
                        "details": b.details[:200],
                    }
                    for b in breaches[:10]
                ],
                "pastes_count": pastes_count,
                "public_footprints": [f.platform for f in footprints],
                "financial_compromise": has_financial_leak,
            }

            prompt = (
                f"You are the Protex Security Intelligence Agent. This is Autonomous Hourly Exposure Audit Cycle #{hour_cycle + 1}.\n"
                f"Investigation Focus for this Hour: \"{cycle_theme}\".\n"
                "Analyze the following verified real exposure evidence for the user and synthesize a concise 2-sentence executive summary "
                "and 3 prioritized, highly actionable remediation steps specifically addressing this hour's vector. "
                "Respond ONLY in valid JSON matching this schema:\n"
                '{"summary": "...", "recommendations": ["step 1", "step 2", "step 3"]}\n\n'
                f"<evidence>\n{json.dumps(evidence_digest)}\n</evidence>"
            )

            response = await asyncio.to_thread(
                client.models.generate_content,
                model=_MODEL_NAME,
                contents=prompt,
            )
            raw_text = getattr(response, "text", "") or ""
            json_match = re.search(r"\{.*\}", raw_text, re.DOTALL)
            if json_match:
                parsed = json.loads(json_match.group(0))
                agent_summary = parsed.get("summary")
                agent_recs = parsed.get("recommendations")
                if agent_summary and isinstance(agent_summary, str):
                    summary_text = agent_summary.strip()
                if agent_recs and isinstance(agent_recs, list):
                    recommendations = [str(r).strip() for r in agent_recs if str(r).strip()]
        except Exception as exc:
            logger.debug("Gemini agent synthesis failed or skipped: %s; using deterministic synthesis", exc)

    return ExposureAuditResponse(
        safe=False,
        overall_risk=risk_level,
        verdict=verdict_text,
        summary=summary_text,
        total_breaches=total_breaches,
        total_pastes=pastes_count,
        total_footprints=total_footprints,
        breaches=breaches,
        footprints=footprints,
        financial=financial,
        avatar=avatar,
        agent_recommendations=recommendations,
        checked_targets=checked_targets,
        hour_cycle=hour_cycle,
        cycle_theme=cycle_theme,
        hourly_rotation_info=hourly_rotation_info,
    )


async def execute_exposure_audit(request: ExposureAuditRequest) -> ExposureAuditResponse:
    """Entry point: orchestrate all multi-vector exposure tools concurrently with hourly vector rotation."""
    hour_cycle = max(0, int(getattr(request, "hour_cycle", 0) or 0))
    cycle_info = HOURLY_THEMES[hour_cycle % len(HOURLY_THEMES)]
    cycle_theme = f"Hour {hour_cycle + 1} Focus: {cycle_info['name']}"

    checked_targets: list[str] = []
    if request.email:
        checked_targets.append(f"Email: {request.email}")
    if request.username:
        checked_targets.append(f"Handle: @{request.username}")
    if request.name:
        checked_targets.append(f"Name: {request.name}")
    if request.dob:
        checked_targets.append(f"DOB: {request.dob}")
    if request.card_last4:
        checked_targets.append(f"Card: *{request.card_last4}")
    checked_targets.append(f"Cycle: Hour #{hour_cycle + 1} ({cycle_info['name']})")

    # Launch deterministic tools concurrently
    email_task = audit_email_and_pastes(request.email)
    footprint_task = audit_username_footprint(request.username)
    avatar_task = audit_avatar_exposure(request.email)

    (breaches, pastes_count), footprints, avatar = await asyncio.gather(
        email_task, footprint_task, avatar_task
    )

    financial = audit_financial_exposure(
        request.card_bin, request.card_last4, breaches
    )

    # Real breach hourly cohort rotation and theme prioritization
    surfaced_breaches: list[BreachExposureItem] = []
    hourly_rotation_info = ""
    if breaches:
        theme_matches = [
            b for b in breaches
            if any(tag.lower() in cycle_info["tags"] for tag in b.data_classes)
        ]

        offset = (hour_cycle * 6) % len(breaches)
        rotated_breaches = breaches[offset:] + breaches[:offset]

        surfaced_breaches = [b for b in theme_matches] + [b for b in rotated_breaches if b not in theme_matches]
        hourly_rotation_info = (
            f"Hour #{hour_cycle + 1}: Surfacing {len(theme_matches)} prioritized {cycle_info['name'].lower()} incident(s), "
            f"rotating across verified breach records (window offset #{offset + 1} of {len(breaches)})."
        )
    else:
        surfaced_breaches = []
        hourly_rotation_info = (
            f"Hour #{hour_cycle + 1}: Examined {cycle_info['name'].lower()}; no compromised records identified in active XON corpuses."
        )

    # Prioritize footprints matching active platform categories
    if footprints:
        theme_footprints = [f for f in footprints if f.category in cycle_info["platform_categories"]]
        other_footprints = [f for f in footprints if f not in theme_footprints]
        footprints = theme_footprints + other_footprints

    return await agent_synthesize_exposure(
        request=request,
        breaches=surfaced_breaches,
        pastes_count=pastes_count,
        footprints=footprints,
        financial=financial,
        avatar=avatar,
        checked_targets=checked_targets,
        hour_cycle=hour_cycle,
        cycle_theme=cycle_theme,
        cycle_info=cycle_info,
        hourly_rotation_info=hourly_rotation_info,
    )
