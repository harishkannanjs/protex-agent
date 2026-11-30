"""Bounded domain-level policy discovery and deterministic applicability ranking.

The graph runs four bounded rounds:

1. the requested page, the homepage, and common policy paths;
2. legal/privacy hubs and localized links;
3. robots.txt sitemap declarations and bounded sitemap indexes;
4. supplements linked from the best-supported policy.

Applicability is a conservative ranking, not a legal determination. A document
whose title/URL/label states a different audience, region, or language is
excluded with an inspectable reason rather than silently replacing a general
policy. When two main policies remain plausible, selection is deferred to the
user through a short-lived server-side token.
"""

from __future__ import annotations

import asyncio
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Awaitable, Callable
from urllib.parse import parse_qsl, urlencode, urldefrag, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from .fetcher import CanaryDetectedError, FetchResult
from .models import DiscoveryOutcome, PolicyContext, PolicyDocument
from .scan_budget import MAX_DISCOVERY_DEPTH, MAX_SUPPLEMENT_DEPTH, ScanBudget

_MAX_LINKS_PER_PAGE = 500
_MAX_URL_LENGTH = 2048
_MAX_SITEMAP_LOCS = 600

_COMMON_PATHS = (
    "/policy",
    "/policies",
    "/policies/privacy",
    "/privacy-policy",
    "/legal/privacy",
    "/privacy",
    "/privacy-notice",
)

_POLICY_HINTS = (
    "privacy",
    "data-protection",
    "data_protection",
    "data protection",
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

_PRIVACY_STRONG = re.compile(
    r"privacy[\s_-]*(?:policy|notice|statement|centre|center)|"
    r"data[\s_-]*protection|datenschutz|confidentialit|privacidad|"
    r"privacybeleid|personvern|隱私|隐私|プライバシー|개인정보",
    re.IGNORECASE,
)

_POLICY_MARKERS = (
    "privacy policy",
    "privacy notice",
    "privacy statement",
    "datenschutzerklärung",
    "datenschutzerklaerung",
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

_TERMS_HINTS = (
    "terms of service",
    "terms and conditions",
    "terms-of-service",
    "terms_of_service",
    "acceptable use",
    "acceptable-use",
    "eula",
    "refund policy",
    "refund-policy",
)

_TOS_URL_HINTS = ("/terms", "terms-", "-terms", "conditions", "eula", "refund")

_COOKIE_HINTS = ("cookie policy", "cookie-policy", "/cookies", "cookie notice")

_SUPPLEMENT_HINTS = (
    "supplement",
    "addendum",
    "regional",
    "state privacy",
    "state-privacy",
    "ccpa",
    "cpra",
    "gdpr",
    "notice at collection",
    "notice-at-collection",
    "notice of collection",
    "consumer privacy",
)

_HUB_HINTS = (
    "privacy center",
    "privacy-center",
    "privacy centre",
    "privacy-centre",
    "trust center",
    "trust-center",
    "legal",
    "compliance",
    "transparency",
    "/policies",
    "policies",
)

_EXCLUDED_HINTS = (
    "settings",
    "preferences",
    "consent",
    "choices",
    "do-not-sell",
    "do_not_sell",
    "opt-out",
    "opt_out",
    "manage",
    "delete",
    "request",
    "login",
    "signin",
    "sign-in",
    "portal",
)

_ASSET_SUFFIXES = (
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".ico", ".css", ".js",
    ".json", ".zip", ".gz", ".mp4", ".mp3", ".woff", ".woff2", ".ttf", ".eot",
)

_TRACKING_PARAMS = {
    "gclid", "fbclid", "mc_cid", "mc_eid", "_ga", "_gl", "utm_source",
    "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
    "utm_name", "utm_reader", "utm_referrer", "ref_src", "ref_url",
}

_LANGUAGE_CODES = {
    "en", "de", "fr", "es", "it", "nl", "pt", "pl", "ru", "ja", "ko", "zh",
    "ar", "tr", "sv", "da", "no", "nb", "fi", "cs", "sk", "hu", "ro", "bg",
    "el", "he", "hi", "id", "th", "vi", "uk", "ca", "hr", "sl", "et", "lv",
    "lt", "is", "ga", "cy", "fa", "ur", "ms", "tl", "sr", "mk", "sq", "az",
}

_REGION_NAMES = (
    "california|colorado|virginia|connecticut|utah|texas|oregon|montana|"
    "delaware|iowa|nebraska|new hampshire|new jersey|tennessee|minnesota|"
    "maryland|indiana|kentucky|rhode island|brazil|canada|australia|japan|"
    "india|singapore|south korea|china|switzerland|united kingdom|uk|"
    "eu|eea|european union"
)
_REGION_PATTERNS = (
    re.compile(
        r"\b(?:residents?|consumers?|users?|customers?) (?:of|in) "
        rf"({_REGION_NAMES})\b",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\b({_REGION_NAMES})(?: residents?)? privacy (?:notice|policy|statement)\b",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\bprivacy (?:notice|policy|statement) for ({_REGION_NAMES})\b",
        re.IGNORECASE,
    ),
)

_US_STATES = {
    "california", "colorado", "virginia", "connecticut", "utah", "texas",
    "oregon", "montana", "delaware", "iowa", "nebraska", "new hampshire",
    "new jersey", "tennessee", "minnesota", "maryland", "indiana", "kentucky",
    "rhode island",
}

_AUDIENCE_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("donor", ("donor", "donors", "donation", "donations", "giving", "fundrais", "philanthrop")),
    ("employee", ("employee", "employees", "staff", "workforce", "personnel", "internal", "careers", "human resources")),
    ("applicant", ("applicant", "applicants", "candidate", "candidates", "recruit", "recruitment", "job applicant", "job candidate")),
    ("merchant", ("merchant", "merchants", "seller", "sellers", "vendor", "vendors", "supplier", "suppliers", "business partners")),
    ("investor", ("investor", "investors", "shareholder", "shareholders")),
    ("children", ("children", "child", "kids", "student", "students", "minor", "minors", "school")),
    ("member", ("member", "members", "membership")),
)

_AUDIENCE_ALIASES = {
    "donor": "donor", "donors": "donor", "donation": "donor", "giving": "donor",
    "employee": "employee", "employees": "employee", "staff": "employee",
    "workforce": "employee", "internal": "employee",
    "applicant": "applicant", "applicants": "applicant", "candidate": "applicant",
    "candidates": "applicant", "job applicant": "applicant", "recruit": "applicant",
    "merchant": "merchant", "merchants": "merchant", "seller": "merchant",
    "sellers": "merchant", "vendor": "merchant", "vendors": "merchant",
    "supplier": "merchant", "suppliers": "merchant", "partner": "merchant",
    "partners": "merchant",
    "investor": "investor", "investors": "investor", "shareholder": "investor",
    "shareholders": "investor",
    "children": "children", "child": "children", "kids": "children",
    "student": "children", "students": "children", "minor": "children",
    "minors": "children", "school": "children",
    "member": "member", "members": "member", "membership": "member",
    "customer": "general", "customers": "general", "consumer": "general",
    "consumers": "general", "user": "general", "users": "general",
    "reader": "general", "readers": "general", "general": "general",
    "public": "general", "visitor": "general", "visitors": "general",
}

_RECOGNIZED_AUDIENCES = {"general", "donor", "employee", "applicant", "merchant", "investor", "children", "member"}

_SOURCE_RANK = {
    "direct": 5,
    "known_path": 4,
    "original_link": 4,
    "homepage_link": 4,
    "hub_link": 3,
    "sitemap": 2,
    "supplement_link": 1,
    "robots": 0,
}


@dataclass(frozen=True)
class Provenance:
    source: str
    label: str = ""
    chain: tuple[str, ...] = ()
    depth: int = 0
    hreflang: str = ""
    source_kind: str = "link"


@dataclass(frozen=True)
class LinkInfo:
    url: str
    label: str = ""
    rel: str = ""
    hreflang: str = ""


@dataclass(frozen=True)
class PageLinks:
    base_url: str
    html_lang: str
    links: tuple[LinkInfo, ...]


@dataclass(frozen=True)
class DocumentSignals:
    retrieval_state: str
    title: str = ""
    heading: str = ""
    html_lang: str = ""
    text_sample: str = ""
    cloaked: bool = False


@dataclass
class Evidence:
    document: PolicyDocument
    result: FetchResult | None
    signals: DocumentSignals


@dataclass(frozen=True)
class SitemapEntries:
    urls: tuple[str, ...] = ()
    sitemaps: tuple[str, ...] = ()


@dataclass(frozen=True)
class Classification:
    type: str
    audience: str
    product: str
    language: str
    stated_region: str
    external_host: bool
    ownership_evidence: str
    excluded: bool
    reason: str
    selection_reason: str


@dataclass
class DiscoveryResult:
    outcome: DiscoveryOutcome
    selected_url: str | None
    candidate_urls: list[str]
    budget: ScanBudget


@dataclass(frozen=True)
class RobotsRules:
    disallow: tuple[str, ...] = ()
    allow: tuple[str, ...] = ()
    sitemaps: tuple[str, ...] = ()

    def allowed(self, url: str) -> bool:
        path = urlsplit(url).path or "/"
        best_allow = -1
        best_disallow = -1
        for rule in self.allow:
            if _robots_match(rule, path):
                best_allow = max(best_allow, len(rule))
        for rule in self.disallow:
            if _robots_match(rule, path):
                best_disallow = max(best_disallow, len(rule))
        if best_disallow < 0:
            return True
        return best_allow >= best_disallow


Inspect = Callable[[str, Provenance], Awaitable[Evidence | None]]
LoadPage = Callable[[str, Provenance], Awaitable[Evidence | None]]
ParseHtml = Callable[[str, str], Awaitable[PageLinks]]
ParseSitemap = Callable[[str], Awaitable[SitemapEntries]]


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _bare_host(host: str) -> str:
    value = (host or "").lower().rstrip(".")
    return value[4:] if value.startswith("www.") else value


def _same_site(left: str, right: str) -> bool:
    first = _bare_host(left)
    second = _bare_host(right)
    if not first or not second:
        return False
    return first == second or first.endswith("." + second) or second.endswith("." + first)


def normalize_url(url: str) -> str:
    """Canonical candidate identity; fragments and tracking params are dropped."""
    value = (url or "").strip()
    if not value or len(value) > _MAX_URL_LENGTH:
        return ""
    try:
        parsed = urlsplit(value)
    except ValueError:
        return ""
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return ""
    host = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        return ""
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    query_pairs = [
        (key, value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        if key.lower() not in _TRACKING_PARAMS
    ]
    query = urlencode(sorted(query_pairs), doseq=True)
    return urlunsplit((scheme, host, path, query, ""))


def _is_asset(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return path.endswith(_ASSET_SUFFIXES)


def _has_hint(value: str, hints: tuple[str, ...]) -> bool:
    lowered = (value or "").lower()
    return any(hint in lowered for hint in hints)


def _has_privacy(value: str) -> bool:
    return _has_hint(value, _POLICY_HINTS) or bool(_PRIVACY_STRONG.search(value or ""))


def _has_terms(value: str) -> bool:
    return _has_hint(value, _TERMS_HINTS) or _has_hint(urlsplit(value).path, _TOS_URL_HINTS)


def _has_cookie(value: str) -> bool:
    return _has_hint(value, _COOKIE_HINTS)


def _is_hub_text(value: str) -> bool:
    return _has_hint(value, _HUB_HINTS)


def _is_excluded_link(value: str) -> bool:
    return _has_hint(value, _EXCLUDED_HINTS)


def _detect_audience(value: str) -> str:
    lowered = (value or "").lower()
    for audience, hints in _AUDIENCE_PATTERNS:
        if any(hint in lowered for hint in hints):
            return audience
    return "general"


def normalize_audience(value: str | None) -> str:
    lowered = (value or "").strip().lower()
    if not lowered:
        return "general"
    return _AUDIENCE_ALIASES.get(lowered, lowered)


def _detect_language(signals: DocumentSignals, provenance: Provenance, url: str) -> str:
    for raw in (provenance.hreflang, signals.html_lang):
        value = (raw or "").strip().lower()
        if not value or value == "x-default":
            continue
        primary = re.split(r"[-_]", value, maxsplit=1)[0]
        if primary in _LANGUAGE_CODES:
            return primary
    match = re.match(r"^/([a-z]{2})(?:-[a-z]{2})?/", urlsplit(url).path.lower())
    if match and match.group(1) in _LANGUAGE_CODES:
        return match.group(1)
    return ""


def _language_matches(left: str, right: str) -> bool:
    first = re.split(r"[-_]", (left or "").strip().lower(), maxsplit=1)[0]
    second = re.split(r"[-_]", (right or "").strip().lower(), maxsplit=1)[0]
    return bool(first and second and first == second)


def _detect_region(value: str) -> str:
    """Only explicit regional wording is retained; a TLD never implies law."""
    for pattern in _REGION_PATTERNS:
        match = pattern.search(value or "")
        if match:
            return _canonical_region(match.group(1))
    return ""


def _canonical_region(value: str) -> str:
    lowered = re.sub(r"\s+", " ", (value or "").strip().lower())
    if lowered in {"eu", "eea", "european union", "europe"}:
        return "EU/EEA"
    if lowered in {"uk", "united kingdom", "great britain", "britain"}:
        return "UK"
    if lowered in {"us", "usa", "united states", "united states of america"}:
        return "United States"
    return " ".join(word.capitalize() for word in lowered.split())


def _regions_match(candidate: str, context: str) -> bool:
    first = re.sub(r"[^a-z0-9]+", "", (candidate or "").lower())
    second = re.sub(r"[^a-z0-9]+", "", (context or "").lower())
    if not first or not second:
        return False
    if first == second or first in second or second in first:
        return True
    if first in _US_STATES and second in {"us", "usa", "unitedstates", "unitedstatesofamerica"}:
        return True
    if second in _US_STATES and first in {"us", "usa", "unitedstates", "unitedstatesofamerica"}:
        return True
    if first in {"eueea", "eu", "eea"} and second in {"eu", "eea", "europe", "europeanunion"}:
        return True
    if second in {"eueea", "eu", "eea"} and first in {"eu", "eea", "europe", "europeanunion"}:
        return True
    return False


def _has_policy_markers(text: str) -> bool:
    lowered = (text or "").lower()
    return len(lowered) >= 250 and any(marker in lowered for marker in _POLICY_MARKERS)


def _has_supplement(value: str) -> bool:
    return _has_hint(value, _SUPPLEMENT_HINTS)


def _is_policy_candidate_link(url: str, label: str) -> bool:
    combined = f"{url} {label}"
    path = urlsplit(url).path.lower()
    if _is_excluded_link(combined):
        return False
    if _is_asset(url) and not path.endswith(".pdf"):
        return False
    if _has_privacy(combined) or _has_cookie(combined):
        return True
    if _is_hub_text(combined) or _has_supplement(combined):
        return True
    return False


def _is_hub_link(link: LinkInfo) -> bool:
    combined = f"{link.url} {link.label}"
    if _is_excluded_link(combined) or _is_asset(link.url):
        return False
    if _has_privacy(link.url) and not _is_hub_text(link.label):
        return False
    return _is_hub_text(combined)


def _is_supplement_link(link: LinkInfo) -> bool:
    combined = f"{link.url} {link.label}"
    if _is_excluded_link(combined) or _is_asset(link.url):
        return False
    return _has_supplement(combined) or _has_cookie(combined)


def _robots_match(rule: str, path: str) -> bool:
    if not rule:
        return False
    if "*" not in rule and not rule.endswith("$"):
        return path.startswith(rule)
    anchored = rule.endswith("$")
    body = rule[:-1] if anchored else rule
    pattern = re.escape(body).replace(r"\*", ".*")
    expression = re.compile("^" + pattern + ("$" if anchored else ""))
    return expression.search(path) is not None


def parse_robots(text: str) -> RobotsRules:
    """Parse the wildcard group only; the page the user requested is separate."""
    groups: list[tuple[list[str], list[tuple[str, str]]]] = []
    agents: list[str] = []
    rules: list[tuple[str, str]] = []
    sitemaps: list[str] = []
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            if rules:
                groups.append((agents, rules))
                agents = []
                rules = []
            agents.append(value.lower())
        elif key in {"allow", "disallow"}:
            if agents and value:
                rules.append((key, value))
        elif key == "sitemap" and value:
            sitemaps.append(value)
    if agents and rules:
        groups.append((agents, rules))

    allow: list[str] = []
    disallow: list[str] = []
    for group_agents, group_rules in groups:
        if "*" not in group_agents:
            continue
        for directive, value in group_rules:
            if directive == "allow":
                allow.append(value)
            else:
                disallow.append(value)
    return RobotsRules(tuple(disallow), tuple(allow), tuple(sitemaps[:3]))


def extract_page_links(html_text: str, base_url: str) -> PageLinks:
    soup = BeautifulSoup(html_text or "", "html.parser")
    base_tag = soup.find("base", href=True)
    if base_tag is not None:
        base_url = urljoin(base_url, str(base_tag["href"]))
    html_lang = ""
    if soup.html is not None:
        html_lang = str(soup.html.get("lang") or "").strip()[:50]

    links: list[LinkInfo] = []
    seen: set[str] = set()

    def add(href: str, label: str, rel: str = "", hreflang: str = "") -> None:
        if len(links) >= _MAX_LINKS_PER_PAGE:
            return
        value = (href or "").strip()
        if not value or value.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            return
        absolute = urldefrag(urljoin(base_url, value))[0]
        normalized = normalize_url(absolute)
        if not normalized or normalized in seen:
            return
        seen.add(normalized)
        links.append(LinkInfo(normalized, (label or "").strip()[:300], rel, hreflang))

    for anchor in soup.find_all("a", href=True):
        label = anchor.get_text(" ", strip=True) or str(anchor.get("title") or "")
        rel = " ".join(str(item) for item in (anchor.get("rel") or []))
        hreflang = str(anchor.get("hreflang") or "").strip()[:50]
        add(str(anchor.get("href") or ""), label, rel, hreflang)

    for tag in soup.find_all("link", href=True):
        rel = " ".join(str(item).lower() for item in (tag.get("rel") or []))
        if "alternate" not in rel and not tag.get("hreflang"):
            continue
        hreflang = str(tag.get("hreflang") or "").strip()[:50]
        add(str(tag.get("href") or ""), "", rel, hreflang)

    return PageLinks(base_url, html_lang, tuple(links))


def parse_sitemap_xml(text: str) -> SitemapEntries:
    """Parse a sitemap without DTD/entity support or external fetching."""
    raw = (text or "")[:2_000_000]
    if not raw or re.search(r"<!DOCTYPE|<!ENTITY", raw, re.IGNORECASE):
        return SitemapEntries()
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return SitemapEntries()

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1].lower()

    root_name = local(root.tag)
    urls: list[str] = []
    sitemaps: list[str] = []
    target = sitemaps if root_name == "sitemapindex" else urls
    for element in root.iter():
        if len(target) >= _MAX_SITEMAP_LOCS:
            break
        if local(element.tag) != "loc" or not element.text:
            continue
        value = element.text.strip()
        if value and len(value) <= _MAX_URL_LENGTH:
            target.append(value)
    return SitemapEntries(tuple(urls), tuple(sitemaps))


def _source_description(provenance: Provenance) -> str:
    label = f" (link label: {provenance.label})" if provenance.label else ""
    return f"{provenance.source}{label}"


def _ownership_for(url: str, provenance: Provenance, start_url: str) -> tuple[bool, str]:
    external = not _same_site(_host(url), _host(start_url))
    chain_rooted = any(_same_site(_host(entry), _host(start_url)) for entry in provenance.chain)
    if external:
        if chain_rooted:
            immediate = provenance.chain[-1] if provenance.chain else "a target-site page"
            return True, f"Cross-domain policy reached through a target-site link chain; immediate source: {immediate}."
        return True, "Cross-domain policy without a target-site linkage chain."
    return False, "Hosted on the requested site's domain."


def classify_document(
    document_url: str,
    signals: DocumentSignals,
    provenance: Provenance,
    context: PolicyContext,
    *,
    start_url: str,
) -> Classification:
    scope = " ".join(
        part for part in (
            document_url,
            provenance.label,
            signals.title,
            signals.heading,
            provenance.hreflang,
            signals.html_lang,
        ) if part
    )
    scope_lower = scope.lower()
    body = signals.text_sample or ""
    audience = _detect_audience(scope_lower)
    context_audience = normalize_audience(context.audience)
    language = _detect_language(signals, provenance, document_url)
    region = _detect_region(scope_lower)
    external, ownership = _ownership_for(document_url, provenance, start_url)
    product = ""
    if context.product:
        tokens = [token for token in re.split(r"[^a-z0-9]+", context.product.lower()) if len(token) >= 3]
        if tokens and all(token in scope_lower for token in tokens):
            product = context.product.strip()

    privacy_signal = _has_privacy(scope_lower)
    marker_signal = _has_policy_markers(body)
    terms_signal = _has_terms(scope_lower)
    cookie_signal = _has_cookie(scope_lower)
    hub_signal = _is_hub_text(scope_lower) and not privacy_signal
    supplement_signal = _has_supplement(scope_lower) or bool(region)

    if terms_signal and not privacy_signal:
        doc_type = "terms"
    elif cookie_signal:
        doc_type = "cookie_policy"
    elif hub_signal:
        doc_type = "legal_hub"
    elif supplement_signal:
        doc_type = "privacy_supplement"
    elif audience != "general":
        doc_type = "audience_notice" if privacy_signal else "unknown"
    elif privacy_signal and marker_signal:
        doc_type = "privacy_policy"
    else:
        doc_type = "unknown"

    reason = ""
    excluded = False
    if signals.retrieval_state != "retrieved":
        excluded = True
        reason = "The candidate was not retrieved as a readable policy document."
    elif signals.cloaked:
        excluded = True
        reason = "Hidden or cloaked content was detected; the document was not selected."
    elif external and not any(_same_site(_host(entry), _host(start_url)) for entry in provenance.chain):
        excluded = True
        reason = "Cross-domain policy candidate lacks a target-site linkage chain."
    elif audience != "general" and audience != context_audience:
        excluded = True
        reason = (
            f"Audience-specific {audience} notice; the scan context is {context_audience}."
        )
    elif region and context.region and not _regions_match(region, context.region):
        excluded = True
        reason = (
            f"Regional document for {region}; the scan context states {context.region}."
        )
    elif language and context.language and not _language_matches(language, context.language):
        excluded = True
        reason = (
            f"Document language '{language}' does not match the scan language '{context.language}'."
        )
    elif doc_type == "terms":
        excluded = True
        reason = "Terms or another legal page, not a main privacy policy."
    elif doc_type == "cookie_policy":
        excluded = True
        reason = "Cookie policy, not a main privacy policy."
    elif doc_type == "legal_hub":
        excluded = True
        reason = "Legal hub page; it is used for discovery, not selected as a policy."
    elif doc_type == "unknown":
        excluded = True
        reason = "The retrieved page did not contain enough privacy-policy text to classify it."
    elif region and not context.region:
        # A regional notice is not silently applied to an unspecified audience.
        reason = (
            f"Regional document for {region}; provide the scan region to establish applicability."
        )

    if not excluded and doc_type in {"privacy_policy", "audience_notice"}:
        selection_reason = (
            "Main privacy policy candidate with a general audience."
            if audience == "general"
            else f"Explicit {audience} audience notice matching the scan context."
        )
        if region:
            selection_reason += f" Stated regional scope: {region}."
    elif not excluded and doc_type == "privacy_supplement":
        selection_reason = (
            "Regional or product-specific privacy supplement; it is not a replacement for the main policy."
        )
    else:
        selection_reason = ""

    return Classification(
        type=doc_type,
        audience=audience,
        product=product,
        language=language,
        stated_region=region,
        external_host=external,
        ownership_evidence=ownership,
        excluded=excluded,
        reason=reason,
        selection_reason=selection_reason,
    )


def _preliminary_score(url: str, provenance: Provenance) -> tuple:
    combined = f"{url} {provenance.label}".lower()
    path = urlsplit(url).path.lower()
    return (
        _SOURCE_RANK.get(provenance.source_kind, 0),
        2 if _has_privacy(combined) else 1 if _is_hub_text(combined) or _has_supplement(combined) else 0,
        2 if "privacy-policy" in path or "/privacy" in path else 0,
        -len(url),
    )


def _rank_tuple(evidence: Evidence, provenance: Provenance, context: PolicyContext) -> tuple:
    document = evidence.document
    path = urlsplit(document.requested_url).path.lower()
    context_audience = normalize_audience(context.audience)
    audience_rank = (
        3 if document.type == "audience_notice" and normalize_audience(document.audience) == context_audience
        else 2 if document.type == "privacy_policy"
        else 1
    )
    product_rank = 1 if context.product and document.product else 0
    source_rank = _SOURCE_RANK.get(provenance.source_kind, 0)
    same_site_rank = 0 if document.external_host else 1
    path_rank = 2 if "privacy-policy" in path else 1 if "/privacy" in path or "privacy-notice" in path else 0
    return (audience_rank, product_rank, source_rank, same_site_rank, path_rank, -len(document.requested_url))


def _scope_bucket(evidence: Evidence, context: PolicyContext) -> tuple:
    document = evidence.document
    return (
        document.type,
        normalize_audience(document.audience),
        document.stated_region.strip().lower(),
        bool(context.product and document.product),
    )


def _is_eligible_main(evidence: Evidence, context: PolicyContext) -> bool:
    document = evidence.document
    if document.retrieval_state != "retrieved" or document.applicability == "excluded":
        return False
    context_audience = normalize_audience(context.audience)
    if document.type == "privacy_policy":
        if document.stated_region:
            return False
        return document.audience in {"general", "unknown", ""}
    if document.type == "audience_notice":
        return normalize_audience(document.audience) == context_audience
    return False


async def discover_policies(
    start_url: str,
    context: PolicyContext,
    *,
    inspect: Inspect,
    load_page: LoadPage,
    parse_html: ParseHtml,
    parse_sitemap: ParseSitemap,
    original: Evidence | None,
    budget: ScanBudget,
) -> DiscoveryResult:
    """Run the bounded graph and return candidates, a selection, or a reason."""
    outcome = DiscoveryOutcome()
    start_url = normalize_url(start_url) or start_url
    parsed = urlsplit(start_url)
    start_host = _host(start_url)
    if parsed.scheme not in ("http", "https") or not start_host:
        outcome.state = "not_found"
        outcome.limitations = ["The target is not a valid HTTP(S) URL."]
        return DiscoveryResult(outcome, None, [], budget)

    origin = urlunsplit((parsed.scheme, parsed.netloc, "/", "", ""))
    context_audience = normalize_audience(context.audience)
    budget.note(
        "Discovery is bounded to 40 candidate URLs, 60 outbound requests (including redirects and retries), "
        "3 sitemap documents, and a 90-second deadline."
    )
    budget.note(
        "Applicability is ranked from document titles, URLs, link labels, stated audience/region/language, "
        "and target-site linkage; it is not a legal determination."
    )
    budget.note(
        "Cookie policies, terms, audience notices, and regional/product supplements are classified "
        "separately and do not replace a main privacy policy."
    )
    budget.note(
        "JavaScript-rendered pages and PDFs are not analyzed in this phase; PDF candidates are reported as unsupported."
    )
    if context.audience and context_audience not in _RECOGNIZED_AUDIENCES:
        budget.note(
            f"The supplied audience '{context.audience}' is not a recognized scope; only recognized "
            "audience notices were compared."
        )
    if context.product:
        budget.note(
            "Product scope is matched by textual overlap; candidates without an explicit product label remain unverified."
        )

    candidates: dict[str, Provenance] = {}
    evidence_by_url: dict[str, Evidence] = {}
    page_links: dict[str, PageLinks] = {}
    inspected: set[str] = set()
    sources: dict[str, Provenance] = {}

    if original is not None:
        original_key = normalize_url(original.document.requested_url) or start_url
        evidence_by_url[original_key] = original
        sources[original_key] = Provenance(
            "direct request", chain=(start_url,), depth=0, source_kind="direct"
        )

    robots = RobotsRules()
    robots_url = urljoin(origin, "robots.txt")
    try:
        robots_evidence = await load_page(
            robots_url,
            Provenance("robots.txt", chain=(start_url, robots_url), depth=1, source_kind="robots"),
        )
    except asyncio.CancelledError:
        raise
    except CanaryDetectedError:
        raise
    except TimeoutError:
        raise
    except Exception:
        robots_evidence = None
    if robots_evidence is not None and robots_evidence.result is not None:
        robots = parse_robots(robots_evidence.result.html)

    def robots_allows(url: str) -> bool:
        if url == start_url or not _same_site(_host(url), start_host):
            return True
        if robots.allowed(url):
            return True
        budget.note("robots.txt disallowed one or more discovered URLs; they were not fetched.")
        return False

    def register(url: str, provenance: Provenance, *, allow_external: bool = True, explicit: bool = False) -> str | None:
        normalized = normalize_url(url)
        if not normalized or len(normalized) > _MAX_URL_LENGTH:
            return None
        if not explicit and not _is_policy_candidate_link(normalized, provenance.label):
            return None
        if not allow_external and not _same_site(_host(normalized), start_host):
            return None
        if not robots_allows(normalized):
            return None
        if normalized in candidates:
            if _SOURCE_RANK.get(provenance.source_kind, 0) > _SOURCE_RANK.get(
                candidates[normalized].source_kind, 0
            ):
                candidates[normalized] = provenance
            return normalized
        if not budget.reserve_candidate():
            return None
        candidates[normalized] = provenance
        return normalized

    async def load_links(url: str, provenance: Provenance, *, as_candidate: bool) -> Evidence | None:
        normalized = normalize_url(url) or url
        evidence = evidence_by_url.get(normalized)
        if as_candidate:
            try:
                fresh = await inspect(normalized, provenance)
            except asyncio.CancelledError:
                raise
            except CanaryDetectedError:
                raise
            except TimeoutError:
                raise
            except Exception:
                budget.note("A candidate retrieval failed before classification.")
                fresh = None
            if fresh is not None:
                evidence = fresh
        elif evidence is None:
            try:
                evidence = await load_page(normalized, provenance)
            except asyncio.CancelledError:
                raise
            except CanaryDetectedError:
                raise
            except TimeoutError:
                raise
            except Exception:
                budget.note("A discovery page could not be retrieved; the search continued with other sources.")
                evidence = None
        if evidence is None:
            return None
        key = normalize_url(evidence.document.requested_url) or normalized
        evidence_by_url[key] = evidence
        sources[key] = provenance
        if evidence.result is not None and key not in page_links:
            try:
                page_links[key] = await parse_html(
                    evidence.result.html,
                    evidence.result.final_url or evidence.document.requested_url,
                )
            except asyncio.CancelledError:
                raise
            except TimeoutError:
                raise
            except Exception:
                budget.note("A retrieved discovery page could not be parsed for outbound links.")
        return evidence

    def apply_classification(evidence: Evidence, provenance: Provenance) -> None:
        document = evidence.document
        classification = classify_document(
            document.requested_url,
            evidence.signals,
            provenance,
            context,
            start_url=start_url,
        )
        document.type = classification.type  # type: ignore[assignment]
        document.audience = classification.audience
        document.product = classification.product
        document.language = classification.language
        document.stated_region = classification.stated_region
        document.external_host = classification.external_host
        document.ownership_evidence = classification.ownership_evidence
        document.discovery_source = _source_description(provenance)
        document.discovery_chain = list(provenance.chain)
        document.link_label = provenance.label
        if classification.excluded:
            document.applicability = "excluded"
            if not document.rejection_reason:
                document.rejection_reason = classification.reason
        else:
            document.applicability = "unverified"
            document.selection_reason = classification.selection_reason

    async def inspect_batch(limit: int) -> None:
        pending = [
            url for url in sorted(
                (item for item in candidates if item not in inspected),
                key=lambda value: _preliminary_score(value, candidates[value]),
                reverse=True,
            )
            if url not in inspected
        ][:limit]
        for offset in range(0, len(pending), 4):
            if budget.attempts >= budget.max_attempts:
                return
            batch = pending[offset:offset + 4]
            results = await asyncio.gather(
                *(load_links(url, candidates[url], as_candidate=True) for url in batch),
                return_exceptions=True,
            )
            for url, result in zip(batch, results):
                inspected.add(url)
                if isinstance(result, asyncio.CancelledError):
                    raise result
                if isinstance(result, CanaryDetectedError):
                    raise result
                if isinstance(result, TimeoutError):
                    raise result
                if isinstance(result, Exception):
                    budget.note("A candidate retrieval failed before classification.")
                    continue
                if result is not None:
                    apply_classification(result, candidates[url])

    # Round 1: requested page, homepage, common paths, direct links. The
    # explicitly requested page is always registered so an opaque policy URL is
    # classified later; an ordinary page is excluded, never analyzed as policy.
    requested = normalize_url(start_url)
    start_provenance = Provenance(
        "direct request", chain=(start_url,), depth=0, source_kind="direct"
    )
    if original is not None:
        original_key = normalize_url(original.document.requested_url) or start_url
        evidence_by_url[original_key] = original
        sources[original_key] = start_provenance
    await load_links(start_url, start_provenance, as_candidate=False)
    register(start_url, start_provenance, explicit=True)
    if requested in evidence_by_url:
        sources[requested] = start_provenance

    homepage_prov = Provenance(
        "homepage", chain=(start_url, origin), depth=1, source_kind="homepage_link"
    )
    if requested != normalize_url(origin):
        await load_links(origin, homepage_prov, as_candidate=False)

    for path in _COMMON_PATHS:
        register(urljoin(origin, path.lstrip("/")), Provenance(
            "common privacy path", chain=(start_url, origin), depth=1, source_kind="known_path"
        ))

    for page_url, links in list(page_links.items()):
        is_homepage = normalize_url(page_url) == normalize_url(origin)
        for link in links.links:
            if not _is_policy_candidate_link(link.url, link.label):
                continue
            if _is_hub_link(link) and not _has_privacy(link.url):
                continue
            chain = (start_url, page_url)
            source_kind = "homepage_link" if is_homepage else "original_link"
            source = "link on the homepage" if is_homepage else "link on the requested page"
            register(link.url, Provenance(
                source, link.label, chain=chain, depth=1, hreflang=link.hreflang,
                source_kind=source_kind,
            ))
    await inspect_batch(8)

    # Round 2: legal/privacy hubs and localized links.
    hub_links: list[LinkInfo] = []
    hub_seen: set[str] = set()
    for links in page_links.values():
        for link in links.links:
            if not _is_hub_link(link):
                continue
            if not _same_site(_host(link.url), start_host):
                continue
            if link.url in hub_seen:
                continue
            hub_seen.add(link.url)
            hub_links.append(link)
    hub_links.sort(key=lambda link: link.url)
    hub_links.sort(
        key=lambda link: _preliminary_score(
            link.url, Provenance("hub", link.label, source_kind="hub_link")
        ),
        reverse=True,
    )
    for link in hub_links[:2]:
        hub_url = normalize_url(link.url)
        if not hub_url:
            continue
        hub_evidence = await load_links(
            hub_url,
            Provenance("legal hub", link.label, chain=(start_url, hub_url), depth=2, source_kind="hub_link"),
            as_candidate=False,
        )
        if hub_evidence is None:
            continue
        hub_page = page_links.get(normalize_url(hub_evidence.document.requested_url) or hub_url)
        if hub_page is None:
            continue
        for child in hub_page.links:
            if not _is_policy_candidate_link(child.url, child.label):
                continue
            if _is_hub_link(child) and not _has_privacy(child.url):
                continue
            register(child.url, Provenance(
                "link on a legal hub", child.label,
                chain=(start_url, hub_url), depth=2,
                hreflang=child.hreflang, source_kind="hub_link",
            ))
    await inspect_batch(10)

    # Round 3: sitemap declarations in robots.txt and bounded sitemap indexes.
    sitemap_queue: list[str] = []
    for declared in robots.sitemaps:
        resolved = urljoin(origin, declared)
        if normalize_url(resolved):
            sitemap_queue.append(resolved)
    if not sitemap_queue:
        sitemap_queue.append(urljoin(origin, "sitemap.xml"))
    sitemap_seen: set[str] = set()
    sitemap_fetched = 0
    while sitemap_queue and sitemap_fetched < 3:
        sitemap_url = sitemap_queue.pop(0)
        normalized_sitemap = normalize_url(sitemap_url)
        if not normalized_sitemap or normalized_sitemap in sitemap_seen:
            continue
        if not robots_allows(normalized_sitemap):
            continue
        sitemap_seen.add(normalized_sitemap)
        if not budget.reserve_sitemap():
            break
        sitemap_fetched += 1
        evidence = await load_links(
            normalized_sitemap,
            Provenance("sitemap", chain=(start_url, normalized_sitemap), depth=2, source_kind="sitemap"),
            as_candidate=False,
        )
        if evidence is None or evidence.result is None:
            budget.note("A sitemap document could not be retrieved; discovery continued with other sources.")
            continue
        try:
            entries = await parse_sitemap(evidence.result.html)
        except asyncio.CancelledError:
            raise
        except TimeoutError:
            raise
        except Exception:
            budget.note("A sitemap document could not be parsed; its URLs were not used.")
            continue
        for child in entries.sitemaps:
            if len(sitemap_queue) < 8:
                sitemap_queue.append(urljoin(evidence.result.final_url or normalized_sitemap, child))
        for loc in entries.urls:
            if not _is_policy_candidate_link(loc, ""):
                continue
            if _is_hub_text(loc) and not _has_privacy(loc):
                continue
            register(loc, Provenance(
                "sitemap declaration", chain=(start_url, normalized_sitemap), depth=2, source_kind="sitemap"
            ))
    if sitemap_fetched == 0:
        budget.note("No sitemap could be retrieved; discovery relied on links and common paths.")
    await inspect_batch(6)

    # Round 4: supplements linked from the best-supported main policy.
    provisional = sorted(
        (
            (evidence, sources.get(normalize_url(evidence.document.requested_url), Provenance("")))
            for evidence in evidence_by_url.values()
            if evidence.result is not None and _is_eligible_main(evidence, context)
        ),
        key=lambda pair: (pair[0].document.requested_url,),
    )
    provisional.sort(key=lambda pair: _rank_tuple(pair[0], pair[1], context), reverse=True)
    if provisional:
        selected_evidence, selected_source = provisional[0]
        selected_key = normalize_url(selected_evidence.document.requested_url)
        links = page_links.get(selected_key)
        if links is not None and selected_source.depth + 1 <= MAX_SUPPLEMENT_DEPTH + MAX_DISCOVERY_DEPTH:
            for link in links.links:
                if not _is_supplement_link(link):
                    continue
                register(link.url, Provenance(
                    "supplement link on the selected policy", link.label,
                    chain=(start_url, selected_evidence.document.requested_url),
                    depth=selected_source.depth + 1,
                    hreflang=link.hreflang, source_kind="supplement_link",
                ))
            await inspect_batch(3)

    # Deduplicate identical content while retaining both provenance records.
    retrieved = [
        evidence for evidence in evidence_by_url.values()
        if evidence.document.retrieval_state == "retrieved" and evidence.result is not None
    ]
    kept_hashes: dict[str, Evidence] = {}
    for evidence in sorted(
        retrieved,
        key=lambda item: _rank_tuple(
            item, sources.get(normalize_url(item.document.requested_url), Provenance("")), context
        ),
        reverse=True,
    ):
        content_hash = evidence.document.content_hash
        if not content_hash:
            continue
        previous = kept_hashes.get(content_hash)
        if previous is None:
            kept_hashes[content_hash] = evidence
        else:
            evidence.document.applicability = "excluded"
            evidence.document.rejection_reason = (
                f"Duplicate document content already considered at {previous.document.requested_url}."
            )

    main_candidates = sorted(
        (
            (evidence, sources.get(normalize_url(evidence.document.requested_url), Provenance("")))
            for evidence in retrieved if _is_eligible_main(evidence, context)
        ),
        key=lambda pair: (pair[0].document.requested_url,),
    )
    main_candidates.sort(key=lambda pair: _rank_tuple(pair[0], pair[1], context), reverse=True)

    selected_evidence: Evidence | None = None
    selected_url: str | None = None
    ambiguous: list[Evidence] = []
    if len(main_candidates) >= 2:
        top_bucket = _scope_bucket(main_candidates[0][0], context)
        competing = [
            evidence for evidence, _ in main_candidates[1:]
            if _scope_bucket(evidence, context) == top_bucket
            and evidence.document.content_hash != main_candidates[0][0].document.content_hash
        ]
        if competing:
            ambiguous = [main_candidates[0][0], *competing]
            outcome.state = "selection_needed"
            for evidence in ambiguous:
                evidence.document.selection_reason = (
                    "Plausible main policy; competing policies remain, so user selection is required."
                )
                evidence.document.rejection_reason = (
                    "Not selected automatically because another plausible main policy remains."
                )
        else:
            selected_evidence = main_candidates[0][0]
    elif main_candidates:
        selected_evidence = main_candidates[0][0]

    if selected_evidence is not None:
        selected_evidence.document.selected = True
        selected_evidence.document.rejection_reason = ""
        if not selected_evidence.document.selection_reason:
            selected_evidence.document.selection_reason = (
                "Best-supported main privacy policy within the discovery limits."
            )
        selected_url = selected_evidence.document.requested_url
        budget.reserve_selected()
        outcome.state = "partial" if budget.limited else "located"
        outcome.selected_document_ids = [selected_evidence.document.document_id]
    elif outcome.state != "selection_needed":
        supplements = [
            evidence for evidence in retrieved
            if evidence.document.type == "privacy_supplement"
            and evidence.document.applicability != "excluded"
        ]
        if supplements:
            outcome.state = "selection_needed"
            for evidence in supplements:
                if not evidence.document.selection_reason:
                    evidence.document.selection_reason = (
                        "Only a regional or product supplement was located; confirm that it applies."
                    )
                if not evidence.document.rejection_reason:
                    evidence.document.rejection_reason = (
                        "No main privacy policy was selected automatically."
                    )
        else:
            states = {evidence.document.retrieval_state for evidence in evidence_by_url.values()}
            if "rendering_required" in states:
                outcome.state = "rendering_required"
            elif "blocked" in states:
                outcome.state = "blocked"
            elif budget.limited or "unsupported" in states or "too_large" in states or "failed" in states:
                outcome.state = "partial"
            else:
                outcome.state = "not_found"

    for evidence in evidence_by_url.values():
        document = evidence.document
        if normalize_url(document.requested_url) not in candidates:
            continue
        if document.selected:
            continue
        if not document.rejection_reason and not document.selection_reason:
            document.rejection_reason = (
                "Not selected by the deterministic applicability ranking within the discovery limits."
            )

    uninspected = [url for url in candidates if url not in inspected]
    if uninspected:
        budget.note(
            f"{len(uninspected)} discovered candidate URLs were not inspected within the bounded search."
        )
    outcome.limitations = list(budget.limitations)
    candidate_urls = [
        document.requested_url
        for document in (evidence.document for evidence in evidence_by_url.values())
        if normalize_url(document.requested_url) in candidates
    ]
    return DiscoveryResult(outcome, selected_url, candidate_urls, budget)
