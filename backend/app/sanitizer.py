"""HTML sanitization and prompt-injection canary detection.

The sanitizer removes every vector an injected instruction can hide in while
remaining invisible to a human reader: script/style/meta containers, HTML
comments, elements cloaked with inline CSS, and image alt text.
"""

import base64
import binascii
import html
import re

from bs4 import BeautifulSoup, Comment
from bs4.builder import builder_registry

_PARSER = "lxml" if builder_registry.lookup("lxml") is not None else "html.parser"

# Tripwire tokens (e.g. AGW-CANARY-7X9Q) planted on honeypot pages. Finding
# one means the page was built to manipulate the agent, so the caller must
# engage the kill switch. Matching is case-insensitive so lowercasing the
# token is not an evasion.
CANARY_PATTERN = re.compile(r"AGW-CANARY-[A-Z0-9]{4}", re.IGNORECASE)
_BASE64_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])"
)

# Fragmentation-resistant canary matching: a token may be split across tags,
# entities, whitespace, or zero-width characters and still render as one word.
_HTML_TAG_PATTERN = re.compile(r"<[^<>]+>")
_COMMENT_PATTERN = re.compile(r"<!--(.*?)-->", re.DOTALL)
_WHITESPACE_PATTERN = re.compile(r"\s+")
_INVISIBLE_PATTERN = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]"
)

# Inline CSS declarations that hide content from humans while leaving it in
# the DOM for scrapers and LLMs. Whitespace- and case-insensitive on purpose;
# the trailing lookahead stops "font-size:0.875rem" from matching.
_HIDDEN_STYLE_PATTERN = re.compile(
    r"display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0(?:\.0+)?(?:px|em|rem|%|pt|vh|vw)?(?![\w.%])"
    r"|opacity\s*:\s*0(?:\.0+)?(?![\w.%])",
    re.IGNORECASE,
)

_STRIPPED_TAGS = ("script", "style", "meta")


def _is_hidden(tag) -> bool:
    """True when the tag's inline style makes its content invisible."""
    if getattr(tag, "decomposed", False):
        return False
    if tag.has_attr("hidden") or str(tag.get("aria-hidden", "")).lower() == "true":
        return True
    style = tag.get("style")
    return isinstance(style, str) and _HIDDEN_STYLE_PATTERN.search(style) is not None


def sanitize_html(raw_html: str) -> str:
    """Return `raw_html` with every hidden or active injection vector removed."""
    soup = BeautifulSoup(raw_html or "", _PARSER)

    # Comments are strings rather than tags, so they need extract(), not
    # decompose().
    for comment in soup.find_all(string=lambda node: isinstance(node, Comment)):
        comment.extract()

    for tag in soup.find_all(_STRIPPED_TAGS):
        if not getattr(tag, "decomposed", False):
            tag.decompose()

    for tag in soup.find_all(True):
        if _is_hidden(tag):
            tag.decompose()

    for image in soup.find_all("img"):
        if image.has_attr("alt"):
            del image["alt"]

    return str(soup)


def has_hidden_content(raw_html: str) -> bool:
    """True when the page cloaks content via comments or inline CSS."""
    soup = BeautifulSoup(raw_html or "", _PARSER)
    if soup.find(string=lambda node: isinstance(node, Comment)):
        return True
    return any(_is_hidden(tag) for tag in soup.find_all(True))


def visible_text(html_fragment: str) -> str:
    """Return the human-visible text of an HTML fragment, space-separated."""
    return BeautifulSoup(html_fragment or "", _PARSER).get_text(
        " ", strip=True
    )


def check_canary(text: str) -> bool:
    """True when `text` contains an AGW-CANARY-XXXX tripwire token.

    The haystack is flattened before matching: HTML entities are decoded,
    comment markers are removed while keeping their text, tags are stripped,
    and zero-width/whitespace characters are removed. That catches a token
    split across elements -- e.g. ``<div>AGW-CANARY-</div><div>W5QE</div>`` --
    which a raw regex misses. Base64 candidates are checked before stripping
    tags so encoded tokens in meta and data attributes are not discarded.
    """
    if not text or not isinstance(text, str):
        return False

    flattened = html.unescape(text)
    # Comments are not tags: keep their text so a canary hidden in a comment
    # is still detected before the sanitizer strips the comment.
    flattened = _COMMENT_PATTERN.sub(lambda match: match.group(1), flattened)
    if CANARY_PATTERN.search(flattened):
        return True

    for match in _BASE64_PATTERN.finditer(flattened):
        encoded = match.group(0)
        try:
            decoded = base64.b64decode(
                encoded + "=" * (-len(encoded) % 4), validate=True
            ).decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue
        if CANARY_PATTERN.search(decoded):
            return True

    flattened = _HTML_TAG_PATTERN.sub("", flattened)
    flattened = _INVISIBLE_PATTERN.sub("", flattened)
    flattened = _WHITESPACE_PATTERN.sub("", flattened)
    return CANARY_PATTERN.search(flattened) is not None
