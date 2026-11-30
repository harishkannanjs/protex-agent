"""Section-aware main-content extraction for policy analysis.

Keep substantive sibling and footer clauses, selecting heading-led excerpts
by privacy relevance rather than taking only the first 60k characters. Large
individual sections are split before ranking.

A single BeautifulSoup parse is used per call. When lxml is installed it is
selected automatically; otherwise the stdlib parser keeps the service working.
"""

from __future__ import annotations

import re

from bs4 import BeautifulSoup, Comment, NavigableString, Tag

from .models import CanonicalDocument, PolicySection

try:  # C parser: typically 10-50x faster than html.parser on large pages.
    import lxml  # noqa: F401

    _PARSER = "lxml"
except ImportError:  # pragma: no cover - depends on the deployment image
    _PARSER = "html.parser"

# Bound the prompt: a 2 MB page can yield hundreds of thousands of characters
# of boilerplate. 60k chars keeps full policies while protecting latency and
# token spend.
MAX_TEXT_CHARS = 60_000

_DROP_TAGS = (
    "script",
    "style",
    "noscript",
    "template",
    "svg",
    "iframe",
    "canvas",
    "nav",
    "form",
)
_HEADING_TAGS = ("h1", "h2", "h3", "h4")

# Sections that carry commercially important policy language. These are used
# to rank sections when the document exceeds the prompt budget and to recover
# sibling clauses outside a dominant <main>.
_SIGNAL_WORDS = (
    "share",
    "sharing",
    "sell",
    "selling",
    "sale",
    "third part",
    "third-party",
    "retain",
    "retention",
    "transfer",
    "advertis",
    "track",
    "children",
    "rights",
    "opt-out",
    "opt out",
    "disclose",
    "personal data",
    "personal information",
)

_WHITESPACE_PATTERN = re.compile(r"\s+")

# Inline CSS declarations that hide content from humans while leaving it in
# the DOM for scrapers and LLMs. The trailing lookahead stops
# "font-size:0.875rem" from matching.
_HIDDEN_STYLE_PATTERN = re.compile(
    r"display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0(?:\.0+)?(?:px|em|rem|%|pt|vh|vw)?(?![\w.%])"
    r"|opacity\s*:\s*0(?:\.0+)?(?![\w.%])",
    re.IGNORECASE,
)


def _prune(soup: BeautifulSoup) -> None:
    """Remove containers that never hold policy prose."""
    for tag in soup.find_all(_DROP_TAGS):
        if not getattr(tag, "decomposed", False):
            tag.decompose()
    for comment in soup.find_all(
        string=lambda node: isinstance(node, Comment)
    ):
        comment.extract()
    for tag in soup.find_all(attrs={"role": "navigation"}):
        if not getattr(tag, "decomposed", False):
            tag.decompose()
    for tag in soup.find_all(attrs={"aria-hidden": "true"}):
        if not getattr(tag, "decomposed", False):
            tag.decompose()
    for tag in soup.find_all(hidden=True):
        if not getattr(tag, "decomposed", False):
            tag.decompose()
    for tag in soup.find_all(style=True):
        if getattr(tag, "decomposed", False):
            continue
        style = tag.get("style")
        if (
            isinstance(style, str)
            and _HIDDEN_STYLE_PATTERN.search(style) is not None
            and not getattr(tag, "decomposed", False)
        ):
            tag.decompose()

    # A footer/aside may contain the actual legal prose. Remove it only when
    # it has no policy signals and would not discard a substantial body block.
    body_text_length = len(_node_text(soup.body or soup))
    visited: set[int] = set()
    for tag in soup.find_all(("footer", "aside")):
        if id(tag) in visited or getattr(tag, "decomposed", False):
            continue
        # Only measure each subtree once, even with deeply nested asides.
        visited.update(id(node) for node in tag.find_all(("footer", "aside")))
        text = _node_text(tag)
        if _signal_score(text) == 0 and len(text) < body_text_length * 0.3:
            tag.decompose()


def _node_text(node) -> str:
    return _WHITESPACE_PATTERN.sub(" ", node.get_text(" ", strip=True)).strip()


def _signal_score(text: str) -> int:
    lowered = text.lower()
    # Repeated definitions must not outrank a single late sale/sharing clause.
    return sum(
        (1 if word in {"personal data", "personal information"} else 4)
        for word in _SIGNAL_WORDS if word in lowered
    )


def _sections(container) -> list[str]:
    """One bounded traversal, including prose before the first heading."""
    sections: list[str] = []
    parts: list[str] = []
    for element in container.descendants:
        if isinstance(element, Tag) and element.name in _HEADING_TAGS:
            if parts:
                sections.append(_WHITESPACE_PATTERN.sub(" ", " ".join(parts)).strip())
                parts = []
        elif isinstance(element, NavigableString) and not isinstance(element, Comment):
            text = str(element).strip()
            if text:
                parts.append(text)
    if parts:
        sections.append(_WHITESPACE_PATTERN.sub(" ", " ".join(parts)).strip())
    return sections


def _select_sections(container, fallback_text: str) -> str:
    """Keep the most privacy-relevant sections within the character budget."""
    if len(fallback_text) <= MAX_TEXT_CHARS:
        return fallback_text

    # Bound each selectable excerpt so an oversized section cannot be skipped
    # wholesale. Prefer word boundaries while retaining even unbroken strings.
    sections: list[str] = []
    for section in _sections(container):
        start = 0
        while start < len(section):
            end = min(start + 4_000, len(section))
            if end < len(section):
                boundary = section.rfind(" ", start + 2_000, end)
                if boundary != -1:
                    end = boundary
            sections.append(section[start:end].strip())
            start = end

    ranked = sorted(
        enumerate(sections),
        key=lambda pair: (-_signal_score(pair[1]), pair[0]),
    )
    selected: list[tuple[int, str]] = []
    budget = MAX_TEXT_CHARS
    for index, section in ranked:
        separator = 2 if selected else 0
        available = budget - separator
        if available <= 0:
            break
        excerpt = section[:available]
        selected.append((index, excerpt))
        budget -= len(excerpt) + separator

    if not selected:
        return sections[0][:MAX_TEXT_CHARS]

    selected.sort(key=lambda pair: pair[0])
    return "\n\n".join(section for _, section in selected)


def extract_main_text(html_text: str) -> str:
    """Return the human-readable main text of ``html_text``, capped for the LLM."""
    if not html_text or not html_text.strip():
        return ""

    soup = BeautifulSoup(html_text, _PARSER)
    _prune(soup)

    body = soup.body or soup
    body_text = _node_text(body)
    if not body_text:
        return ""

    # Do not prefer <main>: privacy clauses frequently live in its siblings.
    return _select_sections(body, body_text)


def extract_canonical_policy_text(sanitized_html: str) -> str:
    """Extract unranked policy prose for comparisons, not model coverage claims.

    The caller enforces the existing HTML byte limit and sanitizes first. Unlike
    the legacy model excerpt, this representation never selects a 60k subset or
    drops a footer based on relevance. Changes in extraction require a new
    canonicalization version in the monitoring store.
    """
    soup = BeautifulSoup(sanitized_html or "", _PARSER)
    for tag in soup.find_all(list(_DROP_TAGS) + ["input", "select", "textarea", "button"]):
        if not getattr(tag, "decomposed", False):
            tag.decompose()
    for comment in soup.find_all(string=lambda node: isinstance(node, Comment)):
        comment.extract()
    return _node_text(soup.body or soup)


def extract_policy_document(html_text: str, document_id: str) -> CanonicalDocument:
    """Extract canonical document structure and sections without silent truncation.

    Each section is anchored to stable offsets, heading context, and preserves
    surrounding definitions. Oversized sections are chunked with overlap.
    """
    if not html_text or not html_text.strip():
        return CanonicalDocument(document_id=document_id, canonical_text="", sections=[])

    soup = BeautifulSoup(html_text, _PARSER)
    _prune(soup)

    body = soup.body or soup
    raw_sections: list[tuple[str, str]] = []
    current_heading = "Preamble"
    current_parts: list[str] = []

    for element in body.descendants:
        if isinstance(element, Tag) and element.name in ("h1", "h2", "h3", "h4", "h5", "h6"):
            text = _node_text(element)
            if current_parts:
                sec_text = _WHITESPACE_PATTERN.sub(" ", " ".join(current_parts)).strip()
                if sec_text:
                    raw_sections.append((current_heading, sec_text))
                current_parts = []
            if text:
                current_heading = text
        elif isinstance(element, NavigableString) and not isinstance(element, Comment):
            t = str(element).strip()
            if t:
                current_parts.append(t)

    if current_parts:
        sec_text = _WHITESPACE_PATTERN.sub(" ", " ".join(current_parts)).strip()
        if sec_text:
            raw_sections.append((current_heading, sec_text))

    if not raw_sections:
        fallback_text = _node_text(body)
        if fallback_text:
            raw_sections.append(("General", fallback_text))

    full_canonical_parts: list[str] = []
    sections: list[PolicySection] = []
    cursor = 0
    sec_idx = 0

    chunk_size = 8_000
    overlap = 500

    for heading, text in raw_sections:
        heading_prefix = f"## {heading}\n"
        full_canonical_parts.append(heading_prefix + text)
        section_start = cursor + len(heading_prefix)
        cursor += len(heading_prefix) + len(text) + 2

        if len(text) > chunk_size:
            start = 0
            part_idx = 0
            while start < len(text):
                end = min(start + chunk_size, len(text))
                if end < len(text):
                    boundary = text.rfind(" ", start + chunk_size - overlap, end)
                    if boundary != -1 and boundary > start:
                        end = boundary
                chunk_text = text[start:end].strip()
                chunk_start = section_start + start
                chunk_end = section_start + end

                context_before = text[max(0, start - 200):start].strip() if start > 0 else ""
                context_after = text[end:min(len(text), end + 200)].strip() if end < len(text) else ""

                sections.append(
                    PolicySection(
                        section_id=f"{document_id}-s{sec_idx}-p{part_idx}",
                        document_id=document_id,
                        heading=heading,
                        text=chunk_text,
                        start_offset=chunk_start,
                        end_offset=chunk_end,
                        context_before=context_before,
                        context_after=context_after,
                    )
                )
                part_idx += 1
                if end >= len(text):
                    break
                start = max(start + 1, end - overlap)
        else:
            sections.append(
                PolicySection(
                    section_id=f"{document_id}-s{sec_idx}",
                    document_id=document_id,
                    heading=heading,
                    text=text,
                    start_offset=section_start,
                    end_offset=section_start + len(text),
                )
            )
        sec_idx += 1

    canonical_full_text = "\n\n".join(full_canonical_parts)
    return CanonicalDocument(
        document_id=document_id,
        canonical_text=canonical_full_text,
        sections=sections,
    )
