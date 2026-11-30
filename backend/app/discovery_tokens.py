"""Short-lived, server-held tokens for explicit policy selection.

A client never supplies an arbitrary policy URL to continue a scan. Instead the
server issues an opaque token that binds the requested target, normalized scan
context, kill generation, and the exact candidate set that was discovered. A
continuation request may only select a candidate from that set, inside the TTL,
and only while the kill generation is unchanged.
"""

from __future__ import annotations

import json
import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from hashlib import sha256
from threading import Lock
from urllib.parse import urlsplit, urlunsplit

from .models import PolicyContext, PolicyDocument

MAX_TOKENS = 16
TOKEN_TTL_SECONDS = 300.0
MAX_TOKEN_STORE_BYTES = 20_000_000
MAX_CANDIDATES_PER_TOKEN = 40


class SelectionTokenError(Exception):
    """A selection could not be authorized from the supplied token."""

    def __init__(self, code: str, message: str, *, status_code: int = 409) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True)
class SelectionCandidate:
    document_id: str
    requested_url: str
    final_url: str
    title: str
    type: str
    audience: str
    product: str
    language: str
    stated_region: str
    discovery_source: str
    discovery_chain: tuple[str, ...]
    link_label: str
    external_host: bool
    ownership_evidence: str
    content_hash: str
    content_type: str
    charset: str
    byte_count: int
    fetch_method: str
    timestamp: str
    selection_reason: str
    rejection_reason: str


@dataclass
class SelectionRecord:
    token: str
    target_url: str
    context_hash: str
    generation: int
    created_at: float
    request_id: str
    candidates: dict[str, SelectionCandidate] = field(default_factory=dict)


def canonical_target(url: str) -> str:
    """Stable target identity for token binding; fragments are not meaningful."""
    value = (url or "").strip()
    try:
        parsed = urlsplit(value)
    except ValueError:
        return value
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return value
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return urlunsplit((scheme, host, path, parsed.query, ""))


def context_fingerprint(context: PolicyContext) -> str:
    """Normalize user scope before binding it to a token."""
    raw = context.model_dump()
    normalized = {
        key: (value.strip().lower() if isinstance(value, str) and value.strip() else None)
        for key, value in raw.items()
    }
    encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()


def candidate_from_document(document: PolicyDocument) -> SelectionCandidate:
    return SelectionCandidate(
        document_id=document.document_id,
        requested_url=document.requested_url,
        final_url=document.final_url,
        title=document.title,
        type=document.type,
        audience=document.audience,
        product=document.product,
        language=document.language,
        stated_region=document.stated_region,
        discovery_source=document.discovery_source,
        discovery_chain=tuple(document.discovery_chain),
        link_label=document.link_label,
        external_host=document.external_host,
        ownership_evidence=document.ownership_evidence,
        content_hash=document.content_hash,
        content_type=document.content_type,
        charset=document.charset,
        byte_count=document.byte_count or 0,
        fetch_method=document.fetch_method,
        timestamp=document.timestamp or "",
        selection_reason=document.selection_reason,
        rejection_reason=document.rejection_reason,
    )


def document_from_candidate(candidate: SelectionCandidate, *, selected: bool = True) -> PolicyDocument:
    """Rebuild the server-held candidate metadata without trusting the client."""
    return PolicyDocument(
        document_id=candidate.document_id,
        requested_url=candidate.requested_url,
        final_url=candidate.final_url,
        type=candidate.type,  # type: ignore[arg-type]
        title=candidate.title,
        audience=candidate.audience,
        product=candidate.product,
        language=candidate.language,
        stated_region=candidate.stated_region,
        applicability="excluded" if candidate.rejection_reason and not selected else "unverified",
        retrieval_state="retrieved",
        timestamp=candidate.timestamp or None,
        content_hash=candidate.content_hash,
        fetch_method=candidate.fetch_method,
        content_type=candidate.content_type,
        charset=candidate.charset,
        byte_count=candidate.byte_count,
        discovery_source=candidate.discovery_source,
        discovery_chain=list(candidate.discovery_chain),
        link_label=candidate.link_label,
        external_host=candidate.external_host,
        ownership_evidence=candidate.ownership_evidence,
        selection_reason=candidate.selection_reason,
        rejection_reason="" if selected else candidate.rejection_reason,
        selected=selected,
    )


class SelectionTokenStore:
    """Bounded, process-local token storage with single-use semantics."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._tokens: OrderedDict[str, SelectionRecord] = OrderedDict()
        self._bytes = 0

    def issue(
        self,
        *,
        target_url: str,
        context: PolicyContext,
        generation: int,
        request_id: str,
        documents: list[PolicyDocument],
    ) -> str | None:
        candidates: dict[str, SelectionCandidate] = {}
        for document in documents:
            if len(candidates) >= MAX_CANDIDATES_PER_TOKEN:
                break
            if not document.document_id or not document.requested_url:
                continue
            if document.retrieval_state != "retrieved":
                continue
            if document.applicability == "excluded":
                continue
            if document.type in {"legal_hub", "unknown"}:
                continue
            candidates[document.document_id] = candidate_from_document(document)
        if not candidates:
            return None

        token = secrets.token_urlsafe(32)
        record = SelectionRecord(
            token=token,
            target_url=canonical_target(target_url),
            context_hash=context_fingerprint(context),
            generation=int(generation),
            created_at=time.monotonic(),
            request_id=request_id,
            candidates=candidates,
        )
        with self._lock:
            self._prune_locked()
            self._tokens[token] = record
            self._bytes += self._record_size(record)
            self._evict_locked()
        return token

    def consume(
        self,
        token: str,
        *,
        candidate_id: str,
        target_url: str,
        context: PolicyContext,
        generation: int,
    ) -> tuple[SelectionCandidate, SelectionRecord]:
        if not token:
            raise SelectionTokenError("INVALID_SELECTION_TOKEN", "A selection token is required.", status_code=400)
        with self._lock:
            self._prune_locked()
            record = self._tokens.get(token)
            if record is None:
                raise SelectionTokenError(
                    "SELECTION_EXPIRED",
                    "This policy selection expired or was already used. Start a new scan.",
                )
            if record.generation != int(generation):
                self._discard_locked(token, record)
                raise SelectionTokenError(
                    "SELECTION_SUPERSEDED",
                    "A kill or reset superseded this policy selection. Start a new scan.",
                )
            if canonical_target(target_url) != record.target_url:
                raise SelectionTokenError(
                    "SELECTION_TARGET_MISMATCH",
                    "This policy selection belongs to a different target URL.",
                    status_code=400,
                )
            if context_fingerprint(context) != record.context_hash:
                raise SelectionTokenError(
                    "SELECTION_CONTEXT_MISMATCH",
                    "This policy selection was created with a different scan context.",
                    status_code=400,
                )
            candidate = record.candidates.get(candidate_id)
            if candidate is None:
                raise SelectionTokenError(
                    "CANDIDATE_NOT_ALLOWED",
                    "The requested policy was not part of this discovery result.",
                    status_code=400,
                )
            # Single use: a replay cannot select twice from the same snapshot.
            self._discard_locked(token, record)
            return candidate, record

    def _prune_locked(self) -> None:
        now = time.monotonic()
        for token, record in list(self._tokens.items()):
            if now - record.created_at >= TOKEN_TTL_SECONDS:
                self._discard_locked(token, record)

    def _evict_locked(self) -> None:
        while len(self._tokens) > MAX_TOKENS or self._bytes > MAX_TOKEN_STORE_BYTES:
            token, record = self._tokens.popitem(last=False)
            self._bytes -= self._record_size(record)

    def _discard_locked(self, token: str, record: SelectionRecord) -> None:
        if self._tokens.pop(token, None) is not None:
            self._bytes -= self._record_size(record)

    @staticmethod
    def _record_size(record: SelectionRecord) -> int:
        return len(record.token) + sum(
            len(candidate.requested_url) + len(candidate.final_url) + len(candidate.content_hash) + 256
            for candidate in record.candidates.values()
        )


selection_tokens = SelectionTokenStore()
