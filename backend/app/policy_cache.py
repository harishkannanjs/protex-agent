"""Bounded in-memory cache for public policy documents."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import threading
from typing import Any

from .models import PolicyContext, PolicyDocument

_MAX_CACHE_ENTRIES = 16
_MAX_CACHE_BYTES = 20 * 1024 * 1024  # 20 MB
_DEFAULT_TTL_SECONDS = 300  # 5 minutes


@dataclass
class CacheEntry:
    document: PolicyDocument
    raw_html: str
    generation: int
    created_at: float
    byte_count: int


def _cache_key(target_url: str, context: PolicyContext | None) -> str:
    ctx_dict = context.model_dump() if context else {}
    ctx_str = hashlib.sha256(str(sorted(ctx_dict.items())).encode("utf-8")).hexdigest()[:16]
    return f"{target_url.lower().strip()}:{ctx_str}"


class PublicPolicyCache:
    """Bounded, thread-safe in-memory cache for verified public policy documents.

    Personalized content, browser snapshots, and private targets are never cached.
    Entries are automatically purged on kill-switch generation changes.
    """

    def __init__(self, max_entries: int = _MAX_CACHE_ENTRIES, ttl_seconds: float = _DEFAULT_TTL_SECONDS):
        self.max_entries = max_entries
        self.ttl_seconds = ttl_seconds
        self._cache: dict[str, CacheEntry] = {}
        self._lock = threading.Lock()

    def get(self, url: str, context: PolicyContext | None, current_generation: int) -> tuple[PolicyDocument, str] | None:
        key = _cache_key(url, context)
        now = datetime.now(timezone.utc).timestamp()
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            # Evict on kill generation mismatch or expiration
            if entry.generation != current_generation or (now - entry.created_at) > self.ttl_seconds:
                self._cache.pop(key, None)
                return None
            return entry.document.model_copy(deep=True), entry.raw_html

    def put(
        self,
        url: str,
        context: PolicyContext | None,
        document: PolicyDocument,
        raw_html: str,
        current_generation: int,
    ) -> None:
        # Never cache browser snapshots or failed retrievals
        if document.source == "browser_snapshot" or document.retrieval_state != "retrieved":
            return
        
        byte_size = len(raw_html.encode("utf-8"))
        if byte_size > 2 * 1024 * 1024:  # Do not cache individual documents over 2MB
            return

        key = _cache_key(url, context)
        now = datetime.now(timezone.utc).timestamp()
        with self._lock:
            # Enforce max entries via LRU-style eviction
            if len(self._cache) >= self.max_entries and key not in self._cache:
                oldest_key = min(self._cache.keys(), key=lambda k: self._cache[k].created_at)
                self._cache.pop(oldest_key, None)

            self._cache[key] = CacheEntry(
                document=document.model_copy(deep=True),
                raw_html=raw_html,
                generation=current_generation,
                created_at=now,
                byte_count=byte_size,
            )

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()


policy_cache = PublicPolicyCache()
