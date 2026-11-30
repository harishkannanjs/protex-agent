"""Per-scan limits for domain-level policy discovery.

These limits mirror the audit report's initial defaults. They are scoped to one
scan; the fetcher still enforces process-wide and per-host concurrency. Hitting
a limit must be visible in ``limitations`` rather than silently dropping a
source.
"""

from __future__ import annotations

from dataclasses import dataclass, field

MAX_CANDIDATE_URLS = 40
MAX_OUTBOUND_ATTEMPTS = 60
MAX_DISCOVERY_DEPTH = 2
MAX_SUPPLEMENT_DEPTH = 1
MAX_SITEMAP_DOCUMENTS = 3
MAX_SELECTED_DOCUMENTS = 8
MAX_AGGREGATE_BYTES = 20_000_000
DISCOVERY_DEADLINE_SECONDS = 90.0


class ScanBudgetExceeded(Exception):
    """A per-scan limit stopped additional retrieval or content accounting."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class ScanBudget:
    """Mutable, deterministic accounting for one scan."""

    max_candidates: int = MAX_CANDIDATE_URLS
    max_attempts: int = MAX_OUTBOUND_ATTEMPTS
    max_sitemaps: int = MAX_SITEMAP_DOCUMENTS
    max_selected_documents: int = MAX_SELECTED_DOCUMENTS
    max_aggregate_bytes: int = MAX_AGGREGATE_BYTES
    candidates: int = 0
    attempts: int = 0
    sitemap_documents: int = 0
    selected_documents: int = 0
    aggregate_bytes: int = 0
    limited: bool = False
    limitations: list[str] = field(default_factory=list)

    def note(self, message: str) -> None:
        if message and message not in self.limitations:
            self.limitations.append(message)

    def reserve_candidate(self) -> bool:
        if self.candidates >= self.max_candidates:
            self.limited = True
            self.note(
                f"The scan reached its {self.max_candidates}-candidate limit; "
                "additional links were not considered."
            )
            return False
        self.candidates += 1
        return True

    def reserve_attempt(self) -> None:
        if self.attempts >= self.max_attempts:
            reason = (
                f"The scan reached its {self.max_attempts}-request outbound limit; "
                "remaining sources were not fetched."
            )
            self.limited = True
            self.note(reason)
            raise ScanBudgetExceeded(reason)
        self.attempts += 1

    def reserve_sitemap(self) -> bool:
        if self.sitemap_documents >= self.max_sitemaps:
            self.limited = True
            self.note(
                f"The scan reached its {self.max_sitemaps}-document sitemap limit; "
                "additional sitemap declarations were ignored."
            )
            return False
        self.sitemap_documents += 1
        return True

    def reserve_selected(self) -> bool:
        if self.selected_documents >= self.max_selected_documents:
            self.limited = True
            self.note(
                f"The scan reached its {self.max_selected_documents}-document selection limit; "
                "additional applicable documents were not selected."
            )
            return False
        self.selected_documents += 1
        return True

    def account_bytes(self, wire_bytes: int, decoded_bytes: int) -> None:
        """Count raw plus decoded bytes against the aggregate content budget."""
        self.aggregate_bytes += max(0, wire_bytes) + max(0, decoded_bytes)
        if self.aggregate_bytes > self.max_aggregate_bytes:
            reason = (
                f"The scan reached its {self.max_aggregate_bytes // 1_000_000} MB "
                "aggregate downloaded/decoded content limit; the latest document was not analyzed."
            )
            self.limited = True
            self.note(reason)
            raise ScanBudgetExceeded(reason)

    @property
    def exhausted(self) -> bool:
        return self.attempts >= self.max_attempts or self.candidates >= self.max_candidates

    @property
    def remaining_attempts(self) -> int:
        return max(0, self.max_attempts - self.attempts)
