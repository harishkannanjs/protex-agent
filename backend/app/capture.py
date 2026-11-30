"""Authorized rendered-page capture pipeline for JavaScript-heavy policies."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import logging
import os
from typing import Callable
from urllib.parse import urlparse
from uuid import uuid4

from bs4 import BeautifulSoup
from fastapi import HTTPException, Request

from .actions import evaluate_actions
from .analyzer import AnalysisBudgetExceeded, analyze_section
from .exposure import BreachReport, lookup_breaches
from .extractor import extract_main_text, extract_policy_document
from .models import (
    AnalysisCoverage,
    AnalysisOutcome,
    BreachEvidence,
    BreachOutcome,
    CaptureRequest,
    DiscoveryOutcome,
    PolicyDocument,
    PolicyFinding,
    ScanSecurity,
    ScanV2Response,
)
from .net_guard import BlockedTargetError, validate_url
from .sanitizer import check_canary, has_hidden_content, sanitize_html

logger = logging.getLogger(__name__)

_MAX_CAPTURE_BYTES = 2_000_000
_BREACH_DEADLINE = 10.0


def _document_id(url: str, digest: str) -> str:
    return "doc-cap-" + hashlib.sha256(f"{url}:{digest}".encode("utf-8")).hexdigest()[:16]


async def process_captured_page(
    payload: CaptureRequest,
    auth_token: str | None = None,
    *,
    generation: int = 0,
    audit_hook: Callable[..., None] | None = None,
) -> ScanV2Response:
    """Ingest and analyze an authorized user-submitted rendered policy snapshot."""
    # Check configured installation token if present
    expected_token = os.environ.get("PROTEX_INSTALLATION_TOKEN") or os.environ.get("PROTEX_MONITOR_TOKEN")
    if expected_token:
        if not auth_token or auth_token != expected_token:
            raise HTTPException(
                status_code=401,
                detail={"code": "UNAUTHORIZED_CAPTURE", "message": "Installation token invalid or missing."},
            )

    url = payload.url.strip()

    try:
        validate_url(url)
    except BlockedTargetError as exc:
        raise HTTPException(status_code=400, detail={"code": "INVALID_TARGET", "message": str(exc)}) from exc

    raw_bytes = payload.captured_html.encode("utf-8")
    if len(raw_bytes) > _MAX_CAPTURE_BYTES:
        raise HTTPException(
            status_code=413,
            detail={"code": "CAPTURE_TOO_LARGE", "message": f"Captured snapshot exceeds {_MAX_CAPTURE_BYTES} bytes."},
        )

    computed_digest = hashlib.sha256(raw_bytes).hexdigest()
    if computed_digest.lower() != payload.sha256_digest.lower():
        raise HTTPException(
            status_code=400,
            detail={"code": "DIGEST_MISMATCH", "message": "Supplied SHA-256 digest does not match captured content."},
        )

    # Tripwire check
    if check_canary(payload.captured_html):
        if audit_hook:
            audit_hook(
                "emergency_kill",
                url,
                canary_detected=True,
                kill_switch_triggered=True,
                policy_url=url,
                fetch_method="browser_capture",
                trigger="rendered_capture",
                summary="Canary tripwire detected in captured snapshot.",
            )
        raise HTTPException(
            status_code=403,
            detail={"code": "CANARY_DETECTED", "message": "Canary token detected in captured snapshot. System halt."},
        )

    # Sanitization
    cloaked = has_hidden_content(payload.captured_html)
    sanitized = sanitize_html(payload.captured_html)
    soup = BeautifulSoup(sanitized, "html.parser")
    title = soup.title.get_text(" ", strip=True)[:500] if soup.title else ""
    text_sample = extract_main_text(sanitized)

    if not text_sample.strip():
        raise HTTPException(
            status_code=422,
            detail={"code": "NO_TEXT_EXTRACTED", "message": "Captured snapshot contained no readable text after sanitization."},
        )

    doc_id = _document_id(url, computed_digest)
    now_iso = datetime.now(timezone.utc).isoformat()

    doc_metadata = PolicyDocument(
        document_id=doc_id,
        requested_url=url,
        final_url=url,
        source="browser_snapshot",
        type="privacy_policy",
        title=title or "Rendered Browser Snapshot",
        applicability="unverified",
        retrieval_state="retrieved",
        timestamp=now_iso,
        content_hash=computed_digest,
        fetch_method="browser_capture",
        selected=True,
        selection_reason="Authorized client-side rendered snapshot submitted with user consent.",
    )

    response = ScanV2Response(
        request_id=payload.request_id,
        scan_id=uuid4().hex,
        requested_url=url,
        security=ScanSecurity(
            original_page_state="retrieved",
            kill_switch_state="clear",
            cloaked_content_detected=cloaked,
        ),
        discovery=DiscoveryOutcome(
            state="located",
            selected_document_ids=[doc_id],
            candidates=[doc_metadata],
            limitations=[
                "Policy was ingested via client-side rendered DOM capture, not direct HTTP fetch.",
                "Transport TLS and remote DNS pinning were not verified by the backend.",
                "Only visible DOM elements were captured; dynamic frames, cookies, and storage were excluded.",
            ],
        ),
        documents=[doc_metadata],
    )

    # Independent breach lookup
    domain = (urlparse(url).hostname or "").lower().rstrip(".")
    if domain.startswith("www."):
        domain = domain[4:]
    breach_report = BreachReport(error=True)
    if domain:
        try:
            breach_report = await asyncio.to_thread(lookup_breaches, domain)
        except Exception:
            breach_report = BreachReport(error=True)

    response.breach = BreachOutcome(
        state="unavailable" if breach_report.error else "success",
        evidence=BreachEvidence(
            found=breach_report.found,
            count=breach_report.count,
            names=list(breach_report.names),
            tags=list(breach_report.tags),
            latest_year=breach_report.latest_year,
            exposed_records=breach_report.exposed_records,
            checksum=breach_report.checksum,
        ),
    )

    # Extract sections & analyze
    canonical_doc = extract_policy_document(sanitized, doc_id)
    sections = canonical_doc.sections if canonical_doc else []

    coverage = AnalysisCoverage(
        declared_document_ids=[doc_id],
        eligible_sections=len(sections),
        processed_sections=0,
        failed_sections=0,
        skipped_sections=0,
        stop_reasons=[],
    )

    findings: list[PolicyFinding] = []
    seen_quotes: set[tuple[str, str]] = set()
    max_sections = 32

    if sections:
        for idx, sec in enumerate(sections):
            if idx >= max_sections:
                remaining = len(sections) - idx
                coverage.skipped_sections += remaining
                coverage.stop_reasons.append(
                    f"Model-call budget reached ({max_sections} sections); skipped {remaining} sections."
                )
                break

            try:
                sec_findings = await asyncio.to_thread(analyze_section, sec)
                coverage.processed_sections += 1
                for f in sec_findings:
                    q_key = (f.category, f.exact_quote.strip().lower())
                    if q_key not in seen_quotes:
                        seen_quotes.add(q_key)
                        findings.append(f)
            except AnalysisBudgetExceeded:
                coverage.failed_sections += 1
                coverage.stop_reasons.append("Model budget exceeded during capture analysis.")
                break
            except Exception as err:
                coverage.failed_sections += 1
                logger.warning("Capture section analysis failed: %s", err)

        is_full = (
            coverage.processed_sections == coverage.eligible_sections
            and coverage.failed_sections == 0
            and coverage.skipped_sections == 0
        )
        response.analysis = AnalysisOutcome(
            state="complete" if is_full else "partial",
            summary=(
                f"{'Complete' if is_full else 'Partial'} analysis of captured page: {len(findings)} potential "
                f"concerns identified across {coverage.processed_sections} sections."
            ),
            findings=findings,
            coverage=coverage,
        )
    else:
        response.analysis = AnalysisOutcome(
            state="unavailable",
            summary="No structured sections could be extracted from captured page.",
            findings=[],
            coverage=coverage,
        )

    response.actions = evaluate_actions(
        response,
        user_jurisdiction=payload.context.region,
        policy_text=text_sample,
    )

    if audit_hook:
        findings_data = [
            {
                "category": f.category,
                "quote": f.exact_quote[:300],
                "exact_quote": f.exact_quote[:300],
                "level": f.potential_concern_level,
                "explanation": f.explanation,
                "risk_summary": f.explanation,
            }
            for f in findings
        ]
        highest_risk = "SAFE"
        if any(f.potential_concern_level == "high" for f in findings):
            highest_risk = "HIGH"
        elif any(f.potential_concern_level == "medium" for f in findings):
            highest_risk = "MEDIUM"

        audit_hook(
            "capture",
            url,
            canary_detected=False,
            kill_switch_triggered=False,
            policy_url=url,
            fetch_method="browser_capture",
            breach_report=breach_report,
            trigger="rendered_capture",
            findings=findings_data,
            risk_level=highest_risk,
            summary=response.analysis.summary if response.analysis else f"Captured scan completed: {len(findings)} findings.",
        )

    return response
