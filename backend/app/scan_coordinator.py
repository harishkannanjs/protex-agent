"""Scan-owned orchestration with independent evidence outcomes.

Phase one deliberately reports the existing single-excerpt model as partial.
Neither successful retrieval nor a benign excerpt establishes applicability or
complete policy coverage. Security callbacks belong to the API, avoiding an
import cycle with its process-wide canary/kill-generation state.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Awaitable, Callable, TypeVar
from urllib.parse import urlparse
from uuid import uuid4

from bs4 import BeautifulSoup
from fastapi import HTTPException, Request
from pydantic import ValidationError

from .actions import evaluate_actions
from .analyzer import AnalysisBudgetExceeded, PolicyAnalysis, analyze_policy, analyze_section
from .discovery import (
    DocumentSignals, Evidence, Provenance, discover_policies, extract_page_links,
    normalize_url, parse_sitemap_xml,
)
from .discovery_tokens import SelectionTokenError, selection_tokens
from .exposure import BreachReport, lookup_breaches
from .extractor import extract_canonical_policy_text, extract_main_text, extract_policy_document
from .fetcher import CanaryDetectedError, FetchResult, FetchSchedulingStopped, fetch_document, run_parsing
from .models import (
    AnalysisOutcome, BreachEvidence, BreachOutcome, CanonicalDocument, PolicyDocument, PolicyFinding,
    PolicySection, ScanV2Request, ScanV2Response, RetrievalState,
)
from .net_guard import BlockedTargetError, ensure_safe_url, validate_url
from .pdf_parser import parse_pdf
from .policy_cache import policy_cache
from .sanitizer import check_canary, has_hidden_content, sanitize_html
from .scan_budget import ScanBudget, ScanBudgetExceeded

_MAX_SCANS = 2
_MAX_MODEL_WORKERS = 2
_MAX_HTML_BYTES = 2_000_000
_RETRIEVAL_DEADLINE = 90.0
_ANALYSIS_DEADLINE = 60.0
_BREACH_DEADLINE = 10.0
_T = TypeVar("_T")


@dataclass(frozen=True)
class ScanHooks:
    generation: Callable[[], int]
    require_active: Callable[[str, int | None], None]
    engage_canary: Callable[[str, FetchResult], None]
    audit: Callable[..., None]


class _LoopState:
    def __init__(self, loop: asyncio.AbstractEventLoop):
        self.loop = loop
        self.admitted = 0
        self.models = asyncio.Semaphore(_MAX_MODEL_WORKERS)
        self.breaches = asyncio.Semaphore(_MAX_SCANS)


_STATES: dict[int, _LoopState] = {}


def _state() -> _LoopState:
    for key, state in list(_STATES.items()):
        if state.loop.is_closed():
            _STATES.pop(key, None)
    loop = asyncio.get_running_loop()
    state = _STATES.get(id(loop))
    if state is None or state.loop is not loop:
        state = _LoopState(loop)
        _STATES[id(loop)] = state
    return state


class _ScanWork:
    """Retain scan and worker permits until shielded jobs really finish."""

    def __init__(
        self, url: str, hooks: ScanHooks, generation: int, *,
        trigger: str = "manual",
        cancelled: Callable[[], bool] | None = None,
        policy_observer: Callable[[PolicyDocument, str], AnalysisOutcome | None] | None = None,
        before_model: Callable[[], bool] | None = None,
        audit_scan: bool = True,
    ):
        self.url = url
        self.hooks = hooks
        self.generation = generation
        self.trigger = trigger
        self.cancelled = cancelled
        self.policy_observer = policy_observer
        self.before_model = before_model
        self.audit_scan = audit_scan
        self.stopped = False
        self.retrieval_closed = False
        self.analysis_closed = False
        self.retrieval_deadline = asyncio.get_running_loop().time() + _RETRIEVAL_DEADLINE
        self.analysis_deadline: float | None = None
        self.canary_error: HTTPException | None = None
        self.jobs: set[asyncio.Task] = set()

    def observe_canary(self, document: FetchResult) -> None:
        """Engage the global switch, retaining a typed scan-owned tripwire."""
        if self.canary_error is None:
            self.canary_error = HTTPException(
                403, detail={"code": "CANARY_DETECTED", "message": "Canary token detected. Kill switch engaged."},
            )
            try:
                self.hooks.engage_canary(self.url, document)
            except HTTPException as exc:
                self.canary_error = exc
        # Resolver races recognize this exception and must not swallow it as
        # an ordinary failed candidate or replace it with a successful page.
        raise CanaryDetectedError(document)

    def checkpoint(self) -> None:
        self.hooks.require_active(self.url, self.generation)
        if self.stopped or (self.cancelled is not None and self.cancelled()):
            raise asyncio.CancelledError

    def start(self, factory: Callable[[], Awaitable[_T]]) -> asyncio.Task[_T]:
        self.checkpoint()
        job = asyncio.create_task(factory())
        self.jobs.add(job)

        def finished(task: asyncio.Task) -> None:
            # Do not cancel security checks or running threads when a requester
            # leaves. The owner drains them before releasing scan admission.
            if not task.cancelled():
                task.exception()

        job.add_done_callback(finished)
        return job

    async def run(self, factory: Callable[[], Awaitable[_T]]) -> _T:
        return await asyncio.shield(self.start(factory))

    def phase_checkpoint(self, phase: str) -> None:
        self.checkpoint()
        closed = self.retrieval_closed if phase == "retrieval" else self.analysis_closed
        deadline = self.retrieval_deadline if phase == "retrieval" else self.analysis_deadline
        if closed or (deadline is not None and asyncio.get_running_loop().time() >= deadline):
            raise TimeoutError(f"{phase} deadline reached")

    async def parse(self, factory, *, phase: str = "retrieval", security: bool = False):
        async def after_permit():
            # run_parsing invokes this only after acquiring its real permit.
            # Security gates must still inspect already-received evidence.
            if not security:
                self.phase_checkpoint(phase)
            return await factory()

        return await run_parsing(after_permit)

    async def thread(self, slots: asyncio.Semaphore, function, *args, phase: str | None = None):
        async with slots:
            if phase is None:
                self.checkpoint()
            else:
                self.phase_checkpoint(phase)
            # This coroutine is itself a shielded job. Its semaphore cannot be
            # released by cancelling only the HTTP request's await.
            return await asyncio.to_thread(function, *args)

    async def drain(self, *, exclude: set[asyncio.Task] | None = None) -> None:
        while True:
            pending = [job for job in self.jobs if not job.done() and job not in (exclude or set())]
            if not pending:
                return
            await asyncio.shield(asyncio.gather(*pending, return_exceptions=True))


def _inspect_document(
    result: FetchResult,
) -> tuple[RetrievalState, str, bool, str, str, str]:
    """Classify content and retain bounded discovery signals.

    Challenges, binary documents, and JavaScript shells are never sent to the
    model. The returned title, language, heading, and excerpt are evidence for
    applicability ranking; they are not a legal determination.
    """
    if result.truncated or len(result.html.encode("utf-8")) > _MAX_HTML_BYTES:
        return "too_large", "", False, "", "", ""
    if result.status_code in {401, 403, 429, 451}:
        return "blocked", "", False, "", "", ""
    if result.status_code == 415 or result.content_type.strip().lower().startswith("application/pdf"):
        return "unsupported", "PDF Document", False, "", "", ""
    if not result.ok:
        return "failed", "", False, "", "", ""
    sanitized = sanitize_html(result.html)
    soup = BeautifulSoup(sanitized, "html.parser")
    title = soup.title.get_text(" ", strip=True)[:500] if soup.title else ""
    html_lang = ""
    if soup.html is not None:
        html_lang = str(soup.html.get("lang") or "").strip()[:50]
    heading_node = soup.find(["h1", "h2"])
    heading = heading_node.get_text(" ", strip=True)[:500] if heading_node else ""
    text = extract_main_text(sanitized)
    cloaked = has_hidden_content(result.html)
    markers = (title + " " + text[:2000]).lower()
    if any(marker in markers for marker in (
        "verify you are human", "checking your browser", "just a moment",
        "attention required! | cloudflare", "access denied", "captcha verification",
    )):
        return "blocked", title, cloaked, html_lang, heading, ""
    raw = result.html.lower()
    if len(text) < 400 and (
        re.search(r"enable javascript|javascript is (?:disabled|required)|requires javascript", raw)
        or re.search(r'<div[^>]+id=[\"\'](?:root|app|__next|__nuxt)[\"\'][^>]*>\s*</div>', raw)
        or (len(text) < 100 and "<script" in raw)
    ):
        return "rendering_required", title, cloaked, html_lang, heading, ""
    return "retrieved", title, cloaked, html_lang, heading, text[:8000]



def _parse_policy(html: str) -> tuple[bool, str]:
    sanitized = sanitize_html(html)
    return has_hidden_content(html), extract_main_text(sanitized)


def _canonical_policy(html: str) -> str:
    return extract_canonical_policy_text(sanitize_html(html))


async def coordinate_scan(
    payload: ScanV2Request, request: Request | None, *, hooks: ScanHooks,
    cancelled: Callable[[], bool] | None = None,
    policy_observer: Callable[[PolicyDocument, str], AnalysisOutcome | None] | None = None,
    before_model: Callable[[], bool] | None = None,
    audit_scan: bool = True,
) -> ScanV2Response:
    """Admit one scan, monitoring disconnect/kill independently of worker waits."""
    url = payload.url.strip()
    generation = hooks.generation()
    hooks.require_active(url, generation)
    try:
        validate_url(url)
    except BlockedTargetError as exc:
        raise HTTPException(400, detail={"code": "INVALID_TARGET", "message": str(exc)}) from exc
    if (request is not None and await request.is_disconnected()) or (cancelled is not None and cancelled()):
        raise HTTPException(499, detail={"code": "SCAN_CANCELLED", "message": "Client disconnected."})
    hooks.require_active(url, generation)

    state = _state()
    if state.admitted >= _MAX_SCANS:
        raise HTTPException(
            429, detail={"code": "SCAN_CAPACITY", "message": "Scan capacity reached. Try again shortly."},
        )
    state.admitted += 1
    work = _ScanWork(
        url, hooks, generation, trigger=getattr(payload, "trigger", "manual"),
        cancelled=cancelled, policy_observer=policy_observer,
        before_model=before_model, audit_scan=audit_scan,
    )
    outcome: asyncio.Future[ScanV2Response] = asyncio.get_running_loop().create_future()

    async def own_scan() -> None:
        try:
            runner = _run_selection if payload.selection_token is not None else _run_scan
            result = await runner(payload, work, state)
            # Freeze metadata before background cleanup can finish another
            # retrieval. Result readiness and permit ownership are independent.
            outcome.set_result(result.model_copy(deep=True))
        except asyncio.CancelledError:
            outcome.cancel()
        except Exception as exc:
            outcome.set_exception(exc)
        finally:
            work.stopped = True
            await work.drain()

    worker = asyncio.create_task(own_scan())

    def finished(task: asyncio.Task) -> None:
        state.admitted -= 1
        if not task.cancelled():
            task.exception()

    worker.add_done_callback(finished)

    def consume_outcome(future: asyncio.Future) -> None:
        if not future.cancelled():
            future.exception()

    outcome.add_done_callback(consume_outcome)
    try:
        while True:
            await asyncio.wait({outcome}, timeout=0.1)
            if work.canary_error is not None:
                raise work.canary_error
            # A simultaneous global kill always outranks a successful result.
            hooks.require_active(url, work.generation)
            if (request is not None and await request.is_disconnected()) or (cancelled is not None and cancelled()):
                raise HTTPException(499, detail={"code": "SCAN_CANCELLED", "message": "Client disconnected."})
            if outcome.done():
                if work.canary_error is not None:
                    raise work.canary_error
                hooks.require_active(url, work.generation)
                return outcome.result()
    finally:
        # Do not cancel the owner: it must drain in-flight security checks and
        # threads. Checkpoints stop subsequent scheduling. Its completion
        # callback consumes errors and releases admission only after draining.
        work.stopped = True


def _document_id(target: str) -> str:
    return "doc-" + hashlib.sha256(target.encode("utf-8")).hexdigest()[:20]


def _fallback_signals(document: PolicyDocument) -> DocumentSignals:
    return DocumentSignals(
        retrieval_state=document.retrieval_state,
        title=document.title,
    )


class _ScanRetriever:
    """Fetch and classify evidence without releasing scan-owned security gates."""

    def __init__(self, work: _ScanWork, response: ScanV2Response, budget: ScanBudget):
        self.work = work
        self.response = response
        self.budget = budget
        self.start_url = normalize_url(work.url) or work.url
        self.documents: dict[str, PolicyDocument] = {}
        self.fetched: dict[str, FetchResult | None] = {}
        self.signals: dict[str, DocumentSignals] = {}
        self.candidates: set[str] = set()

    def checkpoint(self) -> None:
        try:
            self.work.checkpoint()
        except HTTPException as exc:
            # Discovery's per-source resilience must never swallow a kill or a
            # superseded generation. The API loop reports the authoritative
            # status; cancellation stops additional scheduling here.
            raise asyncio.CancelledError from exc

    async def _retrieve(self, target: str) -> Evidence:
        self.checkpoint()
        if self.work.retrieval_closed:
            raise asyncio.CancelledError
        normalized = normalize_url(target) or target
        existing = self.documents.get(normalized)
        if existing is not None:
            return Evidence(
                existing,
                self.fetched.get(normalized),
                self.signals.get(normalized) or _fallback_signals(existing),
            )

        cached_hit = policy_cache.get(normalized, None, self.work.generation)
        if cached_hit is not None:
            cached_doc, cached_html = cached_hit
            cached_res = FetchResult(
                ok=True,
                status_code=200,
                html=cached_html,
                final_url=cached_doc.final_url or normalized,
                method=cached_doc.fetch_method or "GET",
                content_type=cached_doc.content_type,
                charset=cached_doc.charset,
                byte_count=cached_doc.byte_count,
            )
            self.documents[normalized] = cached_doc
            self.fetched[normalized] = cached_res
            sig = _fallback_signals(cached_doc)
            self.signals[normalized] = sig
            return Evidence(cached_doc, cached_res, sig)

        metadata = PolicyDocument(
            document_id=_document_id(normalized),
            requested_url=normalized,
        )
        self.documents[normalized] = metadata
        self.fetched[normalized] = None
        try:
            result = await fetch_document(
                normalized,
                checkpoint=lambda: self.work.phase_checkpoint("retrieval"),
                budget=self.budget,
            )
        except CanaryDetectedError as exc:
            self.work.observe_canary(exc.document)
        except FetchSchedulingStopped as exc:
            if isinstance(exc.reason, HTTPException):
                raise asyncio.CancelledError from exc.reason
            raise exc.reason
        except BlockedTargetError as exc:
            metadata.retrieval_state = "blocked"
            metadata.rejection_reason = "The target or a redirect failed the outbound safety guard."
            if normalized == self.start_url:
                raise HTTPException(
                    400,
                    detail={"code": "BLOCKED_TARGET", "message": "Target could not be resolved or fetched safely."},
                ) from exc
            return Evidence(metadata, None, _fallback_signals(metadata))
        except ScanBudgetExceeded as exc:
            metadata.retrieval_state = "failed"
            metadata.rejection_reason = "A per-scan retrieval limit stopped this document."
            self.budget.note(exc.reason)
            return Evidence(metadata, None, _fallback_signals(metadata))
        except TimeoutError:
            metadata.retrieval_state = "timeout"
            metadata.rejection_reason = "Retrieval timed out."
            return Evidence(metadata, None, _fallback_signals(metadata))
        except asyncio.CancelledError:
            raise
        except Exception:
            metadata.retrieval_state = "failed"
            metadata.rejection_reason = "Retrieval failed; policy availability is unknown."
            return Evidence(metadata, None, _fallback_signals(metadata))

        if result is None:
            metadata.retrieval_state = "failed"
            metadata.rejection_reason = "No usable HTTP response; the underlying transport failure is unspecified."
            return Evidence(metadata, None, _fallback_signals(metadata))

        self.fetched[normalized] = result
        metadata.final_url = result.final_url or normalized
        metadata.fetch_method = result.method
        metadata.timestamp = datetime.now(timezone.utc).isoformat()
        metadata.content_hash = hashlib.sha256(result.html.encode("utf-8")).hexdigest()
        metadata.content_type = result.content_type
        metadata.charset = result.charset
        metadata.byte_count = result.byte_count

        # Keep expensive tripwire processing off-loop and outside cancellation.
        try:
            canary = await self.work.parse(
                lambda: asyncio.to_thread(check_canary, result.html), security=True
            )
        except HTTPException as exc:
            raise asyncio.CancelledError from exc
        if canary:
            self.work.observe_canary(result)
        if self.work.retrieval_closed:
            metadata.rejection_reason = "Retrieval deadline reached before document classification."
            return Evidence(metadata, result, _fallback_signals(metadata))

        try:
            kind, title, cloaked, html_lang, heading, sample = await self.work.run(
                lambda: self.work.parse(lambda: asyncio.to_thread(_inspect_document, result))
            )
        except asyncio.CancelledError:
            raise
        except HTTPException as exc:
            raise asyncio.CancelledError from exc
        except TimeoutError:
            metadata.retrieval_state = "timeout"
            metadata.rejection_reason = "Document classification reached the retrieval deadline."
            return Evidence(metadata, result, _fallback_signals(metadata))
        except Exception:
            metadata.retrieval_state = "failed"
            metadata.rejection_reason = "Document classification failed; other public policies may still be available."
            return Evidence(metadata, result, _fallback_signals(metadata))

        metadata.retrieval_state = kind
        metadata.title = title
        if normalized == self.start_url:
            self.response.security.cloaked_content_detected |= cloaked
        signals = DocumentSignals(
            retrieval_state=kind,
            title=title,
            heading=heading,
            html_lang=html_lang,
            text_sample=sample,
            cloaked=cloaked,
        )
        self.signals[normalized] = signals
        if kind != "retrieved":
            detail = f" {result.error_detail}" if result.error_detail else ""
            metadata.rejection_reason = f"Document retrieval outcome: {kind}.{detail}".strip()
        elif result is not None and normalized != self.start_url:
            policy_cache.put(normalized, None, metadata, result.html, self.work.generation)
        return Evidence(metadata, result, signals)

    async def inspect(self, target: str, provenance: Provenance) -> Evidence | None:
        del provenance  # Classification provenance is applied by discovery.
        normalized = normalize_url(target) or target
        self.candidates.add(normalized)
        return await self._retrieve(normalized)

    async def load_page(self, target: str, provenance: Provenance) -> Evidence | None:
        del provenance
        return await self._retrieve(target)

    async def parse_html(self, html_text: str, base_url: str):
        try:
            return await self.work.run(
                lambda: self.work.parse(lambda: asyncio.to_thread(extract_page_links, html_text, base_url))
            )
        except HTTPException as exc:
            raise asyncio.CancelledError from exc

    async def parse_sitemap(self, html_text: str):
        try:
            return await self.work.run(
                lambda: self.work.parse(lambda: asyncio.to_thread(parse_sitemap_xml, html_text))
            )
        except HTTPException as exc:
            raise asyncio.CancelledError from exc

    def candidate_documents(self, urls: list[str] | None = None) -> list[PolicyDocument]:
        ordered = urls if urls is not None else sorted(self.candidates)
        seen: set[str] = set()
        result: list[PolicyDocument] = []
        for value in ordered:
            normalized = normalize_url(value) or value
            if normalized in seen:
                continue
            seen.add(normalized)
            document = self.documents.get(normalized)
            if document is not None:
                result.append(document)
        return result


async def _settle_breach(
    breach_task: asyncio.Task | None, breach_deadline: float | None,
) -> BreachReport:
    report = BreachReport(error=True)
    if breach_task is not None and breach_deadline is not None:
        try:
            if breach_task.done():
                report = breach_task.result()
            else:
                async with asyncio.timeout_at(breach_deadline):
                    report = await asyncio.shield(breach_task)
        except Exception:
            report = BreachReport(error=True)
    return report


def _audit_scan_result(
    work: _ScanWork, selected: PolicyDocument | None, report: BreachReport,
    response: ScanV2Response | None = None,
) -> None:
    if not work.audit_scan:
        return
    findings_data = []
    highest_level = "SAFE"
    if response and response.analysis and response.analysis.findings:
        findings_data = [
            {
                "category": f.category,
                "quote": f.exact_quote[:300],
                "exact_quote": f.exact_quote[:300],
                "level": f.potential_concern_level,
                "explanation": f.explanation,
                "risk_summary": f.explanation,
            }
            for f in response.analysis.findings[:5]
        ]
        if any(f.potential_concern_level == "high" for f in response.analysis.findings):
            highest_level = "HIGH"
        elif any(f.potential_concern_level == "medium" for f in response.analysis.findings):
            highest_level = "MEDIUM"
    work.hooks.audit(
        "scan", work.url, canary_detected=False, kill_switch_triggered=False,
        breach_report=report, policy_url=selected.final_url if selected else "",
        fetch_method=selected.fetch_method if selected else "",
        trigger=work.trigger,
        findings=findings_data,
        risk_level=highest_level,
        summary=response.analysis.summary if response and response.analysis else "",
    )


async def _run_scan(
    payload: ScanV2Request, work: _ScanWork, state: _LoopState,
) -> ScanV2Response:
    response = ScanV2Response(request_id=payload.request_id, scan_id=uuid4().hex, requested_url=work.url)
    response.discovery.limitations.extend([
        "Only one selected main policy is analyzed as a single excerpt; supplements and other candidates are listed but not analyzed.",
        "Full section-level coverage, rendered page capture, PDF decoding, and independent cross-domain ownership verification are incomplete.",
    ])
    budget = ScanBudget()
    retriever = _ScanRetriever(work, response, budget)
    breach_task: asyncio.Task | None = None
    breach_deadline: float | None = None
    discovery_result = None
    retrieval_timed_out = False
    try:
        async with asyncio.timeout_at(work.retrieval_deadline):
            # Authorize the target before any third-party lookup. The transport
            # still resolves and pins every actual socket/redirect independently.
            try:
                await work.run(lambda: ensure_safe_url(work.url))
            except BlockedTargetError as exc:
                raise HTTPException(400, detail={"code": "BLOCKED_TARGET", "message": "Target could not be resolved safely."}) from exc
            retriever.checkpoint()
            domain = (urlparse(work.url).hostname or "").lower().rstrip(".")
            if domain.startswith("www."):
                domain = domain[4:]
            breach_task = work.start(lambda: work.thread(state.breaches, lookup_breaches, domain))
            breach_deadline = asyncio.get_running_loop().time() + _BREACH_DEADLINE

            original = await retriever.load_page(
                retriever.start_url,
                Provenance("direct request", chain=(retriever.start_url,), depth=0, source_kind="direct"),
            )
            discovery_result = await discover_policies(
                retriever.start_url,
                payload.context,
                inspect=retriever.inspect,
                load_page=retriever.load_page,
                parse_html=retriever.parse_html,
                parse_sitemap=retriever.parse_sitemap,
                original=original,
                budget=budget,
            )
            # Settle already-started security gates before analysis, but do not
            # extend the retrieval deadline while doing so.
            await work.drain(exclude={breach_task})
    except TimeoutError:
        retrieval_timed_out = True
        work.retrieval_closed = True
        response.security.kill_switch_state = "unresolved"
        response.actions.reasons.insert(0, "Security inspection did not finish within the retrieval deadline.")
        response.discovery.limitations.append("Discovery/retrieval reached the 90-second deadline.")
        response.discovery.limitations.append(
            "Security inspection is incomplete. No clearance is asserted; retained workers may still engage the global kill switch."
        )
    except CanaryDetectedError as exc:
        work.observe_canary(exc.document)
    except HTTPException:
        raise
    except asyncio.CancelledError:
        raise
    except Exception:
        response.discovery.state = "partial"
        response.discovery.limitations.append("Policy discovery failed before its search could finish.")

    work.checkpoint()
    start_document = retriever.documents.get(retriever.start_url)
    if start_document is not None:
        response.security.original_page_state = start_document.retrieval_state

    selected: PolicyDocument | None = None
    selected_url = discovery_result.selected_url if discovery_result is not None else None
    if discovery_result is not None:
        response.discovery = discovery_result.outcome
        response.discovery.limitations.extend([
            "Only one selected main policy is analyzed as a single excerpt; supplements and other candidates are listed but not analyzed.",
            "Full section-level coverage, rendered page capture, PDF decoding, and independent cross-domain ownership verification are incomplete.",
        ])
        documents = retriever.candidate_documents(discovery_result.candidate_urls)
        if selected_url is not None:
            selected_document = retriever.documents.get(normalize_url(selected_url) or selected_url)
            if selected_document is not None and selected_document not in documents:
                documents.append(selected_document)
    else:
        documents = retriever.candidate_documents()

    if retrieval_timed_out:
        response.discovery.state = "partial"
        response.discovery.selection_token = None
        response.discovery.selected_document_ids = []
        selected_url = None

    for note in budget.limitations:
        if note not in response.discovery.limitations:
            response.discovery.limitations.append(note)
    if budget.limited and response.discovery.state == "located":
        response.discovery.state = "partial"

    for document in documents:
        if document.selected:
            continue
        if not document.rejection_reason and not document.selection_reason:
            document.rejection_reason = (
                "Not selected by the deterministic applicability ranking within the discovery limits."
            )
    response.documents = documents
    response.discovery.candidates = documents

    if selected_url is not None:
        candidate = retriever.documents.get(normalize_url(selected_url) or selected_url)
        result = retriever.fetched.get(normalize_url(selected_url) or selected_url)
        if candidate is not None and candidate.retrieval_state == "retrieved" and result is not None:
            selected = candidate
            selected.selected = True
            selected.rejection_reason = ""
            response.discovery.selected_document_ids = [selected.document_id]
            response.analysis.coverage.declared_document_ids = [selected.document_id]
            response.analysis.coverage.stop_reasons.append(
                "Only a single excerpt per selected document is processed; eligible section coverage is unknown."
            )
            if not retrieval_timed_out:
                reused = None
                if work.policy_observer is not None:
                    canonical = await work.run(lambda: work.parse(lambda: asyncio.to_thread(
                        _canonical_policy, result.html,
                    )))
                    work.checkpoint()
                    reused = work.policy_observer(selected, canonical)
                if reused is not None:
                    response.analysis = reused.model_copy(deep=True)
                else:
                    await _analyze_excerpt(result, selected, response, work, state)

    if selected is None:
        if response.discovery.state == "selection_needed" and not retrieval_timed_out:
            token = selection_tokens.issue(
                target_url=work.url,
                context=payload.context,
                generation=work.generation,
                request_id=payload.request_id,
                documents=documents,
            )
            if token:
                response.discovery.selection_token = token
                response.discovery.limitations.append(
                    "Multiple plausible policy documents remain; use the short-lived selection token to continue with one candidate."
                )
            else:
                response.discovery.state = "partial"
                response.discovery.limitations.append(
                    "A policy selection was required, but no eligible candidate could be offered for explicit selection."
                )
        if response.discovery.state == "located":
            response.discovery.state = "partial"
            response.discovery.limitations.append(
                "A policy was marked located without a usable retrieved document; no analysis was scheduled."
            )
        if retrieval_timed_out:
            response.analysis.coverage.stop_reasons.append("Retrieval deadline reached; analysis was not scheduled.")
        elif response.discovery.state == "selection_needed" and response.discovery.selection_token:
            response.analysis.coverage.stop_reasons.append(
                "No policy was analyzed automatically; explicit selection is required."
            )
        else:
            response.analysis.coverage.stop_reasons.append("No retrieved policy document was selected.")

    report = await _settle_breach(breach_task, breach_deadline)
    response.breach = BreachOutcome(
        state="unavailable" if report.error else "success",
        evidence=BreachEvidence(
            found=report.found, count=report.count, names=list(report.names), tags=list(report.tags),
            latest_year=report.latest_year, exposed_records=report.exposed_records, checksum=report.checksum,
        ),
    )
    if not response.actions.eligible:
        response.actions = evaluate_actions(
            response,
            user_jurisdiction=payload.context.region,
        )
    work.checkpoint()
    _audit_scan_result(work, selected, report, response)
    return response


async def _run_selection(
    payload: ScanV2Request, work: _ScanWork, state: _LoopState,
) -> ScanV2Response:
    """Continue one server-held candidate without re-running domain discovery."""
    try:
        candidate, _record = selection_tokens.consume(
            payload.selection_token or "",
            candidate_id=payload.candidate_id or "",
            target_url=work.url,
            context=payload.context,
            generation=work.generation,
        )
    except SelectionTokenError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    response = ScanV2Response(request_id=payload.request_id, scan_id=uuid4().hex, requested_url=work.url)
    response.discovery.limitations.extend([
        "This continuation analyzes one explicitly selected, server-held candidate; domain-wide discovery was not re-run.",
        "Only a single excerpt is processed; section coverage and independent legal applicability remain incomplete.",
    ])
    budget = ScanBudget()
    retriever = _ScanRetriever(work, response, budget)
    breach_task: asyncio.Task | None = None
    breach_deadline: float | None = None
    document: PolicyDocument | None = None
    retrieved: FetchResult | None = None
    selected: PolicyDocument | None = None
    try:
        async with asyncio.timeout_at(work.retrieval_deadline):
            try:
                await work.run(lambda: ensure_safe_url(work.url))
            except BlockedTargetError as exc:
                raise HTTPException(400, detail={"code": "BLOCKED_TARGET", "message": "Target could not be resolved safely."}) from exc
            retriever.checkpoint()
            domain = (urlparse(work.url).hostname or "").lower().rstrip(".")
            if domain.startswith("www."):
                domain = domain[4:]
            breach_task = work.start(lambda: work.thread(state.breaches, lookup_breaches, domain))
            breach_deadline = asyncio.get_running_loop().time() + _BREACH_DEADLINE

            provenance = Provenance(
                "user-selected candidate", candidate.link_label,
                chain=tuple(candidate.discovery_chain) or (retriever.start_url,),
                depth=0, source_kind="direct",
            )
            evidence = await retriever.inspect(candidate.requested_url, provenance)
            document = evidence.document if evidence is not None else None
            retrieved = evidence.result if evidence is not None else None
            await work.drain(exclude={breach_task})
    except TimeoutError:
        work.retrieval_closed = True
        response.security.kill_switch_state = "unresolved"
        response.discovery.state = "partial"
        response.discovery.limitations.append("The selected candidate was not retrieved within the 90-second deadline.")
        response.discovery.limitations.append(
            "Security inspection is incomplete. No clearance is asserted; retained workers may still engage the global kill switch."
        )
        response.analysis.coverage.stop_reasons.append("Retrieval deadline reached; analysis was not scheduled.")
    except CanaryDetectedError as exc:
        work.observe_canary(exc.document)
    except HTTPException:
        raise
    except asyncio.CancelledError:
        raise
    except Exception:
        response.discovery.state = "partial"
        response.discovery.limitations.append("The selected candidate could not be retrieved or inspected.")

    work.checkpoint()
    if document is not None:
        response.documents = [document]
        response.discovery.candidates = [document]
        if document.retrieval_state != "retrieved" or retrieved is None:
            if document.retrieval_state == "blocked":
                response.discovery.state = "blocked"
            elif document.retrieval_state == "rendering_required":
                response.discovery.state = "rendering_required"
            elif response.discovery.state != "partial":
                response.discovery.state = "partial"
            documented_reason = document.rejection_reason or "The selected candidate was not retrieved as readable content."
            document.selected = False
            document.rejection_reason = documented_reason
            response.analysis.coverage.stop_reasons.append("The selected candidate was not retrieved; no analysis was run.")
        else:
            new_hash = hashlib.sha256(retrieved.html.encode("utf-8")).hexdigest()
            if new_hash != candidate.content_hash:
                document.selected = False
                document.rejection_reason = "The selected document changed after discovery; its content hash no longer matches."
                document.selection_reason = "Selection must be repeated against the current document."
                response.discovery.state = "selection_needed"
                response.discovery.limitations.append(
                    "The selected document changed since discovery; analysis was not run on the new content."
                )
                response.analysis.coverage.stop_reasons.append(
                    "Content changed after discovery; a new explicit selection is required."
                )
                token = selection_tokens.issue(
                    target_url=work.url,
                    context=payload.context,
                    generation=work.generation,
                    request_id=payload.request_id,
                    documents=[document],
                )
                if token:
                    response.discovery.selection_token = token
                else:
                    response.discovery.state = "partial"
                    response.discovery.limitations.append(
                        "The changed document could not be offered for a new selection."
                    )
            else:
                document.type = candidate.type  # type: ignore[assignment]
                document.audience = candidate.audience
                document.product = candidate.product
                document.language = candidate.language
                document.stated_region = candidate.stated_region
                document.discovery_source = candidate.discovery_source or document.discovery_source
                document.discovery_chain = list(candidate.discovery_chain) or document.discovery_chain
                document.link_label = candidate.link_label
                document.external_host = candidate.external_host
                document.ownership_evidence = candidate.ownership_evidence
                document.applicability = "unverified"
                document.selected = True
                document.rejection_reason = ""
                document.selection_reason = (
                    "Explicitly selected by the user from the server-held discovery candidates. "
                    "The content hash matched the discovered document."
                )
                selected = document
                response.discovery.state = "partial" if budget.limited else "located"
                response.discovery.selected_document_ids = [document.document_id]
                response.analysis.coverage.declared_document_ids = [document.document_id]
                response.analysis.coverage.stop_reasons.append(
                    "Only the selected document's excerpt is processed; eligible section coverage is unknown."
                )
                if document.type == "privacy_supplement":
                    response.discovery.limitations.append(
                        "The selected document is a supplement; it may not replace the main privacy policy."
                    )
                reused = None
                if work.policy_observer is not None:
                    canonical = await work.run(lambda: work.parse(lambda: asyncio.to_thread(
                        _canonical_policy, retrieved.html,
                    )))
                    work.checkpoint()
                    reused = work.policy_observer(document, canonical)
                if reused is not None:
                    response.analysis = reused.model_copy(deep=True)
                else:
                    await _analyze_excerpt(retrieved, document, response, work, state)
    else:
        response.discovery.state = "partial"
        response.discovery.limitations.append("The selected candidate produced no inspectable document evidence.")
        response.analysis.coverage.stop_reasons.append("No document evidence was retained for the selection.")

    for note in budget.limitations:
        if note not in response.discovery.limitations:
            response.discovery.limitations.append(note)
    if budget.limited and response.discovery.state == "located":
        response.discovery.state = "partial"
    if response.documents:
        response.discovery.candidates = response.documents

    report = await _settle_breach(breach_task, breach_deadline)
    response.breach = BreachOutcome(
        state="unavailable" if report.error else "success",
        evidence=BreachEvidence(
            found=report.found, count=report.count, names=list(report.names), tags=list(report.tags),
            latest_year=report.latest_year, exposed_records=report.exposed_records, checksum=report.checksum,
        ),
    )
    if not response.actions.eligible:
        response.actions = evaluate_actions(
            response,
            user_jurisdiction=payload.context.region,
        )
    work.checkpoint()
    _audit_scan_result(work, selected, report, response)
    return response


async def _analyze_excerpt(
    document: FetchResult, metadata: PolicyDocument, response: ScanV2Response,
    work: _ScanWork, state: _LoopState,
) -> None:
    work.analysis_deadline = asyncio.get_running_loop().time() + _ANALYSIS_DEADLINE
    try:
        async with asyncio.timeout_at(work.analysis_deadline):
            is_pdf = document.content_type.strip().lower().startswith("application/pdf") or bool(document.raw_bytes)
            if is_pdf:
                parse_result = await parse_pdf(document.raw_bytes)
                if parse_result.state == "success" and parse_result.pages:
                    sections = [
                        PolicySection(
                            section_id=f"{metadata.document_id}-p{p.page_number}",
                            document_id=metadata.document_id,
                            heading=f"Page {p.page_number}",
                            text=p.text,
                            start_offset=0,
                            end_offset=len(p.text),
                        )
                        for p in parse_result.pages
                        if p.state == "extracted" and p.text.strip()
                    ]
                    canonical_doc = CanonicalDocument(
                        document_id=metadata.document_id,
                        canonical_text="\n\n".join(s.text for s in sections),
                        sections=sections,
                    )
                    text = canonical_doc.canonical_text
                    cloaked = False
                else:
                    response.analysis.state = "partial"
                    response.analysis.errors.append(
                        f"PDF parsing outcome: {parse_result.state}. {parse_result.error_message}".strip()
                    )
                    response.analysis.coverage.stop_reasons.append(
                        f"PDF document processing outcome: {parse_result.state}."
                    )
                    response.analysis.summary = f"PDF processing limitation ({parse_result.state})."
                    return
            else:
                cloaked, text = await work.run(
                    lambda: work.parse(lambda: asyncio.to_thread(_parse_policy, document.html), phase="analysis")
                )
                response.security.cloaked_content_detected |= cloaked
                if not text.strip():
                    response.analysis.state = "unavailable"
                    response.analysis.errors.append("The retrieved policy contained no usable sanitized text.")
                    response.analysis.summary = "Analysis unavailable."
                    return

                canonical_doc = await work.run(
                    lambda: work.parse(
                        lambda: asyncio.to_thread(extract_policy_document, document.html, metadata.document_id),
                        phase="analysis",
                    )
                )

            sections = canonical_doc.sections if canonical_doc else []
            if sections:
                response.analysis.coverage.eligible_sections = len(sections)
                max_sections = 32
                collected_findings: list[PolicyFinding] = []
                seen_quotes: set[str] = set()

                for idx, section in enumerate(sections):
                    if idx >= max_sections:
                        remaining = len(sections) - idx
                        response.analysis.coverage.skipped_sections += remaining
                        response.analysis.coverage.stop_reasons.append(
                            f"Model-call budget reached ({max_sections} sections); skipped {remaining} sections."
                        )
                        break

                    work.checkpoint()
                    analyze_fn = (
                        lambda sec=section: analyze_section(sec, authorize_call=work.before_model)
                    )
                    try:
                        sec_findings = await work.run(
                            lambda: work.thread(state.models, analyze_fn, phase="analysis")
                        )
                        response.analysis.coverage.processed_sections += 1
                        for f in sec_findings:
                            q_key = (f.category, f.exact_quote.strip().lower())
                            if q_key not in seen_quotes:
                                seen_quotes.add(q_key)
                                collected_findings.append(f)
                    except AnalysisBudgetExceeded:
                        response.analysis.coverage.failed_sections += 1
                        response.analysis.coverage.stop_reasons.append("Model budget exceeded during section analysis.")
                        break
                    except Exception as err:
                        response.analysis.coverage.failed_sections += 1
                        logger.warning("Section analysis failed for %s: %s", section.section_id, err)

                response.analysis.findings = collected_findings
                is_full = (
                    response.analysis.coverage.processed_sections == response.analysis.coverage.eligible_sections
                    and response.analysis.coverage.failed_sections == 0
                    and response.analysis.coverage.skipped_sections == 0
                )
                response.analysis.state = "complete" if is_full else "partial"
                if collected_findings:
                    response.analysis.summary = (
                        f"{'Complete' if is_full else 'Partial'} analysis: identified {len(collected_findings)} "
                        f"potential concerns across {response.analysis.coverage.processed_sections} sections."
                    )
                else:
                    response.analysis.summary = (
                        f"No specific concerns identified across {response.analysis.coverage.processed_sections} "
                        "analyzed sections; coverage limitations and uninspected supplements remain."
                    )
            else:
                analyze = analyze_policy if work.before_model is None else (
                    lambda value: analyze_policy(value, authorize_call=work.before_model)
                )
                raw = await work.run(lambda: work.thread(state.models, analyze, text, phase="analysis"))
                work.checkpoint()
                parsed = PolicyAnalysis.model_validate(raw)
                quote = parsed.clause.strip()
                if (quote and quote not in text) or (not quote and parsed.risk_level != "NONE"):
                    raise ValueError("Invalid source quotation")
                response.analysis.state = "partial"
                response.analysis.coverage.processed_excerpts = 1
                if quote and parsed.risk_level in {"MEDIUM", "HIGH"}:
                    start = text.index(quote)
                    response.analysis.findings.append(PolicyFinding(
                        category="other",
                        explanation="Potential privacy concern in a source-matched excerpt; not a legal conclusion.",
                        potential_concern_level="high" if parsed.risk_level == "HIGH" else "medium",
                        document_id=metadata.document_id,
                        section_id="legacy-excerpt",
                        exact_quote=quote,
                        source_location=f"Extracted excerpt characters {start}–{start + len(quote)} (not full-document offsets)",
                        applicability_caveats=[
                            "Document audience, product, and regional applicability have not been verified.",
                            "Definitions, exceptions, and other sections may change the interpretation.",
                        ],
                    ))
                    response.analysis.summary = "Potential privacy concern identified in a partially analyzed excerpt."
                else:
                    response.analysis.summary = "No specific concerns identified in the analyzed text; coverage and applicability remain incomplete."
            response.actions = evaluate_actions(
                response,
                user_jurisdiction=None,
                policy_text=text,
            )
    except AnalysisBudgetExceeded:
        response.analysis.state = "unavailable"
        response.analysis.errors.append("Automatic model-call budget reached; no new model request was authorized.")
        response.analysis.coverage.stop_reasons.append("Automatic model-call budget exhausted.")
    except TimeoutError:
        work.analysis_closed = True
        response.analysis.state = "unavailable"
        response.analysis.errors.append("Analysis reached the 60-second deadline.")
        response.analysis.coverage.stop_reasons.append("Analysis deadline reached; running workers retain their permits until completion.")
    except (ValidationError, ValueError, TypeError) as err:
        response.analysis.state = "unavailable"
        response.analysis.errors.append(f"Model unavailable or validation failure: {err}")
    except HTTPException:
        raise
    except Exception as exc:
        response.analysis.state = "unavailable"
        response.analysis.errors.append(f"Policy analysis failed: {exc}")
    if response.analysis.state == "unavailable":
        response.analysis.summary = "Analysis unavailable."
