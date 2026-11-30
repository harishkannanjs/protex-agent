"""Protex API: sanitize untrusted pages and enforce the kill switch."""

import asyncio
import hashlib
import json
import logging
import os
import re
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlparse
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import JSONResponse, Response

from . import config
from .analyzer import analyze_policy, audit_platform_policy
from .exposure import BreachReport, lookup_breaches
from .extractor import extract_main_text
from .fetcher import (
    CanaryDetectedError,
    FetchResult,
    close_fetch_clients,
    fetch_document,
    run_parsing,
)
from .models import (
    CaptureRequest,
    ExposureAuditRequest,
    ExposureAuditResponse,
    KillResponse,
    ResetRequest,
    ScanRequest,
    ScanResponse,
    ScanV2Request,
    ScanV2Response,
)
from .exposure_audit import execute_exposure_audit
from .actions import (
    ActionEligibility,
    ActionEvaluateRequest,
    LegalDraft,
    LegalDraftRequest,
    evaluate_actions,
    generate_deletion_draft,
)
from .capture import process_captured_page
from .mail_api import create_mail_router
from .monitor_api import create_monitor_router
from .monitoring import MonitorService
from .net_guard import BlockedTargetError, public_only_targets, validate_url
from .platform_finder import extract_platform_info
from .policy_resolver import PolicyCanaryDetected, resolve_policy_url
from .sanitizer import check_canary, has_hidden_content, sanitize_html
from .scan_coordinator import ScanHooks, coordinate_scan

# lookup_breaches() is the evidence-producing form of check_breaches(); the
# scan response and audit line need the full report, not only a boolean.


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Start durable monitoring and release pooled clients on shutdown."""
    try:
        await _monitor_service.start()
        _restore_persisted_kill()
        yield
    finally:
        await _monitor_service.stop()
        await close_fetch_clients()


app = FastAPI(
    title="Protex API",
    description=(
        "Scans untrusted web pages for hidden prompt-injection payloads "
        "before an agent reads them."
    ),
    version="0.1.0",
    lifespan=lifespan,
)

# Chrome extension IDs consist of exactly 32 characters in the a-p alphabet.
# Do not honor the historical CORS_ORIGINS="*" or ordinary website origins.
_CHROME_EXTENSION_ORIGIN = r"chrome-extension://[a-p]{32}"

app.add_middleware(
    CORSMiddleware,
    allow_origins=[],
    allow_origin_regex=f"^{_CHROME_EXTENSION_ORIGIN}$",
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)

# DNS rebinding protection: accept only the two explicitly supported hosts.
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["localhost", "127.0.0.1"],
    www_redirect=False,
)


@app.middleware("http")
async def guard_browser_requests(request: Request, call_next):
    """CORS alone cannot stop a no-cors POST from changing the kill switch."""
    if request.url.path == "/favicon.ico":
        return await call_next(request)
    origin = request.headers.get("origin")
    extension_origin = origin is not None and re.fullmatch(
        _CHROME_EXTENSION_ORIGIN, origin
    ) is not None
    if origin is not None and not extension_origin:
        return JSONResponse({"detail": {"code": "ORIGIN_DENIED", "message": "Browser origin is not allowed."}}, status_code=403)
    if not extension_origin and (
        request.headers.get("sec-fetch-site") in {"cross-site", "same-site"}
        or (request.method not in {"GET", "HEAD"} and request.headers.get("sec-fetch-mode") == "no-cors")
    ):
        return JSONResponse({"detail": {"code": "ORIGIN_DENIED", "message": "Cross-site request is not allowed."}}, status_code=403)
    return await call_next(request)

logger = logging.getLogger("protex.audit")

# Audit trail lives at <repo root>/traces/audit.jsonl. Override with
# PROTEX_TRACES_DIR when the default location is not writable (e.g. Docker).
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_TRACES_DIR = Path(os.getenv("PROTEX_TRACES_DIR", str(_PROJECT_ROOT / "traces")))
_AUDIT_LOCK = threading.Lock()
_AUDIT_LOG = None
try:
    _TRACES_DIR.mkdir(parents=True, exist_ok=True)
    _AUDIT_LOG = _TRACES_DIR / "audit.jsonl"
except OSError as exc:
    logger.warning("Audit trail disabled: cannot create %s (%s)", _TRACES_DIR, exc)

# Hard ceiling on fetched HTML. The fetch ladder reads at most 2 MB + 1 byte,
# so this guard preserves the existing 413 contract without re-buffering an
# unbounded response.
_MAX_PAYLOAD_BYTES = 2_000_000
_KILL_GENERATION = 0
_KILL_STATE_LOCK = threading.Lock()

_CLOAKED_RISK = (
    "Cloaked DOM content detected (hidden elements or comments); "
    "potential prompt-injection vector was neutralized."
)

# Never auto-draft legal threats against the public sector or education.
_RESTRICTED_LABELS = {"gov", "mil", "edu"}
_RESTRICTED_ENTITY_RISK = (
    "Public sector or educational entity detected. Automated legal deletion "
    "requests are disabled for this domain. Please review manually."
)

# Only MEDIUM/HIGH findings justify an automated legal deletion demand.
# UNKNOWN is the "LLM unavailable" state: it must never be drafted.
_RISK_LEVELS = {"SAFE", "MEDIUM", "HIGH", "NONE", "UNKNOWN"}
_DRAFTABLE_RISK_LEVELS = {"HIGH", "MEDIUM"}

_DRAFT_SUBJECT = "CCPA/GDPR Data Deletion Request"

_DRAFT_BODY_TEMPLATE = """To the Privacy Officer of {domain},

I am writing to demand the deletion of all personal information your organization holds about me, pursuant to {law}. Please delete all covered personal information, direct your service providers and contractors to do the same, and confirm completion in writing within the statutory timeframe.

This request is based on the following findings for {domain}:
{findings}

Sincerely,
[Your Name]
"""


def _normalize_domain(domain: str) -> str:
    """Lowercase a hostname, drop a leading ``www.`` and any root dot."""
    normalized = (domain or "").strip().lower().rstrip(".")
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    if normalized.startswith("www."):
        normalized = normalized[4:]
    return normalized


def determine_jurisdiction(domain: str) -> tuple[str, str]:
    """Return (region, applicable deletion law) for the domain's TLD.

    Public-sector and education targets are caught separately by
    is_restricted_entity() before any draft is generated.
    """
    normalized = _normalize_domain(domain)

    if normalized.endswith(".in"):
        return ("India", "the Digital Personal Data Protection Act (DPDP Act) 2023")
    if normalized.endswith(".uk"):
        return (
            "United Kingdom",
            "the UK General Data Protection Regulation (UK GDPR)",
        )
    if normalized.endswith(".ca"):
        return (
            "Canada",
            "the Personal Information Protection and Electronic Documents Act "
            "(PIPEDA) and CCPA where applicable",
        )
    if normalized.endswith((".de", ".fr", ".eu", ".es", ".it")):
        return (
            "European Union",
            "Article 17 of the General Data Protection Regulation (GDPR)",
        )
    return (
        "Global/California",
        "the California Consumer Privacy Act (CCPA) and Article 17 of the GDPR",
    )


def _build_draft_request(
    domain: str,
    law_string: str,
    policy_risk: str,
    breach_found: bool,
) -> str:
    """Return a pre-filled mailto: deletion demand, or "" when nothing was found."""
    domain = _normalize_domain(domain)
    if (
        not domain
        or is_restricted_entity(domain)
        or (not policy_risk and not breach_found)
    ):
        return ""

    findings = []
    if policy_risk:
        findings.append(f"- {policy_risk}")
    if breach_found:
        findings.append(f"- Public breach-corpus exposure was identified for {domain}.")

    body = _DRAFT_BODY_TEMPLATE.format(
        domain=domain,
        law=law_string,
        findings="\n".join(findings),
    )

    return (
        f"mailto:privacy@{domain}"
        f"?subject={quote(_DRAFT_SUBJECT, safe='')}"
        f"&body={quote(body, safe='')}"
    )


def is_restricted_entity(domain: str) -> bool:
    """True for government, military, and educational domains.

    Every DNS label is checked, so ``agency.gov.uk``, ``mit.edu``, and
    ``agency.gov.in`` are covered -- not only the literal suffixes.
    """
    labels = _normalize_domain(domain).split(".")
    return any(label in _RESTRICTED_LABELS for label in labels)


def _normalize_policy_result(result: str) -> str:
    """Map the analyzer's "None"/empty sentinel to an empty policy_risk."""
    text = (result or "").strip()
    if not text:
        return ""
    if text.strip("\"'").rstrip(".").strip().lower() == "none":
        return ""
    return text


def _normalize_risk_level(level: str) -> str:
    """Coerce the analyzer's severity label to the API's closed set."""
    normalized = (level or "NONE").strip().upper()
    return normalized if normalized in _RISK_LEVELS else "NONE"


async def _parse_document(html_text: str) -> tuple[bool, str]:
    """All three DOM passes execute in threads, in sanitization order."""
    sanitized_html = await asyncio.to_thread(sanitize_html, html_text)
    cloaked = await asyncio.to_thread(has_hidden_content, html_text)
    policy_text = await asyncio.to_thread(extract_main_text, sanitized_html)
    return cloaked, policy_text


def _format_breach_tags(tags: tuple[str, ...]) -> str:
    """Join a bounded set of exposed-data labels for the metadata pill."""
    if not tags:
        return ""
    visible = list(tags[:4])
    suffix = f" +{len(tags) - 4} more" if len(tags) > 4 else ""
    return ", ".join(visible) + suffix


def _audit_url(url: str) -> str:
    """Never persist URL credentials, query parameters, or fragments."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return ""
        host = parsed.hostname
        if ":" in host:
            host = f"[{host}]"
        authority = f"{host}:{parsed.port}" if parsed.port is not None else host
        return parsed._replace(netloc=authority, query="", fragment="").geturl()
    except ValueError:
        return ""


def _audit(
    action: str,
    url: str,
    *,
    canary_detected: bool,
    kill_switch_triggered: bool,
    breach_report: BreachReport | None = None,
    policy_url: str = "",
    fetch_method: str = "",
    **extra,
) -> None:
    """Append one JSONL record to the audit trail; never break the scan path."""
    if _AUDIT_LOG is None:
        return

    # Unpack nested extra dict if caller passed extra={...}
    if "extra" in extra and isinstance(extra["extra"], dict):
        nested = extra.pop("extra")
        for k, v in nested.items():
            extra.setdefault(k, v)

    now = datetime.now(timezone.utc)
    record = {
        "timestamp": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "url": _audit_url(url),
        "action": action,
        "canary_detected": canary_detected,
        "kill_switch_triggered": kill_switch_triggered,
    }
    if "trigger" in extra and extra["trigger"]:
        record["trigger"] = str(extra["trigger"])
    if "findings" in extra and extra["findings"]:
        record["findings"] = extra["findings"]
    if "summary" in extra and extra["summary"]:
        record["summary"] = str(extra["summary"])
    if "risk_level" in extra and extra["risk_level"]:
        record["risk_level"] = str(extra["risk_level"]).upper()
    if "overall_risk" in extra and extra["overall_risk"]:
        record["overall_risk"] = str(extra["overall_risk"]).upper()
        if "risk_level" not in record:
            record["risk_level"] = record["overall_risk"]
    if "policy_risk" in extra and extra["policy_risk"]:
        record["policy_risk"] = str(extra["policy_risk"])
    if "safe" in extra:
        record["safe"] = bool(extra["safe"])
    if "total_breaches" in extra:
        tb = int(extra["total_breaches"] or 0)
        record["total_breaches"] = tb
        if tb > 0:
            record["breach_found"] = True
            record["breach_count"] = tb
    if "total_pastes" in extra:
        record["total_pastes"] = int(extra["total_pastes"] or 0)
    if "total_footprints" in extra:
        record["total_footprints"] = int(extra["total_footprints"] or 0)
    if policy_url:
        record["policy_url"] = _audit_url(policy_url)
    if fetch_method:
        record["fetch_method"] = fetch_method
    if breach_report is not None:
        record.update(
            {
                "breach_found": breach_report.found,
                "breach_status": "error" if breach_report.error else "success",
                "breach_count": breach_report.count,
                "breach_names": list(breach_report.names),
                "breach_tags": list(breach_report.tags),
                "breach_year": breach_report.latest_year,
                "breach_records": breach_report.exposed_records,
                "breach_checksum": breach_report.checksum,
            }
        )
    try:
        with _AUDIT_LOCK:
            with _AUDIT_LOG.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\n")
    except OSError as exc:
        logger.warning("Audit write failed (%s): %s", _AUDIT_LOG, exc)


# Monitoring events carry a stable event_id so crash recovery can replay an
# append safely. The in-memory set is rebuilt from the retained journal at
# startup; one local writer process guarantees no cross-process race.
_AUDIT_EVENT_IDS: set[str] = set()


def _load_audit_event_ids() -> None:
    if _AUDIT_LOG is None or not _AUDIT_LOG.exists():
        return
    try:
        with _AUDIT_LOCK:
            with _AUDIT_LOG.open("r", encoding="utf-8-sig", errors="replace") as handle:
                for line in handle:
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    event_id = record.get("event_id")
                    if isinstance(event_id, str) and event_id:
                        _AUDIT_EVENT_IDS.add(event_id)
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("Audit index could not be loaded (%s): %s", _AUDIT_LOG, exc)


def _audit_record(record: dict) -> None:
    """Idempotently append a monitoring event and raise when persistence fails.

    The monitor service relies on this exception to latch unattended work off
    rather than silently continuing without an audit trail.
    """
    if _AUDIT_LOG is None:
        raise OSError("Audit trail is unavailable.")
    event_id = record.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        raise ValueError("Monitoring audit record requires a stable event_id.")
    with _AUDIT_LOCK:
        if event_id in _AUDIT_EVENT_IDS:
            return
        with _AUDIT_LOG.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        _AUDIT_EVENT_IDS.add(event_id)


_load_audit_event_ids()


def _record_monitor_control(active: bool, generation: int) -> None:
    """Mirror a kill/reset transition into durable monitoring state.

    The monitoring service owns its own lock ordering and never calls back into
    the API while holding its store lock, so this cannot deadlock the kill path.
    """
    service = globals().get("_monitor_service")
    if service is None:
        return
    try:
        service.record_control(active, generation)
    except Exception:  # A control write must never mask the security stop.
        logger.warning("Monitoring control transition could not be persisted.", exc_info=True)


def _engage_canary_kill_switch(requested_url: str, document: FetchResult) -> None:
    """Trip the kill switch for a canary-bearing document and audit both events."""
    global _KILL_GENERATION
    with _KILL_STATE_LOCK:
        _KILL_GENERATION += 1
        config.KILL_SWITCH = True
        generation = _KILL_GENERATION
    policy_url = document.final_url or requested_url
    for action in ("scan", "emergency_kill"):
        _audit(
            action,
            requested_url,
            canary_detected=True,
            kill_switch_triggered=True,
            policy_url=policy_url,
            fetch_method=document.method,
        )
    _record_monitor_control(True, generation)
    raise HTTPException(
        status_code=403,
        detail={"code": "CANARY_DETECTED", "message": "Canary token detected. Kill switch engaged."},
    )


def _require_active(url: str, generation: int | None = None) -> None:
    """Distinguish an engaged switch from a pre-reset superseded request."""
    with _KILL_STATE_LOCK:
        killed = config.KILL_SWITCH
        current_generation = _KILL_GENERATION
    if killed:
        _audit(
            "blocked_kill_switch",
            url,
            canary_detected=False,
            kill_switch_triggered=True,
        )
        raise HTTPException(
            status_code=503,
            detail={"code": "KILL_SWITCH_ACTIVE", "message": "Kill switch is active. POST /reset to re-enable scanning."},
        )
    if generation is not None and generation != current_generation:
        raise HTTPException(
            status_code=409,
            detail={"code": "SCAN_SUPERSEDED", "message": "This scan belongs to an earlier kill/reset generation. Start a new scan."},
        )


@app.get("/", tags=["system"])
def root() -> dict[str, str]:
    """Root status and API service discovery."""
    return {
        "status": "online",
        "service": "PROTEX Autonomous Privacy Guardian API",
        "version": "0.1.0",
        "docs": "/docs",
        "health": "/health",
        "traces": "/traces",
    }


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    """Handle browser favicon requests cleanly."""
    return Response(status_code=204)


@app.get("/health")
def health() -> dict[str, str | int | bool]:
    """Liveness probe for the side panel and container orchestrators."""
    with _KILL_STATE_LOCK:
        return {"status": "healthy", "kill_switch_generation": _KILL_GENERATION, "kill_switch_active": config.KILL_SWITCH}


@app.get("/v1/models")
def list_models() -> dict[str, list[str]]:
    """Advertise the configured Gemini model to the side panel."""
    return {"models": ["gemini-2.5-flash"]}


def _scan_hooks() -> ScanHooks:
    return ScanHooks(
        generation=_kill_generation,
        require_active=_require_active,
        engage_canary=_engage_canary_kill_switch,
        audit=_audit,
    )


def _kill_generation() -> int:
    with _KILL_STATE_LOCK:
        return _KILL_GENERATION


def _monitor_kill_state() -> dict:
    with _KILL_STATE_LOCK:
        return {
            "kill_switch_active": config.KILL_SWITCH,
            "kill_switch_generation": _KILL_GENERATION,
        }


async def _monitor_scan_runner(
    payload: ScanV2Request,
    *,
    policy_observer,
    before_model,
    cancelled,
) -> ScanV2Response:
    """Run one unattended job through the existing guarded scan pipeline.

    Unattended work is forced into public-target mode even when the local Trap
    Pack demo enabled private targets, and it never writes the manual-scan audit
    row: the monitoring service emits its own durable job events.
    """
    with public_only_targets():
        return await coordinate_scan(
            payload,
            None,
            hooks=_scan_hooks(),
            cancelled=cancelled,
            policy_observer=policy_observer,
            before_model=before_model,
            audit_scan=False,
        )


_monitor_service = MonitorService(_monitor_scan_runner, _audit_record, _monitor_kill_state)
app.include_router(create_monitor_router(_monitor_service))
app.include_router(create_mail_router())


def _restore_persisted_kill() -> None:
    """Re-apply durable control state after a backend restart.

    The manual API keeps its generation in memory, so it must adopt even an
    inactive saved generation. Otherwise a later kill could be rejected as
    stale by the monitor and leave unattended work running while the manual
    API claims to be stopped.
    """
    control = _monitor_service.restored_control
    if not control:
        return
    global _KILL_GENERATION
    with _KILL_STATE_LOCK:
        _KILL_GENERATION = max(_KILL_GENERATION, int(control.get("kill_switch_generation", 0)))
        if control.get("kill_switch_active") is True:
            config.KILL_SWITCH = True
        generation = _KILL_GENERATION
        active = config.KILL_SWITCH
    if active:
        _record_monitor_control(True, generation)


@app.post("/v2/capture", response_model=ScanV2Response)
async def capture_v2(payload: CaptureRequest, request: Request) -> ScanV2Response:
    """Analyze an authorized browser tab capture with digest verification."""
    auth_header = request.headers.get("X-Protex-Installation-Token") or request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        auth_header = auth_header[7:]
    return await process_captured_page(payload, auth_token=auth_header, audit_hook=_audit)


@app.post("/v2/scan", response_model=ScanV2Response)
async def scan_v2(payload: ScanV2Request, request: Request) -> ScanV2Response:
    """Keep security, retrieval, applicability, analysis and breach outcomes separate."""
    return await coordinate_scan(payload, request, hooks=_scan_hooks())


@app.post("/v2/actions/evaluate", response_model=ActionEligibility)
def actions_evaluate(payload: ActionEvaluateRequest) -> ActionEligibility:
    """Evaluate whether an evidence-grounded action can be drafted."""
    return evaluate_actions(payload.scan, payload.user_jurisdiction)


@app.post("/v2/actions/draft", response_model=LegalDraft)
def actions_draft(payload: LegalDraftRequest) -> LegalDraft:
    """Generate a data erasure request requiring human review before transmission."""
    domain = (urlparse(payload.scan.requested_url).hostname or "").lower()
    summary = payload.scan.analysis.summary if payload.scan.analysis else ""
    return generate_deletion_draft(
        target_domain=domain,
        recipient_email=payload.recipient_email,
        user_name=payload.user_name,
        user_identifier=payload.user_identifier,
        jurisdiction=payload.jurisdiction,
        findings_summary=summary,
    )


@app.post("/v2/exposure/audit", response_model=ExposureAuditResponse)
async def exposure_audit_endpoint(payload: ExposureAuditRequest, request: Request) -> ExposureAuditResponse:
    """Multi-vector personal data exposure audit across breach ledgers and OSINT footprints."""
    _require_active("https://protex.local/exposure-audit")
    try:
        response = await execute_exposure_audit(payload)
        # Privacy-preserving audit log: log anonymized SHA-256 digest of identity criteria, never raw PII
        ident_seed = f"{payload.email}:{payload.username}:{payload.card_last4}".encode()
        ident_digest = hashlib.sha256(ident_seed).hexdigest()[:16]
        _audit(
            "exposure_audit",
            f"https://protex.local/exposure/{ident_digest}",
            canary_detected=False,
            kill_switch_triggered=False,
            safe=response.safe,
            overall_risk=response.overall_risk,
            risk_level=response.overall_risk,
            total_breaches=response.total_breaches,
            total_pastes=response.total_pastes,
            total_footprints=response.total_footprints,
            summary=response.summary or response.verdict,
        )
        return response
    except Exception as exc:
        logger.exception("Exposure audit failed: %s", exc)
        raise HTTPException(status_code=500, detail=f"Exposure audit encountered an error: {exc}") from exc



@app.post("/scan", response_model=ScanResponse)
async def scan(payload: ScanRequest, request: Request) -> ScanResponse:
    """Autonomous direct agent scan: discovers policies, extracts clauses, correlates breaches."""
    url = (payload.url or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail={"code": "INVALID_TARGET", "message": "Target URL cannot be empty."})
    trigger = getattr(payload, "trigger", "manual") or "manual"
    _require_active(url)
    try:
        validate_url(url)
    except BlockedTargetError as exc:
        _audit("blocked_local", url, canary_detected=False, kill_switch_triggered=False, trigger=trigger)
        raise HTTPException(status_code=400, detail={"code": "INVALID_TARGET", "message": str(exc)}) from exc

    # 1. Fetch original target document (resilient - security canary checked, but won't block if site rejects bots)
    target_doc = None
    cloaked = False
    try:
        target_doc = await asyncio.wait_for(fetch_document(url), timeout=5.0)
        if target_doc:
            if target_doc.truncated:
                _audit("payload_too_large", url, canary_detected=False, kill_switch_triggered=False, trigger=trigger)
            if check_canary(target_doc.html):
                _engage_canary_kill_switch(url, target_doc)
            cloaked = has_hidden_content(target_doc.html)
    except CanaryDetectedError as exc:
        _engage_canary_kill_switch(url, exc.document)
        raise
    except Exception as exc:
        logger.info("Direct target fetch skipped/non-fatal for %s: %s", url, exc)

    # 3. Domain & Platform extraction, plus concurrent breach lookup
    parsed_domain = (urlparse(url).hostname or "").lower().rstrip(".")
    if parsed_domain.startswith("www."):
        parsed_domain = parsed_domain[4:]
    platform_info = extract_platform_info(url, html=target_doc.html if target_doc else None)

    # XposedOrNot breach lookup with root domain correlation (concurrent)
    def _do_breach_lookup() -> BreachReport:
        _require_active(url)
        report = lookup_breaches(parsed_domain)
        if not report.found and platform_info.apex_domain and platform_info.apex_domain != parsed_domain:
            apex_report = lookup_breaches(platform_info.apex_domain)
            if apex_report.found:
                return apex_report
        return report

    breach_task = asyncio.create_task(asyncio.to_thread(_do_breach_lookup))

    # 4. Direct Model Policy Audit (Model directly finds policy, checks for dangers, decides OK/NOT OK)
    _require_active(url)
    audit_result = await asyncio.to_thread(
        audit_platform_policy,
        url=url,
        platform_name=platform_info.platform_name,
        domain=parsed_domain,
    )

    platform_name = audit_result.get("platform_name") or platform_info.platform_name
    policy_url = audit_result.get("policy_url") or f"https://{parsed_domain}/privacy"
    verdict = audit_result.get("verdict", "OK")
    risk_level = audit_result.get("risk_level", "SAFE")
    summary = audit_result.get("summary", "")
    raw_clause = audit_result.get("clause", "")

    if is_restricted_entity(parsed_domain):
        raw_clause = ""
        risk_level = "NONE"
        policy_verdict = _RESTRICTED_ENTITY_RISK
    else:
        policy_verdict = f"Policy is {verdict}. {summary}".strip()

    # Await concurrent breach lookup result
    try:
        breach_report = await breach_task
    except Exception as exc:
        logger.warning("Breach task failed: %s", exc)
        breach_report = BreachReport(error=True)

    # 5. Draft request URL (enforce draft_url ONLY if risk_level in _DRAFTABLE_RISK_LEVELS)
    target_domain_for_legal = platform_info.apex_domain or parsed_domain
    draft_url = ""
    if risk_level in _DRAFTABLE_RISK_LEVELS:
        law_code, law_string = determine_jurisdiction(target_domain_for_legal)
        draft_url = _build_draft_request(target_domain_for_legal, law_string, raw_clause, breach_report.found)

    # 6. Audit trace logging
    findings_data = [
        {
            "category": "privacy_liability",
            "quote": raw_clause[:300],
            "exact_quote": raw_clause[:300],
            "level": risk_level.lower(),
            "explanation": raw_clause,
            "risk_summary": raw_clause,
        }
    ] if raw_clause else []

    _audit(
        "scan",
        url,
        canary_detected=False,
        kill_switch_triggered=False,
        breach_report=breach_report,
        policy_url=policy_url,
        fetch_method="model_direct",
        trigger=trigger,
        findings=findings_data,
        risk_level=risk_level,
        policy_risk=raw_clause,
        summary=f"Audit for {platform_name} ({parsed_domain}): {verdict} ({risk_level}). {summary}",
    )

    return ScanResponse(
        status="sanitized" if cloaked else "clean",
        policy_url=policy_url,
        fetch_method="model_direct",
        platform_name=platform_name,
        policy_verdict=policy_verdict,
        policy_risk=raw_clause,
        risk_level=risk_level,
        breach_status="success" if not breach_report.error else "error",
        breach_found=breach_report.found,
        breach_count=breach_report.count,
        breach_names=list(breach_report.names),
        breach_tags=_format_breach_tags(tuple(breach_report.tags)),
        breach_year=str(breach_report.latest_year or ""),
        breach_records=breach_report.exposed_records or 0,
        breach_checksum=breach_report.checksum or "",
        draft_request_url=draft_url,
    )


@app.post("/kill", response_model=KillResponse)
def kill() -> KillResponse:
    """Engage the kill switch: every /scan request is rejected until /reset."""
    global _KILL_GENERATION
    with _KILL_STATE_LOCK:
        _KILL_GENERATION += 1
        config.KILL_SWITCH = True
        generation = _KILL_GENERATION
    _audit("manual_kill", "", canary_detected=False, kill_switch_triggered=True)
    _record_monitor_control(True, generation)
    return KillResponse(status="terminated", generation=generation)


@app.post("/reset", response_model=KillResponse)
def reset(payload: ResetRequest | None = None) -> KillResponse:
    """Compare-and-reset for the extension; retain explicit legacy manual reset."""
    with _KILL_STATE_LOCK:
        if payload is not None and payload.expected_generation != _KILL_GENERATION:
            raise HTTPException(409, detail={"code": "RESET_SUPERSEDED", "message": "A newer kill superseded this reset. Review the current state before re-arming."})
        config.KILL_SWITCH = False
        generation = _KILL_GENERATION
    _audit("reset", "", canary_detected=False, kill_switch_triggered=False)
    _record_monitor_control(False, generation)
    return KillResponse(status="active", generation=generation)


@app.get("/traces")
def get_traces(limit: int = 50) -> dict:
    """Return recent audit log entries and aggregate metrics for the dashboard."""
    with _KILL_STATE_LOCK:
        kill_active = config.KILL_SWITCH
        kill_generation = _KILL_GENERATION
    empty_result = {
        "traces": [],
        "total": 0,
        "kill_switch_active": kill_active,
        "kill_switch_generation": kill_generation,
        "metrics": {
            "total_scans": 0,
            "liabilities_flagged": 0,
            "breaches_found": 0,
            "canaries_neutralized": 0,
        },
    }

    if _AUDIT_LOG is None or not _AUDIT_LOG.exists():
        return empty_result

    try:
        with _AUDIT_LOCK:
            lines = _AUDIT_LOG.read_text(encoding="utf-8-sig", errors="replace").splitlines()

        records = []
        total_scans = 0
        liabilities_flagged = 0
        breaches_found = 0
        canaries_neutralized = 0

        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue

            action = rec.get("action", "")
            # All actual scan activities (direct scan, capture, background monitor, data exposure audit, blocked target)
            if action in ("scan", "capture", "monitor_scan", "exposure_audit", "blocked_local"):
                total_scans += 1

            # Breaches identified across platform lookups and exposure searches
            if rec.get("breach_found") is True or rec.get("total_breaches", 0) > 0 or rec.get("breach_count", 0) > 0:
                breaches_found += 1

            # Canary tokens and malicious threat vectors blocked
            if rec.get("canary_detected") or action in ("emergency_kill", "blocked_local", "blocked_kill_switch"):
                canaries_neutralized += 1

            # Policy liabilities and critical privacy concerns flagged
            risk = str(rec.get("risk_level", rec.get("overall_risk", ""))).upper()
            findings = rec.get("findings")
            has_concern_findings = False
            if isinstance(findings, list) and len(findings) > 0:
                for f in findings:
                    if isinstance(f, dict):
                        f_lvl = str(f.get("level", "")).lower()
                        if f_lvl in ("high", "medium", "critical", "concern"):
                            has_concern_findings = True
                            break
                if not has_concern_findings:
                    has_concern_findings = True

            if risk in ("HIGH", "MEDIUM", "CRITICAL"):
                liabilities_flagged += 1
            elif has_concern_findings:
                liabilities_flagged += 1
            elif rec.get("policy_risk") and not str(rec.get("policy_risk", "")).lower().startswith("no specific policy"):
                liabilities_flagged += 1
            elif rec.get("safe") is False and action == "exposure_audit":
                liabilities_flagged += 1

            records.append(rec)

        recent_records = list(reversed(records))[: max(1, min(limit, 500))]

        return {
            "traces": recent_records,
            "total": len(records),
            "kill_switch_active": kill_active,
            "kill_switch_generation": kill_generation,
            "metrics": {
                "total_scans": total_scans,
                "liabilities_flagged": liabilities_flagged,
                "breaches_found": breaches_found,
                "canaries_neutralized": canaries_neutralized,
            },
        }
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("Failed to read audit log: %s", exc)
        return empty_result


_TRAP_PACK_DIR = _PROJECT_ROOT / "tests" / "trap_pack"
if _TRAP_PACK_DIR.is_dir():
    app.mount("/demo", StaticFiles(directory=str(_TRAP_PACK_DIR), html=True), name="demo")

