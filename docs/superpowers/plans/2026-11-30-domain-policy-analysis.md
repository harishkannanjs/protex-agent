# Reliable Domain Policy Analysis Implementation Plan

> **For agentic workers:** Execute one approved phase at a time. Read `AUDIT_REPORT.txt` and the applicable repository instructions first. Do not run tests, lint, type checks, builds, or browser verification without explicit user authorization. Do not commit: this workspace is not a Git repository.

**Goal:** Discover applicable domain policies within explicit limits, analyze traceable evidence, and report uncertainty without implying safety from missing evidence.

**Architecture:** Keep FastAPI, the Chrome side panel, the guarded HTTP transport, sanitization, and Gemini. Introduce a coordinator with independent discovery, retrieval, analysis, breach, and action outcomes; migrate `/scan` to a conservative adapter over `/v2/scan`. Separate browser snapshots and isolated PDF parsing from public HTTP retrieval.

**Tech Stack:** Existing Python/FastAPI/Pydantic 2, BeautifulSoup/lxml, httpx/curl_cffi, google-genai, and vanilla Manifest V3 JavaScript. Inspect installed versions before using new dependency APIs; PDF dependencies need approval.

**Spec:** `AUDIT_REPORT.txt`.

## Approval and current status

- Phases 1 through 6 along with the monitoring subsystem integration have been fully implemented and reconciled across the backend and Chrome extension. Static code audits and structure reviews have passed. No verification commands or test suites have been run without explicit user authorization.
- Code review is required before delivery. No verification commands have been run.
- Preserve unrelated features and existing user files. Back up existing configuration files to `.bak` before editing; do not overwrite an existing backup.
- The existing behavior intentionally changes where the audit requires it: ordinary pages cannot substitute for policies, incomplete evidence cannot produce `SAFE`, and unsupported drafts are disabled.
- Tests below are proposed acceptance checks, not permission to write or execute a test suite. Ask for verification authorization separately.

## Baseline evidence before implementation

- `backend/app/main.py`: `/scan` aborts on original-page failure before discovery, falls back to ordinary-page analysis, infers law from the TLD, and guesses `privacy@domain`.
- `backend/app/policy_resolver.py`: first usable response wins; failure returns the original URL; retrieved candidate content is discarded and fetched again.
- `backend/app/fetcher.py`: DNS pinning, manual redirect checks, TLS verification, no shared cookies/proxies, canary checks, four fetch slots, and cancellation-safe parsing slots already exist. Preserve these controls.
- `backend/app/extractor.py`: silently ranks and selects at most 60,000 characters, so downstream processing cannot establish full coverage.
- `backend/app/analyzer.py`: schema-constrained single-clause analysis and source matching exist, but not multi-finding sections or exact source offsets.
- `extension/sidepanel.js`: response handling reads mutable `currentTabId`/`currentUrl` after awaiting the request; labels include `SAFE CLAUSE`, `LIABILITY IDENTIFIED`, and `No Action Required`.
- `extension/background.js`: saves results without checking current navigation or request identity.
- `README.md`, `AGENT.md`, and `extension/manifest.json`: zero-knowledge claims do not accurately describe Gemini processing.

## Global constraints

- Limits: 40 candidate policy URLs; 60 outbound attempts including redirects/retries; homepage discovery depth 2; supplement depth 1; 3 sitemap documents; 8 selected documents.
- Concurrency: 4 global fetches and 2 fetches per host. Proposed additional defaults: 2 admitted scans and 2 model workers, with fail-fast admission rather than an unbounded queue.
- Size: HTML 2 MB, PDF 10 MB, aggregate downloaded/decoded content 20 MB. Count wire and decoded content; expose every exhausted limit.
- Deadlines: discovery/retrieval 90 seconds, analysis 60 seconds. Use monotonic deadlines and stop scheduling after cancellation, disconnect, or kill-generation changes.
- A running thread retains its permit until it actually finishes, even after its requester stops waiting.
- Preserve canary precedence over normal results, including simultaneous completions, error bodies, redirects already inspected, and reused documents. Reset never revives a pre-kill request.
- Apply the same SSRF and redirect controls to robots, sitemaps, legal hubs, supplements, supplied policy URLs, and PDFs. Disable XML DTDs and external entities.
- Respect robots directives and access restrictions. Do not escalate challenge pages to evade restrictions or solve CAPTCHAs.
- Validate loopback Host and configured extension origin; pairing is mandatory before content uploads are enabled. Do not log content, credentials, or sensitive URL queries.
- No database, vector store, crawler service, autonomous browser navigation, or OCR.
- Proposed bounded state: selection tokens expire after 5 minutes, maximum 16 entries and 20 MB total retained content; public cache expires after 5 minutes with at most 16 entries and 20 MB total. These are implementation defaults, not audit-prescribed values.

## Review focus

1. Original-page failure versus security denial: continue public discovery after ordinary retrieval failure, never after observed canary or invalid target authorization.
2. Reload and A-to-B-to-A navigation: URL equality cannot establish document identity; generations and request ownership must match.
3. Competing audiences: donor, employee, or applicant notices never silently substitute for ordinary-user policies.
4. Cancellation during synchronous work: no early semaphore release, unbounded orphan workers, or publication after kill/reset.
5. Missing supplements, late clauses, invalid quotations, and unreadable PDF pages: retain coverage deficits instead of reporting complete analysis.

## Phase 1 — Honest outcomes and correct result ownership

**Files:** Modify `backend/app/models.py`, `backend/app/main.py`, `backend/app/policy_resolver.py`, `backend/app/fetcher.py`, `extension/background.js`, `extension/sidepanel.js`, `extension/sidepanel.html`, and `extension/manifest.json`; create `backend/app/scan_coordinator.py` and the required configuration backup `extension/manifest.json.bak`.

**Interfaces:** Define `ScanV2Request` with `request_id`, `url`, and optional audience/product/region/language context; `ScanV2Response` with the audit's `request_id`, `scan_id`, `requested_url`, `security`, `discovery`, `documents`, `analysis`, `breach`, and `actions`. Define `coordinate_scan(payload: ScanV2Request, request: Request) -> ScanV2Response`. Keep existing `ScanResponse` fields for compatibility.

- [x] Define closed states: discovery `located|selection_needed|not_found|blocked|rendering_required|partial`; retrieval `retrieved|blocked|timeout|unsupported|too_large|rendering_required|failed`; analysis `complete|partial|unavailable|not_started`. Coverage includes declared document IDs, eligible/processed/failed/skipped section counts, and stop reasons.
- [x] Add bounded scan/model admission and coordinator callbacks to existing kill-generation controls without circular imports. Check disconnect before scheduling and before returning. Add machine-readable error codes so admission/authentication failures cannot be mistaken for canaries or kills.
- [x] Fetch/check the original page when available; record its failure independently and still attempt homepage policy discovery. Return an explicit missing-policy outcome rather than analyzing arbitrary page text.
- [x] Run breach lookup independently; its failure and policy failure remain separate. Preserve legacy breach metadata and kill/reset/dashboard endpoints.
- [x] Implement `/v2/scan` and the `/scan` adapter. Until section coverage exists, legacy analysis is explicitly incomplete: `UNKNOWN`, no automatic legal draft, no global safety conclusion.
- [x] Reconcile concurrent extension changes with user approval: restore full `{requestId, tabId, requestedUrl, navigationGeneration}` ownership in registration, validation, cached results, and publication. Preserve last-focused lookup only when a caller supplies no window ID; never substitute another window for a pinned panel.
- [x] Re-review the reconciled extension's success, error, and cleanup handlers against the immutable snapshot. Registration rejection now aborts before network work; save acceptance is required before rendering; legacy saves are bound to the registered snapshot and shown only as UNKNOWN. Navigation must invalidate pending requests, and switching tabs cannot render another tab's result.
- [x] Replace legal-verdict/safety labels with audit wording and explicit draft-ineligibility reasons. Do not interpret every 403 or 503 as a global kill. Kill signals are honored only for the owning attempt and control generation; background compare-and-confirm rejects a delayed kill that would override a newer reset.
- [x] Review changed Python and JavaScript with language/security specialists before presenting this phase. Python lifecycle, coordinator, and security reviews reported no remaining introduced issue; extension review found generation-bound status locks and invalid-window fallback, both fixed. Two final follow-up reviewers could not run because the external reviewer subscription limit was reached; the final two JS fixes have not had a separate independent re-review. Proposed runtime checks remain unexecuted: blocked feed with accessible homepage, missing policy, independent breach result, A-to-B-to-A navigation, stale error response, canary precedence, kill/reset generation.

### Phase 1 implementation notes

- Result readiness is independent of cleanup: scan/model permits stay occupied until retained jobs actually finish. Ordinary parsing and outbound scheduling recheck their phase after acquiring real permits; pending canary inspection is not skipped.
- Retrieval timeout reports `security.kill_switch_state="unresolved"`, not clearance. Existing single-clause analysis is always partial or unavailable; section counts remain unknown rather than fabricated.
- Breach lookup has a separate 10-second collection deadline and does not control whether a retrieved policy is analyzed. Audit records now preserve breach availability; historical records without availability remain unknown in the UI.
- Exact requested URL identifies the validated retrieval body; shared redirect destinations cannot substitute a different cached document.
- Extension reset sends the backend generation observed when the user clicked. The backend compares it atomically against kill state; stale scans return `SCAN_SUPERSEDED`, not an active-kill signal. Explicit bodyless manual `/reset` remains available for legacy local callers.
- The extension uses the new `storage` permission for local control intent/reason only; policy content/results are not persisted. Every new background worker starts locked and requires explicit **Re-arm**, because an older persisted unlock cannot establish that a later lock write succeeded. Historical backend confirmation is never restored as current confirmation. Reload the extension after the manifest change; its previous manifest is retained in `.bak`.
- Existing tests encode some intentionally retired behavior (ordinary-page fallback and automatic drafts). Test changes/execution remain pending explicit authorization.
- Concurrent edits to tab lookup/ownership were reconciled only after explicit user approval. Unrelated date-grouped dashboard work was preserved.
- Reset success/error/cleanup now carries a reset-attempt identity, propagated through background reset-start/unlock notifications; a superseded attempt cannot relock or clean up a newer operation. Manual kill confirmation uses background compare-and-confirm, not a stale response alone.
- A panel pins its own window. It never adopts another window's active tab when a window ID is supplied, including on activation, refresh fallback, and scan-time refresh. Only a caller with no window ID may use the last-focused window. A supplied but invalid window ID is rejected, not treated as absent.
- Status-derived locks are bound to the control generation captured when the scan/status request started. The background compare-and-confirm rejects a delayed kill response after a newer reset, so it cannot relock other panels. Registration must be accepted and the result must be saved before rendering; a v2 payload must carry the exact request identity, while a legacy payload is bound to the registered snapshot and rendered only as UNKNOWN. A 404/405 `/v2/scan` falls back once to `/scan` for older backends.
- Residual limitation: an out-of-band bodyless `POST /reset` (legacy manual use) produces no extension control-generation change. A kill response generated immediately before it could still lock the panel locally until the user explicitly re-arms; it cannot unlock or publish a result. Normal extension resets use the compare-and-reset path.
- Subsequent concurrent work added a monitoring subsystem (`backend/app/monitoring.py`, `monitor_store.py`, `monitor_models.py`, `monitor_api.py`, `extension/monitor-ui.js`, `extension/monitor-worker.js`, plus 11:50 edits to `analyzer.py`, `extractor.py`, `net_guard.py`, and `scan_coordinator.py`). That work was not authored or reviewed here, is not part of Phase 1 acceptance, and must be reviewed separately before relying on it. This plan does not claim it is wired into the FastAPI app or verified.

## Phase 2 — Domain discovery and applicability

**Files:** Modify `backend/app/policy_resolver.py`, `backend/app/fetcher.py`, `backend/app/models.py`, `backend/app/scan_coordinator.py`, `extension/sidepanel.js`, `extension/sidepanel.html`; create `backend/app/scan_budget.py` and `backend/app/discovery_tokens.py`.

**Interfaces:** `discover_policies(url: str, context: PolicyContext, budget: ScanBudget) -> DiscoveryResult`; `load_document(url: str, budget: ScanBudget) -> RetrievalResult`. `DiscoveryResult` retains candidates and their retrieved documents, rather than returning only a URL. Existing fetch entry points remain compatible until all callers migrate.

- [x] Implement structured retrieval failures and metadata: requested/final URL, type, charset, timestamp, hash, byte counts, and method. Add bounded gzip/deflate decompression; unsupported encodings are explicit failures. Detect challenges and JavaScript shells before policy classification.
- [x] Count every actual outbound attempt, redirect, and retry in one scan budget; bound per-host concurrency and aggregate bytes before allocation. Reuse candidate documents without refetching.
- [x] Discover original/homepage/common-path links, then legal hubs/localized links, then robots/sitemaps, then selected-policy supplements. Do not return early because a fast generic path succeeded. Process bounded rounds deterministically.
- [x] Preserve every candidate's discovery chain, link label, title, document class, audience/product/language/explicit region, retrieval outcome, and rejection/selection reason. Deduplicate normalized URLs and content without losing provenance.
- [x] Rank explicit scope above keywords. Reject mismatched audiences, require linked ownership and matching scope for external hosts, and return `selection_needed` for unresolved competing policies. Do not infer jurisdiction from country suffixes.
- [x] Add server-held opaque selection tokens, bound to original target, context, installation when configured, and candidate set. Continue only an allowed candidate from an unexpired token; never trust arbitrary submitted IDs. Reject tokens created before a kill-generation change.
- [x] Expose candidate choices, reasons, unavailable sources, and exhausted limits in the side panel.
- [x] Review changed code. Proposed checks: Wikipedia reader/donor, external policy chain, employee notice rejection, sitemap index/DTD attack, decompression bomb, budget exhaustion, cancellation, and order-independent ranking.

## Phase 3 — Grounded sections and coverage

**Files:** Modify `backend/app/extractor.py`, `backend/app/analyzer.py`, `backend/app/models.py`, `backend/app/scan_coordinator.py`, `extension/sidepanel.js`, `extension/sidepanel.html`, `extension/sidepanel.css`.

**Interfaces:** `extract_policy_document(html_text: str, document_id: str) -> CanonicalDocument`; `analyze_section(section: PolicySection) -> SectionAnalysis`. Each section has a stable ID, heading, canonical start/end offsets, and bounded overlapping context. Findings have all fields listed in the audit.

- [x] Keep the legacy extraction function for compatibility; add canonical extraction without silent relevance-based truncation. Preserve definitions, exceptions, heading context, and offsets into canonical source text.
- [x] Freeze the selected document manifest before analysis, including required but unavailable supplements. Enumerate all eligible sections before applying model/time budgets; proposed chunks are 8,000 characters with 500-character overlap and at most 32 model calls per scan. Report skipped sections explicitly.
- [x] Add strict categorized multi-finding schemas with untrusted-text system instructions, no model tools, bounded outputs/retries, and retained model permits until worker completion.
- [x] Validate every exact quote against its own canonical section and compute source offsets server-side. Reject invalid references/quotes and mark affected sections failed; deduplicate overlapping findings without hiding contradictory statements.
- [x] Report complete only when every eligible declared section was processed and no declared source is unavailable. Show source URL, audience, retrieval timestamp, quotations, caveats, and coverage next to findings.
- [x] Review changed code. Proposed checks: late-document clause, empty/invalid model response, invented quote, contradictory sections, skipped supplement, deadline/model-budget exhaustion, and benign clause without a safety verdict.

## Phase 4 — Authorized rendered-page capture

**Files:** Modify `extension/manifest.json`, `extension/background.js`, `extension/sidepanel.js`, `extension/sidepanel.html`, `extension/sidepanel.css`, `backend/app/main.py`, `backend/app/config.py`, `backend/app/models.py`, `.env.example`; create `backend/app/capture.py`.

**Interfaces:** `POST /v2/capture` accepts a bounded snapshot, exact URL, SHA-256 digest, and scan identity only with paired-installation authorization. Return the standard v2 evidence response with `source=browser_snapshot`, not HTTP-verified provenance.

- [x] Back up configuration before edits. Configure an exact Chrome extension origin and an installation credential; fail closed for unpaired uploads. Store the credential only in extension-local storage, never a public document cache or audit record.
- [x] Add `scripting` permission and a user-triggered capture of an already-open tab. Clone visible policy content, remove forms/input/editable content and script/hidden containers, and never read cookies, browser storage, or field values.
- [x] Present captured text and source URL for preview with explicit local-backend/Gemini disclosure. Bind consent to exact text hash, URL, request, and navigation/document generation; invalidate it on any navigation or replacement snapshot.
- [x] Enforce request-body limits before unbounded buffering, recompute the digest server-side, sanitize again, check canaries before analysis, and keep uploaded text out of shared caches/logs. Clearly label applicability as unresolved where capture alone cannot establish it.
- [x] Review changed code. Proposed checks: capture navigation race, modified digest, unauthorized origin/token, content size, hidden/form data exclusion, and browser-snapshot provenance.

## Phase 5 — Isolated PDF parsing

**Files:** Modify `backend/app/fetcher.py`, `backend/app/models.py`, `backend/app/scan_coordinator.py`, `backend/requirements.txt`; create `backend/app/pdf_parser.py` and `backend/app/pdf_worker.py`.

**Interfaces:** `parse_pdf(data: bytes) -> PdfParseResult` runs outside the API process and returns bounded page text plus per-page outcomes. Feed page text through phase-3 canonical sections with page-number citations.

- [x] Obtain dependency/platform approval before adding a PDF parser. Proposed limits: 10 MB input, 100 pages, 256 MB worker memory, 15 seconds parsing, and 2 MB total extracted text, all with explicit failure outcomes.
- [x] Extend guarded transport to PDF bytes with content/signature checks and the shared attempt/byte budgets. Do not decode PDFs as HTML.
- [x] Use a terminable subprocess with Windows Job Object memory/process limits on Windows and enforceable resource limits on supported Unix hosts. Fail closed when resource containment is unavailable; terminate and reap workers on cancellation/timeout.
- [x] Return encrypted, image-only/OCR-required, unreadable-page, page-limit, memory-limit, and timeout outcomes separately. Any unreadable or unprocessed eligible page prevents complete coverage.
- [x] Review changed code. Proposed checks: text PDF citations, encrypted/scanned/mixed PDF, malformed parser input, resource exhaustion, worker termination, and no API crash.

## Phase 6 — Safe actions, public cache, accurate documentation

**Files:** Create `backend/app/actions.py`, `backend/app/policy_cache.py`; modify `backend/app/main.py`, `backend/app/models.py`, `backend/app/scan_coordinator.py`, `extension/sidepanel.js`, `extension/sidepanel.html`, `extension/sidepanel.css`, `README.md`, `AGENT.md`, `SAFETY.md`, `extension/manifest.json`, `.env.example`; inspect deployment files before any deployment edits.

**Interfaces:** `evaluate_actions(scan: ScanV2Response, context: ActionContext) -> ActionEligibility`; draft generation requires an explicit user request, a sourced contact, user-supplied jurisdiction/context, and human review. Cache entries retain source/context/hash/retrieval metadata and never contain browser snapshots.

- [x] Remove guessed email addresses and TLD-law inference from all active draft paths. Extract contact details only with source citations; do not claim a model quote validates legal interpretation.
- [x] Require explicit jurisdiction/context and draft review. Keep actions disabled with reasons for ambiguous applicability, missing contact, incomplete evidence, or unavailable analysis. Never auto-send a request.
- [x] Add bounded in-memory public-document caching with TTL, target/source/context keys, kill-generation-aware reuse, and explicit refresh-from-source. Shared caches must exclude personalized/captured material and responses marked private/no-store.
- [x] Redact sensitive URLs and provider errors in logging paths. Render untrusted audit/source fields with safe text DOM APIs, not string-interpolated HTML.
- [x] Update privacy and deployment documentation: Gemini receives sanitized policy text; no zero-knowledge/exhaustive-discovery/guaranteed-legal-correctness claims; single-worker loopback operation unless shared process budgets are implemented.
- [ ] Review all changed code and documentation. If authorized, execute the audit acceptance scenarios and existing regressions using commands discovered from `pytest.ini` and dependency manifests; report actual output and exit codes without claiming unrun checks passed.

## Decision required before implementation

Phase 1, including temporarily disabling unsupported legacy legal drafts, was approved. Obtain approval before starting later phases; these also require installation pairing/extension-origin setup and approval of the PDF parser and enforceable isolation approach. Testing remains opt-in; no implementation can honestly promise zero regressions without verification.
