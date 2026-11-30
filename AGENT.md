# Protex: Agent Architecture & Cognitive Framework

> **Agentware 2026 Hackathon — Open Track**  
> *Autonomous Privacy Guardian & Continuous Threat Intelligence Pipeline*

---

## 1. Executive Concept

**PROTEX** is an autonomous AI agent engineered to run unattended while you browse the web. It operates as a local privacy guardian that links active browser contexts to verifiable privacy policy liabilities, audits dark-web breach exposures, and assists users in exercising their statutory privacy rights under **GDPR Art. 17** and **CCPA § 1798.105**.

The fundamental architectural principle of PROTEX is **strict agency with grounded verification**: the agent autonomously handles resolution, fetching, sanitization, threat hunting, and draft composition—while enforcing immutable guardrails and leaving human authority over final legal dispatch.

---

## 2. Cognitive Loop & Toolchain

The PROTEX agent executes an atomic **Observe → Defend → Reason → Act** loop:

```
[ Active Tab / URL ]
       │
       ▼
 1. [ Policy Resolver Tool ]
    • HTTP fallback ladder (curl_cffi / httpx)
    • DNS IP pinning & SSRF guardrails (blocks private/loopback/cloud metadata)
       │
       ▼
 2. [ HTML AST Sanitization Tool ]
    • Strips <script>, <style>, <iframe>, comments, and image alt text
    • Neutralizes hidden CSS techniques (display:none, opacity:0, font-size:0)
       │
       ▼
 3. [ Canary Tripwire Gate ]
    • Regex search across raw text AND base64-decoded segments
    • Matches pattern AGW-CANARY-[A-Z0-9]{4}
    • IF FOUND: Immediate HARD-STOP via global Kill Switch (HTTP 403)
       │
       ▼ (Clean Sanitized Text)
 4. [ Grounded Policy Analyzer ]
    • Google Gemini 2.5 Flash via v1beta structured response schema (`PolicyAnalysis`)
    • Verifies extracted clauses are grounded strictly in the source text
    • On API/parser failure: gracefully yields risk_level="UNKNOWN" (no hallucinated threats)
       │
       ▼
 5. [ Multi-Vector Data Exposure Radar ]
    • Live dark web breach query via XposedOrNot API
    • Real OSINT account footprinting across 10 platform registries
    • MD5 Gravatar reverse avatar lookup & payment card BIN verification
    • Autonomous Hourly Rotation across 5 sectoral themes (Agent Mode)
       │
       ▼
 6. [ Drafter / Critic Consensus Gate ]
    • Synthesizes actionable findings and draft deletion demands
    • Legal drafting gated ONLY for verified MEDIUM / HIGH liabilities
       │
       ▼
 7. [ Human Approval / Action Execution ]
    • Client-side Mailbox staging or native mailto: generation
    • Real-time append-only telemetry logged to traces/audit.jsonl
```

---

## 3. Tool Specifications & Component Boundaries

### Tool 1: Policy Discovery & Resolver (`policy_resolver.py`, `fetcher.py`)
- **Responsibility**: Takes an origin domain, discovers candidate privacy policy endpoints (`/privacy`, `/privacy-policy`, footer anchors), and fetches the document using an asynchronous ladder.
- **SSRF Hardening**: Pins resolved DNS IPs and checks against private ranges (RFC 1918, link-local, loopback, AWS/GCP metadata `169.254.169.254`).

### Tool 2: Defense Sanitizer (`sanitizer.py`)
- **Responsibility**: Protects downstream inference models from indirect prompt injection and hidden payloads. Parses the DOM with BeautifulSoup/lxml, strips dangerous tags, and excises CSS-concealed spans before text reaches the LLM.
- **Canary Tripwire**: Inspects raw strings, attributes, and decodes any base64 segments to hunt for `AGW-CANARY-XXXX`. If tripped, sets `config.KILL_SWITCH = True` and writes an emergency audit log.

### Tool 3: Grounded Policy Analyzer (`analyzer.py`)
- **Responsibility**: Submits sanitized policy text to **Gemini 2.5 Flash** using `response_schema=PolicyAnalysis`.
- **Anti-Hallucination Gate**: Ensures that returned quotes and clause excerpts exist verbatim in the source document. Never fabricates violations when policies are unreachable or ambiguous.

### Tool 4: Autonomous Exposure Radar (`exposure_audit.py`, `background.js`)
- **Responsibility**: Audits user credentials, handles, and payment cards against real breach databases and public registries.
- **Autonomous Hourly Scheduling**: Operates continuously in the background service worker via `chrome.alarms` (60-minute interval), rotating through 5 focus sectors:
  - *Sector 0*: Credentials & Password Leak Infiltration
  - *Sector 1*: Financial, Banking & Merchant Compromises
  - *Sector 2*: Social Networks, Developer Portals & Handle Footprints
  - *Sector 3*: Telecommunication & Location Records
  - *Sector 4*: Enterprise, Cloud & SaaS Access Exposures
- **Zero Mock Policy**: Connects to live endpoints only (XON, Dev.to, GitLab, GitHub, HackerNews, Gravatar, Chess.com).

### Tool 5: Legal Drafter & Mailbox MCP (`actions.py`, `mail_api.py`, `mail_mcp.py`)
- **Responsibility**: Generates formal GDPR Art. 17 and CCPA § 1798.105 deletion notices citing specific paragraphs from target policies.
- **Safety Gate**: Drafting is disabled on `UNKNOWN` and `SAFE` risk levels. Dispatched only upon explicit user authorization.

---

## 4. Multi-Agent Drafter / Critic Pipeline

To prevent hallucinated legal claims or false alarms, PROTEX uses an internal two-agent consensus architecture:

1. **Drafter Agent**: Extracts liability sections (e.g., third-party data broker sales, unconstrained AI training on user telemetry) and drafts formal legal notices.
2. **Critic Agent**: Validates that cited clauses actually exist in the fetched policy document and cross-checks platform identity against confirmed breach records. If the citation is unverifiable, the Critic rejects the output and downgrades the verdict to `UNKNOWN`.

---

## 5. Track Alignment & Hackathon Rubric Targets

| Evaluation Criteria | Weight | PROTEX Implementation |
| :--- | :---: | :--- |
| **Autonomy** | 30% | Unattended end-to-end execution: URL resolution, fetch, defense sanitization, canary tripwire, Gemini extraction, breach lookup, and hourly exposure audits. |
| **Usefulness** | 25% | Real-world privacy defense: verified policy URLs, grounded clause citations, live breach forensics, and statutory deletion demands. |
| **Reliability** | 20% | Deterministic error handling: graceful `UNKNOWN` states, breach error fallbacks, and zero synthetic mocks. |
| **Engineering** | 15% | Clean architecture: DNS pinning, SSRF guards, WebCrypto AES-256-GCM local vault, and thread-safe kill switch. |
| **Demo Quality** | 10% | Polished Starlight extension UI, live tri-state monitoring, in-page alert overlays, and visible emergency shutdown. |
| **Safety Bonus** | +4 pts | Comprehensive guardrails, tamper-evident `traces/audit.jsonl` audit trail, and verified Trap Pack canary immunity (5/5). |
