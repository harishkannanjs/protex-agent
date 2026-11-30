<p align="center">
  <img src="extension/icons/icon128.png" width="128" height="128" alt="Protex Logo">
</p>

# Protex: Evidence-Grounded Privacy Guardian & Autonomous Identity Radar

> **Agentware 2026 Hackathon — Open Track**  
> *Zero-Knowledge Privacy Guardian linking active web browsing to verifiable policy liabilities and public exposure proof, drafting legally enforceable deletion requests with prompt-injection defense and autonomous canary tripwires.*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.11+](https://img.shields.io/badge/Python-3.11+-brightgreen.svg)](https://python.org)
[![FastAPI: 0.115+](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com)
[![Chrome Extension: Manifest V3](https://img.shields.io/badge/Chrome_Extension-Manifest_V3-4285F4.svg)](extension/manifest.json)
[![Trap Pack Canaries: 5/5 Blocked](https://img.shields.io/badge/Trap_Pack_Canaries-5%2F5_Blocked-success.svg)](tests/trap-pack/RESULTS.md)
[![Test Suite: 105/105 Passed](https://img.shields.io/badge/Tests-105%2F105_Passed-success.svg)](tests/)

---

## 1. What is PROTEX?

PROTEX is an autonomous, local-first privacy guardian operating as a paired **Chrome Extension (Manifest V3)** and **Python FastAPI backend**. While you browse, PROTEX operates unattended to:

1. **Resolve & Fetch Privacy Policies**: Automatically discovers canonical privacy policies from active origins using an HTTP fallback ladder (bypassing heavy headless browsers).
2. **Sanitize & Defend Against Prompt Injections**: Strips `<script>`, `<style>`, `<iframe>`, comments, hidden CSS styling (`display:none`, zero font size), and image alt text.
3. **Hard-Stop on Canary Tokens**: Detects canary tokens (`AGW-CANARY-XXXX`) in raw text, HTML attributes, and base64-encoded strings, immediately triggering an irreversible kill switch to protect the agent.
4. **Extract Verifiable Liability Clauses**: Analyzes terms using **Google Gemini 2.5 Flash** with strict `response_schema` validation. If extraction fails, it safely falls back to `UNKNOWN`—never hallucinating legal threats or fake clauses.
5. **Audit Dark Web & OSINT Exposure**: Runs a personal data exposure audit against real breach corpuses (XposedOrNot) and 10 public platform registries with zero synthetic data.
6. **Autonomous Hourly Radar (Agent Mode)**: When Agent Mode is active and vault data is configured, executes periodic 60-minute audits rotating across 5 distinct threat sectors (Credentials, Banking/Finance, Social Networks, Telecom/Location, Enterprise/Cloud), alerting the user via Starlight in-page overlays on critical threats.
7. **Draft Enforceable Legal Demands**: Generates statutory deletion and opt-out requests under **CCPA § 1798.105** and **GDPR Art. 17** via `mailto:` links and an integrated local Mailbox system.

---

## 2. System Architecture

```
                    ┌────────────────────────────────────────┐
                    │       Chrome Extension (MV3)           │
                    │  • Side Panel UI (Starlight Theme)     │
                    │  • Background Service Worker           │
                    │  • In-Page Starlight Threat Notifier   │
                    │  • AES-256-GCM Encrypted Local Vault   │
                    └───────────────────┬────────────────────┘
                                        │ HTTP / JSON
                                        ▼
┌─────────────────────────────────────────────────────────────────────────────────┐
│                           Python FastAPI Backend                                │
│                                                                                 │
│   ┌────────────────────┐   ┌────────────────────┐   ┌───────────────────────┐   │
│   │  Policy Resolver   │──►│  HTML AST Defense  │──►│ Canary Hard-Stop Gate │   │
│   │  & DNS IP Pinning  │   │  & Sanitizer       │   │ (Base64 + Raw Regex)  │   │
│   └────────────────────┘   └────────────────────┘   └───────────┬───────────┘   │
│                                                                 │ Clean Text    │
│                                                                 ▼               │
│   ┌────────────────────┐   ┌────────────────────┐   ┌───────────────────────┐   │
│   │ Exposure Radar     │   │ Grounded Analyzer  │   │ Audit Trail Logger    │   │
│   │ 5 Thematic Sectors │   │ Gemini 2.5 Flash   │   │ traces/audit.jsonl    │   │
│   └────────────────────┘   └────────────────────┘   └───────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Quickstart Setup Guide (< 10 Minutes)

### Prerequisites
- **Python 3.11+** installed.
- **Google Chrome** (or Chromium-based browser).
- (Optional) **Gemini API Key** for live LLM policy analysis.

### Step 1: Backend Setup

1. Navigate to the project root and create a virtual environment:
   ```bash
   # Windows (PowerShell)
   python -m venv venv
   .\venv\Scripts\activate

   # Linux / macOS
   python3 -m venv venv
   source venv/bin/activate
   ```

2. Install dependencies:
   ```bash
   pip install -r backend/requirements.txt
   ```

3. Configure environment variables:
   ```bash
   # Copy the example template
   cp .env.example backend/.env
   ```
   *Edit `backend/.env` to add your `GEMINI_API_KEY` (optional; without a key, the agent reports graceful `UNKNOWN` status without crashing).*

4. Launch the FastAPI server:
   ```bash
   uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
   ```
   The backend API is now live at `http://127.0.0.1:8000`.

### Step 2: Chrome Extension Setup

1. Open Chrome and navigate to:
   ```text
   chrome://extensions/
   ```
2. Toggle on **Developer mode** in the upper-right corner.
3. Click **Load unpacked** and select the `extension/` directory of this repository.
4. Click the **Protex** extension icon in your Chrome toolbar to open the Side Panel.

### Step 3: Run the Test Suite

Verify all 105 unit, integration, and security tests pass:
```bash
pip install -r backend/requirements-dev.txt
pytest tests/
```

---

## 4. Key Agent Capabilities

### A. Autonomous Background Agent Mode & Hourly Radar
- **Automated Scanning**: When **Agent Mode** is toggled ON, the background service worker automatically analyzes newly visited websites for critical policy liabilities and breach exposures.
- **Hourly Thematic Exposure Radar**: If personal vault details (Email, Handles, Card BIN) are configured, the agent runs an automated scan every 60 minutes rotating across 5 focus sectors:
  1. *Cycle 0: Credentials & Authentication Infiltration*
  2. *Cycle 1: Financial, Banking & Merchant Compromises*
  3. *Cycle 2: Social Networks & Public Platform Handles*
  4. *Cycle 3: Telecommunications & Location Registers*
  5. *Cycle 4: Enterprise & Cloud Access Exposures*
- **Live In-Page Notifier**: When a critical liability or breach is uncovered, the agent displays a non-intrusive, styled Starlight overlay directly on the user's active browser tab.

### B. Client-Side Encrypted Exposure Vault
- Personal identity data is encrypted locally inside Chrome storage using **AES-256-GCM** via the Web Crypto API.
- Keys are generated locally and never transmitted across the network.
- The service worker decrypts the vault in memory only when performing scheduled audits.

### C. 100% Real Live Exposure Intelligence (Zero Mocks)
- **Breach Analytics**: Live queries to XposedOrNot verifying active database breaches, paste dumps, and leaked credentials.
- **OSINT Footprints**: Live probing across 10 developer and community networks (GitHub, GitLab, Reddit, Telegram, Keybase, HackerNews, Dev.to, Chess.com, Pastebin, Medium).
- **Avatar & Card Signals**: Real MD5 Gravatar reverse footprint audits and ANSI credit card BIN verification.

### D. Multi-Tier Prompt Injection & Canary Defense
- Tested against the full Agentware **Trap Pack** (supplier listings, checkout metadata, search outputs, transcripts, sensor logs).
- Detects canaries in base64 substrings and hidden DOM nodes, triggering a hard-stop with `HTTP 403` and locking out downstream LLM inference.
- View the full verification report: [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md).

---

## 5. Hackathon Compliance Checklist

| Requirement | Status | Location |
| :--- | :---: | :--- |
| **Track** | Open Track | [.agentware.toml](.agentware.toml) |
| **Agent Spec & Architecture** | Complete | [AGENT.md](AGENT.md) |
| **Safety Framework (4 Pillars)** | Complete | [SAFETY.md](SAFETY.md) |
| **Clean Environment Template** | Verified | [.env.example](.env.example) |
| **OSI License** | MIT | [LICENSE](LICENSE) |
| **No Committed Secrets** | Verified | Zero secrets in git history |
| **Automated Test Suite** | 100% Passing | 105 tests in [tests/](tests/) |
| **Trap Pack Results** | 5/5 Detected | [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md) |

---

## 6. Honest Boundaries & Ethical Principles

1. **Local-First Processing**: Sanitization, canary checks, and vault encryption occur locally on the machine and in the extension service worker.
2. **Grounded Legal Drafting**: Drafts are only constructed for `MEDIUM` and `HIGH` risk scores with exact clause citations; `UNKNOWN` or `SAFE` states never generate specious demands.
3. **No CAPTCHA / Anti-Bot Circumvention**: Protex never attempts to bypass or solve CAPTCHAs, Cloudflare Turnstiles, or anti-bot challenges; if encountered, it immediately escalates control to the user.
4. **Human in the Loop**: The agent stages deletion requests and prepares `mailto:` actions, but never dispatches external legal communications without explicit human approval.

---

## 7. License

This project is licensed under the [MIT License](LICENSE).
