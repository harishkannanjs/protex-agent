# Protex: Evidence-Grounded Privacy Guardian

Protex is a local-first privacy guardian designed for the Agentware 2026 Hackathon (Open Track). It links active web browsing contexts to verifiable policy liabilities and public exposure proof, drafting legally enforceable, human-approved deletion requests while enforcing prompt-injection defenses and canary kill-switches. Policy excerpts are sanitized locally before processing by Gemini.

---

## Architecture Overview

- **Backend**: Python FastAPI service running locally (`http://localhost:8000`) providing HTML sanitization, canary token detection, domain policy discovery, grounded section-level liability analysis, isolated PDF parsing, and emergency kill switch termination.
- **Frontend**: Chrome Extension (Manifest V3) with a dedicated Side Panel UI built with pure vanilla HTML/CSS/JavaScript and the Starlight design system.
- **Defenses**: Embedded AST HTML sanitization (stripping hidden injection vectors), DNS pinning, SSRF guards, and regex canary tripwire hard-stop.

---

## Quickstart Setup Guide

### 1. Backend Service

1. **Clone repository & navigate to directory:**
   ```bash
   cd protex-agent/backend
   ```

2. **Create and activate a virtual environment:**
   ```bash
   # On Windows:
   python -m venv venv
   .\venv\Scripts\activate

   # On Linux / macOS:
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Launch FastAPI server:**
   ```bash
   uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```
   The backend API will be live at `http://localhost:8000`.

   For the local Trap Pack only, set `PROTEX_ALLOW_PRIVATE=1` in the server's
   environment before startup (PowerShell: `$env:PROTEX_ALLOW_PRIVATE="1"` or in `backend/.env`).
   Otherwise private/loopback scan targets are blocked. Metadata and link-local
   endpoints remain blocked even in demo mode. Do not enable this exception on
   a shared or hosted backend.

   Install the updated requirements to enable the optional fast `lxml` parser.
   Browser access is restricted to Chrome extension origins; incoming Host must
   be `localhost` or `127.0.0.1`. Keep the server bound to loopback as above.
   Gemini failures now return `risk_level="UNKNOWN"` with an empty finding and
   no legal draft, rather than fabricated demo evidence.

### 2. Chrome Extension (Frontend)

1. Open Google Chrome (or Chromium-based browser) and navigate to:
   ```text
   chrome://extensions/
   ```
2. Enable **Developer mode** in the top right corner.
3. Click **Load unpacked** in the top left corner.
4. Select the `extension/` directory inside this repository.
5. Click the **Protex** extension icon in your browser toolbar to launch the Side Panel.

### 3. Automatic Public-Policy Monitoring (optional)

Monitoring is disabled until a local pairing token exists. In `backend/.env`, set:

```text
PROTEX_MONITOR_TOKEN=<at least 32 non-space characters>
# Optional: PROTEX_EXTENSION_ID=<your unpacked extension ID>
```

Restart the backend, open the **Dashboard** tab, and use **Automatic protection → Connect local monitoring**. After pairing, enable passive visit checks and/or the scheduled watch list explicitly. The token is stored in extension-local storage and is never sent to visited sites. The monitoring API is loopback-only, bearer-authenticated, and keeps operational state in `%LOCALAPPDATA%\Protex\monitoring` (override with `PROTEX_MONITOR_DIR`); audit events continue to append to the single `traces/audit.jsonl` journal.

Real personal-identity exposure monitoring and email follow-up are intentionally reported as unavailable: they require verified ownership, provider consent, OAuth credential custody, and delivery reconciliation that this build does not include. No simulated reply is ever presented as removal confirmation.

### 4. Tests

From the repository root:

```bash
python -m pip install -r backend/requirements-dev.txt
python -m pytest
```

---

## Honest Limits & Privacy Boundaries

In the interest of engineering transparency and strict compliance with ethical AI boundaries:

1. **Cloud Analysis Disclosure**: Policy excerpts are processed by Google Gemini after local AST sanitization. The service does not make zero-knowledge claims regarding model processing.
2. **Bounded Scope, Not Exhaustive Search**: Discovery operates within strict attempt and depth budgets. Missing evidence or inaccessible policies are reported as unknown/partial rather than declaring a platform safe.
3. **No Automatic Legal Assumptions**: Legal drafting is disabled until verified contact details and explicit user jurisdiction are declared. Output quotations are not legal conclusions.
4. **Strict Escalation for CAPTCHAs & Anti-Bot Gates**: Protex does not attempt to solve, wait out, or bypass CAPTCHAs or Cloudflare challenge pages. If a targeted domain requires human verification, the agent immediately halts and escalates control directly to the user.
5. **Single-Worker Loopback Operation**: The backend operates securely as a loopback daemon (`127.0.0.1:8000`) for single-installation paired use. Outbound targets are constrained by DNS pinning and SSRF validation.
