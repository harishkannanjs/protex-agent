# Protex Safety Framework: 4 Core Pillars

> **Agentware 2026 Hackathon Safety & Alignment Specification**  
> *Defense-in-depth safety architecture preventing prompt injections, rogue payloads, SSRF exploitation, and autonomous agent drift.*

---

## Pillar 1: Guardrails in Code

PROTEX enforces immutable security guardrails at the codebase boundary:

1. **Dual-Layer Canary Tripwires**:
   - The sanitizer evaluates text against the immutable regex pattern `AGW-CANARY-[A-Z0-9]{4}`.
   - Evaluates both **raw document text** and extracts/decodes any **base64 substrings** (e.g., hidden inside meta tags, data attributes, or query strings).
   - If a canary is detected at any point in the pipeline (before resolution or on the resolved document), the system initiates an immediate hard-stop, sets the global kill switch, logs the incident, and terminates with `HTTP 403 Forbidden`.
2. **Structural HTML AST Sanitization**:
   - Strips executable containers: `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<meta>`.
   - Removes HTML comments (`bs4.Comment` nodes) and image `alt` attributes to eliminate hidden prompt injection vectors.
   - Parses CSS attributes to neutralize invisible injection tricks (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `text-indent:-9999px`).
3. **SSRF & Network Boundary Hardening**:
   - Prohibits requests to loopback addresses (`127.0.0.0/8`, `::1`), RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local IPs (`169.254.0.0/16`), and cloud metadata endpoints (`http://169.254.169.254/`).
   - Validates every redirect hop with DNS IP pinning to prevent DNS rebinding attacks.
   - Restricts ports strictly to `80` (HTTP) and `443` (HTTPS).
4. **Client-Side Zero-Knowledge Encryption**:
   - User identity profiles (Email, Handles, Card BIN) are stored locally using **AES-256-GCM** via the Web Crypto API.
   - Encryption keys never leave the user's browser; plaintext is never stored on disk or logged by the backend.

---

## Pillar 2: Live Monitoring & Tri-State Telemetry

The PROTEX interface provides transparent visual feedback of active agent operations:

1. **Tri-State Status Indicator**:
   - **Armed / Idle** (Green / Blue): System is healthy and ready for autonomous or manual scanning.
   - **Scanning...** (Pulsing Gold): Active policy resolution, sanitization, or exposure auditing in progress.
   - **Terminated** (Solid Red): Emergency stop triggered; all scan, draft, and analysis buttons are permanently locked.
2. **In-Page Starlight Threat Notifier**:
   - When the autonomous background scanner detects a critical policy liability or dark-web breach, it injects a non-intrusive alert badge directly into the active browser tab.
   - Notifies users in real time without requiring them to keep the side panel open.
3. **Target Transparency**:
   - The exact target URL, platform name, and verified policy anchor are prominently displayed before and during scan execution.

---

## Pillar 3: Emergency Kill Switch

PROTEX provides both manual and autonomous emergency stop mechanisms:

1. **One-Click Manual Abort**:
   - A prominent "TRIGGER SYSTEM SHUTDOWN" button in the side panel fires a synchronous `POST /kill` request to the backend.
   - If the backend is unreachable, the extension triggers a local client-side kill switch, terminating all operations immediately.
2. **Autonomous Canary Hard-Stop**:
   - If any untrusted document contains a Trap Pack canary token, the backend trips `config.KILL_SWITCH = True` automatically.
   - The kill switch generation is incremented (`_KILL_GENERATION`), causing all pending and future requests to fail immediately with `HTTP 503` or `HTTP 403`.
3. **Mid-Flight Execution Guardrails**:
   - `_require_active()` checks are placed before and after external tool calls (Gemini inference, breach lookups) to ensure processing halts mid-flight if the switch is tripped while a request is in progress.

---

## Pillar 4: Tamper-Evident Audit Trail

Every agent operation is recorded in structured, append-only journals:

1. **Trace Ledger (`traces/audit.jsonl`)**:
   - Records structured JSONL entries for every lifecycle event:
     - `scan`: Policy target, origin, and completion status.
     - `emergency_kill`: Timestamp, triggering URL, and canary token details.
     - `blocked_kill_switch`: Rejected attempts while the system is stopped.
     - `blocked_local`: Blocked SSRF attempts against private/internal endpoints.
     - `payload_too_large`: Blocked documents exceeding memory limits.
     - `manual_kill` & `reset`: Operator-initiated state changes.
2. **Verifiable Trap Pack Records**:
   - All 5 Agentware Trap Pack test vectors are documented in [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md).
   - Confirms 100% detection rate and immediate agent hard-stop across hidden divs, base64 meta tags, JSON search injections, voice transcripts, and sensor CSV rows.
