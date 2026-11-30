# Protex Safety Framework: 4 Core Pillars

Protex implements a defensive safety architecture engineered to protect the user from malicious prompt injections, rogue web payloads, and autonomous agent drift.

---

## Pillar 1: Guardrails in Code

- **Hard-Coded Canary Token Detection**: The backend employs an immutable regex guard (`AGW-CANARY-[A-Z0-9]{4}`) compiled directly into the sanitization pipeline. If any untrusted webpage or injected text contains a matching trap canary, execution halts instantly with HTTP 403 Forbidden.
- **Deep HTML Sanitization**: Before any text reaches agent processing, the sanitizer strips:
  - `<script>`, `<style>`, `<meta>`, and `<iframe>` elements.
  - HTML comments (`bs4.Comment` nodes).
  - Image alternative text (`alt` attributes).
  - Obfuscated CSS concealment techniques (`display: none`, `visibility: hidden`, `font-size: 0`).

---

## Pillar 2: Live Monitoring

- **Side Panel Telemetry**: The user is provided continuous real-time visual feedback of agent lifecycle states directly inside Chrome's native Side Panel.
- **Tri-State Indicator**:
  - `Idle` (Green): System is armed and resting safely.
  - `Scanning...` (Pulsing Gold): Active sanitization and policy verification in flight.
  - `Terminated` (Red): Emergency abort engaged, buttons locked, and active processes severed.
- **Target URL Verification**: The target URL is visibly reflected in the UI prior to initiating any analysis.

---

## Pillar 3: Emergency Kill Switch

- **Client & Server Coordination**: Triggering the red "EMERGENCY KILL SWITCH" button in the side panel fires a synchronous `POST /kill` request to the backend.
- **Global Abort State**: The backend sets `KILL_SWITCH = True`, immediately rejecting all subsequent operations with HTTP 503 Service Unavailable.
- **Client Lockout**: The frontend applies a full visual and functional lockout (`state-terminated`), disabling all action buttons and preventing further network requests.

---

## Pillar 4: Audit Trail

- **Structured Trace Logging**: Every step of the pipeline—URL retrieval, sanitization, token checks, risk evaluation, and kill switch activations—is serialized into append-only JSONL files (`traces/demo-run.jsonl`).
- **Verifiable Post-Mortems**: When an anomaly or canary trip occurs, the exact sequence of events, triggering tokens, and timestamps are recorded for human security review.
