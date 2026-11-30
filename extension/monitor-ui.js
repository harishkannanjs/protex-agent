// Additive dashboard UI: all controls, styles and state live inside this shadow root.
(() => {
  "use strict";

  function mount() {
    const dashboard = document.getElementById("dashboardView");
    if (!dashboard || document.getElementById("protex-monitor-root")) return;
    const host = document.createElement("div");
    host.id = "protex-monitor-root";
    const shadow = host.attachShadow({ mode: "open" });
    // Append at the bottom of the dashboard (after .audit-section)
    dashboard.appendChild(host);

    function node(tag, value, className) {
      const element = document.createElement(tag);
      if (value != null) element.textContent = String(value);
      if (className) element.className = className;
      return element;
    }

    const style = node("style");
    style.textContent = `
      :host {
        display: block;
        min-width: 0;
        margin-top: 14px;
        color: var(--text, #fff);
        font-family: var(--font-sans, "Inter", system-ui, sans-serif);
        font-size: 13px;
        line-height: 1.5;
        color-scheme: dark;
      }
      *, *::before, *::after {
        box-sizing: border-box;
        margin: 0;
        padding: 0;
      }
      .section-container {
        display: flex;
        flex-direction: column;
        gap: 8px;
      }
      .section-title-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
      }
      .section-title {
        font-size: 10px;
        font-family: var(--font-mono, "JetBrains Mono", monospace);
        font-weight: 600;
        color: var(--text-muted, #6B6C75);
        letter-spacing: 0.08em;
        text-transform: uppercase;
      }
      .status-badge {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        padding: 2px 7px;
        border-radius: 12px;
        font-family: var(--font-mono, "JetBrains Mono", monospace);
        font-size: 9px;
        font-weight: 700;
        letter-spacing: 0.05em;
        text-transform: uppercase;
        background: rgba(255, 255, 255, 0.04);
        border: 1px solid var(--border, rgba(255, 255, 255, 0.08));
        color: var(--text-secondary, #9A9BA4);
      }
      .status-badge.status-connected {
        background: var(--green-bg, rgba(47, 191, 113, 0.12));
        border-color: var(--green-border, rgba(47, 191, 113, 0.40));
        color: var(--green, #2FBF71);
      }
      .status-dot {
        width: 6px;
        height: 6px;
        border-radius: 50%;
        background-color: var(--text-muted, #6B6C75);
      }
      .status-badge.status-connected .status-dot {
        background-color: var(--green, #2FBF71);
        box-shadow: 0 0 6px var(--green, #2FBF71);
      }
      .card {
        background: var(--surface, #1B1C22);
        border: 1px solid var(--border, rgba(255, 255, 255, 0.08));
        border-top: 1px solid var(--border-strong, rgba(255, 255, 255, 0.14));
        border-radius: 8px;
        padding: 12px 14px;
        box-shadow: 0 3px 12px rgba(0, 0, 0, 0.25);
        display: flex;
        flex-direction: column;
        gap: 10px;
      }
      .notice-banner {
        padding: 7px 10px;
        border-left: 3px solid var(--gold, #E8A64B);
        background: var(--gold-bg, rgba(232, 166, 75, 0.08));
        border-radius: 4px;
        font-size: 11px;
        color: var(--gold, #E8A64B);
        font-family: var(--font-mono, "JetBrains Mono", monospace);
      }
      .setup-details {
        border-radius: 6px;
        background: var(--surface-recessed, #121317);
        border: 1px solid var(--border, rgba(255, 255, 255, 0.06));
        padding: 8px 10px;
      }
      .setup-summary {
        display: flex;
        align-items: center;
        justify-content: space-between;
        cursor: pointer;
        font-size: 11px;
        font-weight: 600;
        color: var(--text, #fff);
        user-select: none;
      }
      .setup-summary::-webkit-details-marker {
        display: none;
      }
      .input-row {
        display: flex;
        gap: 6px;
        align-items: center;
        margin-top: 8px;
      }
      .starlight-input {
        flex: 1;
        min-width: 0;
        background: var(--surface, #1B1C22);
        border: 1px solid var(--border-strong, rgba(255, 255, 255, 0.14));
        border-radius: 6px;
        padding: 6px 9px;
        color: var(--text, #fff);
        font-family: var(--font-mono, "JetBrains Mono", monospace);
        font-size: 11px;
        outline: none;
        transition: border-color 0.2s ease;
      }
      .starlight-input:focus {
        border-color: var(--gold, #E8A64B);
      }
      .starlight-textarea {
        width: 100%;
        background: var(--surface, #1B1C22);
        border: 1px solid var(--border-strong, rgba(255, 255, 255, 0.14));
        border-radius: 6px;
        padding: 6px 9px;
        color: var(--text, #fff);
        font-family: var(--font-mono, "JetBrains Mono", monospace);
        font-size: 11px;
        outline: none;
        resize: vertical;
      }
      .helper-text {
        font-size: 10px;
        color: var(--text-muted, #6B6C75);
        margin-top: 6px;
      }
      .btn {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 6px;
        border-radius: 6px;
        font-size: 11px;
        font-weight: 600;
        cursor: pointer;
        padding: 6px 12px;
        transition: all 0.2s ease;
        user-select: none;
        white-space: nowrap;
      }
      .btn:disabled {
        opacity: 0.4;
        cursor: not-allowed;
      }
      .btn-primary {
        background: linear-gradient(180deg, rgba(232, 166, 75, 0.18) 0%, rgba(232, 166, 75, 0.06) 100%);
        border: 1px solid var(--gold-border, rgba(232, 166, 75, 0.55));
        border-top: 1px solid rgba(232, 166, 75, 0.75);
        color: var(--gold, #E8A64B);
        box-shadow: 0 2px 8px rgba(232, 166, 75, 0.12);
      }
      .btn-primary:hover:not(:disabled) {
        background: linear-gradient(180deg, rgba(232, 166, 75, 0.28) 0%, rgba(232, 166, 75, 0.12) 100%);
        color: #fff;
        border-color: var(--gold, #E8A64B);
      }
      .btn-secondary {
        background: rgba(255, 255, 255, 0.04);
        border: 1px solid var(--border, rgba(255, 255, 255, 0.08));
        border-top: 1px solid var(--border-strong, rgba(255, 255, 255, 0.14));
        color: var(--text-body, #C9CAD1);
      }
      .btn-secondary:hover:not(:disabled) {
        background: rgba(255, 255, 255, 0.08);
        border-color: rgba(255, 255, 255, 0.20);
        color: #fff;
      }
      .settings-panel {
        display: flex;
        flex-direction: column;
        gap: 8px;
      }
      .toggle-card {
        background: var(--surface-recessed, #121317);
        border: 1px solid var(--border, rgba(255, 255, 255, 0.06));
        border-radius: 6px;
        padding: 8px 10px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
      }
      .toggle-info {
        display: flex;
        flex-direction: column;
        gap: 2px;
      }
      .toggle-title {
        font-size: 11px;
        font-weight: 600;
        color: var(--text, #fff);
      }
      .toggle-desc {
        font-size: 10px;
        color: var(--text-muted, #6B6C75);
      }
      .switch-control {
        position: relative;
        display: inline-block;
        width: 34px;
        height: 18px;
        flex-shrink: 0;
        cursor: pointer;
      }
      .switch-control input {
        opacity: 0;
        width: 0;
        height: 0;
        position: absolute;
      }
      .switch-track {
        position: absolute;
        top: 0; left: 0; right: 0; bottom: 0;
        background-color: var(--surface, #1B1C22);
        border: 1px solid var(--border-strong, rgba(255, 255, 255, 0.14));
        border-radius: 18px;
        transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
      }
      .switch-thumb {
        position: absolute;
        height: 12px;
        width: 12px;
        left: 2px;
        bottom: 2px;
        background-color: var(--text-muted, #6B6C75);
        border-radius: 50%;
        transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
      }
      .switch-control input:checked + .switch-track {
        background-color: rgba(232, 166, 75, 0.2);
        border-color: var(--gold, #E8A64B);
      }
      .switch-control input:checked + .switch-track .switch-thumb {
        transform: translateX(16px);
        background-color: var(--gold, #E8A64B);
      }
      .advanced-details {
        background: var(--surface-recessed, #121317);
        border: 1px solid var(--border, rgba(255, 255, 255, 0.06));
        border-radius: 6px;
        padding: 6px 10px;
      }
      .advanced-summary {
        font-size: 10px;
        font-family: var(--font-mono, "JetBrains Mono", monospace);
        color: var(--text-secondary, #9A9BA4);
        cursor: pointer;
        user-select: none;
      }
      .advanced-body {
        display: flex;
        flex-direction: column;
        gap: 6px;
        margin-top: 8px;
      }
      .field-group {
        display: flex;
        flex-direction: column;
        gap: 3px;
      }
      .field-label {
        font-size: 10px;
        color: var(--text-muted, #6B6C75);
        font-family: var(--font-mono, "JetBrains Mono", monospace);
      }
      .settings-actions {
        display: flex;
        gap: 8px;
      }
      .settings-actions .btn {
        flex: 1;
      }
      .footer-bar {
        display: flex;
        flex-direction: column;
        gap: 8px;
        border-top: 1px solid var(--border, rgba(255, 255, 255, 0.06));
        padding-top: 8px;
      }
      .meta-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        font-size: 10px;
        font-family: var(--font-mono, "JetBrains Mono", monospace);
        color: var(--text-secondary, #9A9BA4);
        flex-wrap: wrap;
        gap: 4px;
      }
      .action-buttons-row {
        display: flex;
        gap: 6px;
      }
      .btn-pill {
        flex: 1;
        padding: 5px 8px;
        border-radius: 6px;
        background: rgba(255, 255, 255, 0.03);
        border: 1px solid var(--border, rgba(255, 255, 255, 0.08));
        border-top: 1px solid var(--border-strong, rgba(255, 255, 255, 0.14));
        color: var(--text-body, #C9CAD1);
        font-size: 10px;
        font-weight: 600;
        font-family: var(--font-sans, "Inter", sans-serif);
        cursor: pointer;
        transition: all 0.15s ease;
        white-space: nowrap;
        text-align: center;
      }
      .btn-pill:hover:not(:disabled) {
        background: rgba(255, 255, 255, 0.07);
        border-color: rgba(255, 255, 255, 0.18);
        color: #fff;
      }
      .btn-pill:disabled {
        opacity: 0.4;
        cursor: not-allowed;
      }
      [hidden] {
        display: none !important;
      }
    `;
    shadow.append(style);

    const container = node("section", null, "section-container");

    // Section title row
    const titleRow = node("div", null, "section-title-row");
    const sectionTitle = node("span", "AUTOMATIC PROTECTION SETUP", "section-title");
    const statusBadge = node("span", null, "status-badge status-off");
    const statusDot = node("span", null, "status-dot");
    const statusText = node("span", "OFF", "status-text");
    statusBadge.append(statusDot, statusText);
    titleRow.append(sectionTitle, statusBadge);
    container.append(titleRow);

    // Starlight Card
    const card = node("div", null, "card");
    container.append(card);
    shadow.append(container);

    // Notice banner
    const live = node("div", "Monitoring is off until you explicitly enable it.", "notice-banner");
    live.setAttribute("role", "status");
    live.setAttribute("aria-live", "polite");
    card.append(live);

    // Pairing details
    const setup = node("details", null, "setup-details");
    setup.open = true;
    const setupSummary = node("summary", null, "setup-summary");
    const setupSummaryText = node("span", "Connect Local Monitoring");
    setupSummary.append(setupSummaryText);
    setup.append(setupSummary);

    const tokenRow = node("div", null, "input-row");
    const token = node("input", null, "starlight-input");
    token.type = "text";
    token.placeholder = "Enter or generate 32+ char token";
    token.autocomplete = "off";
    token.spellcheck = false;
    token.minLength = 32;
    token.maxLength = 512;

    const generateBtn = node("button", "🎲 Generate", "btn btn-secondary");
    generateBtn.type = "button";
    generateBtn.title = "Generate a random 32-character secret token";

    const connect = node("button", "Connect", "btn btn-primary");
    connect.type = "button";

    tokenRow.append(token, generateBtn, connect);
    setup.append(tokenRow);
    setup.append(node("p", "Clicking Connect saves the token in the local service and pairs the extension.", "helper-text"));
    card.append(setup);

    // Settings panel
    const settings = node("div", null, "settings-panel");
    settings.hidden = true;

    function createToggle(title, desc) {
      const row = node("div", null, "toggle-card");
      const info = node("div", null, "toggle-info");
      info.append(node("span", title, "toggle-title"), node("span", desc, "toggle-desc"));
      const label = node("label", null, "switch-control");
      const input = node("input");
      input.type = "checkbox";
      const track = node("span", null, "switch-track");
      track.append(node("span", null, "switch-thumb"));
      label.append(input, track);
      row.append(info, label);
      settings.append(row);
      return input;
    }

    const passive = createToggle("Passive Site Checks", "Background policy checks on visited public sites");
    const scheduled = createToggle("Scheduled Watch List", "Periodic checks for policy changes on saved sites");

    // Advanced collapsible
    const advanced = node("details", null, "advanced-details");
    const advSummary = node("summary", "Advanced (Timezone & Exclusions)", "advanced-summary");
    advanced.append(advSummary);
    const advBody = node("div", null, "advanced-body");

    const tzGroup = node("div", null, "field-group");
    tzGroup.append(node("span", "Timezone", "field-label"));
    const timezone = node("input", null, "starlight-input");
    timezone.type = "text";
    timezone.maxLength = 80;
    timezone.value = fallbackZone();
    tzGroup.append(timezone);

    const exGroup = node("div", null, "field-group");
    exGroup.append(node("span", "Excluded Sites (comma-separated)", "field-label"));
    const excluded = node("textarea", null, "starlight-textarea");
    excluded.rows = 2;
    excluded.maxLength = 26000;
    excluded.spellcheck = false;
    excluded.placeholder = "https://internal.site.com";
    exGroup.append(excluded);

    advBody.append(tzGroup, exGroup);
    advanced.append(advBody);
    settings.append(advanced);

    const settingsActions = node("div", null, "settings-actions");
    const save = node("button", "Save Choices", "btn btn-primary");
    const pause = node("button", "Pause", "btn btn-secondary");
    settingsActions.append(save, pause);
    settings.append(settingsActions);
    card.append(settings);

    // Footer info and action bar
    const footer = node("div", null, "footer-bar");
    const metaRow = node("div", null, "meta-row");
    const budget = node("span", "Budget unavailable.", "meta-item");
    const freshness = node("span", "Status has not been refreshed.", "meta-item");
    metaRow.append(budget, freshness);
    footer.append(metaRow);

    const actionRow = node("div", null, "action-buttons-row");
    const current = node("button", "⚡ Scan Current", "btn-pill");
    const watch = node("button", "⏱️ Check Watch List", "btn-pill");
    const refresh = node("button", "🔄 Refresh", "btn-pill");
    actionRow.append(current, watch, refresh);
    footer.append(actionRow);
    card.append(footer);

    const buttons = [generateBtn, connect, save, pause, current, watch, refresh];
    buttons.forEach(button => { button.type = "button"; });

    let busy = false;
    let dirty = false;
    let snapshot = null;
    let refreshTimer = null;
    let disposed = false;

    const setText = (element, value) => { if (element.textContent !== value) element.textContent = value; };
    const say = value => setText(live, value);

    function fallbackZone() {
      const offset = -new Date().getTimezoneOffset();
      return `UTC${offset >= 0 ? "+" : "-"}${String(Math.floor(Math.abs(offset) / 60)).padStart(2, "0")}:${String(Math.abs(offset) % 60).padStart(2, "0")}`;
    }

    function dateText(value) {
      if (!value) return "unknown";
      const parsed = new Date(value);
      return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toLocaleString();
    }

    function errorText(result) {
      if (result?.error?.message) return result.error.message;
      if (result?.reason === "setup_required") return "Setup required: enter or generate a token, then connect.";
      return `Monitoring unavailable${result?.reason ? ` (${result.reason})` : ""}. Check the local service and Refresh.`;
    }

    async function send(type, payload = {}) {
      try {
        const result = await chrome.runtime.sendMessage({ type, ...payload });
        if (!result || typeof result !== "object") throw new Error("No response");
        return result;
      } catch {
        return { ok: false, available: false, reason: "worker_unavailable", error: { message: "The monitoring worker is unavailable. Reload the extension and check its local-service permissions." } };
      }
    }

    function updateButtons() {
      const connected = snapshot?.connected === true;
      const canWork = connected && snapshot?.available === true && !snapshot?.control_locked && !snapshot?.status?.kill_switch_active;
      buttons.forEach(button => { button.disabled = busy; });
      generateBtn.disabled = busy;
      save.disabled = busy || !connected;
      pause.disabled = busy || !connected;
      current.disabled = busy || !canWork;
      watch.disabled = busy || !canWork;
      token.disabled = busy;
      [passive, scheduled, timezone, excluded].forEach(control => { control.disabled = busy; });
    }

    function render(result, syncSettings = false) {
      snapshot = result;
      settings.hidden = !result.connected;
      if (!result.connected) {
        setup.open = true;
        setText(setupSummaryText, "Connect Local Monitoring");
        statusBadge.className = "status-badge status-off";
        setText(statusText, "OFF");
      } else {
        setText(setupSummaryText, "Local Service Connected ✓");
        statusBadge.className = "status-badge status-connected";
        setText(statusText, "PAIRED");
      }

      const local = result.preferences;
      if (local && (!dirty || syncSettings)) {
        passive.checked = local.passive_enabled === true;
        scheduled.checked = local.scheduled_enabled === true;
        timezone.value = local.timezone || timezone.value;
        excluded.value = (local.excluded_sites || []).join(", ");
        dirty = false;
      }

      const data = result.status;
      setText(budget, data?.usage ? `Budget (${data.usage.date || "today"}): ${data.usage.jobs}/${data.limits.daily_jobs} jobs · ${data.usage.model_calls}/${data.limits.daily_model_calls} model calls.` : "Budget unavailable.");
      setText(freshness, result.checked_at ? `Last status: ${dateText(result.checked_at)}${result.stale ? " (stale)" : ""}` : "Status has not been refreshed.");

      updateButtons();
    }

    async function refreshAll(announce = true) {
      const result = await send("MONITOR_STATUS");
      render(result);
      if (!result.ok) { if (announce) say(errorText(result)); return; }
      if (result.ok) {
        if (announce) say(result.control_locked || result.status?.kill_switch_active ? "Monitoring status refreshed. Emergency stop active." : "Monitoring status refreshed.");
      }
    }

    generateBtn.addEventListener("click", () => {
      const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
      const values = new Uint32Array(32);
      crypto.getRandomValues(values);
      const generated = Array.from(values, v => charset[v % charset.length]).join("");
      token.value = generated;
      token.focus();
      say("Generated 32-character token. Click Connect to link with local service.");
    });

    connect.addEventListener("click", () => perform(async () => {
      const secret = token.value.trim();
      if (!secret || secret.length < 32) {
        say("Token must be at least 32 characters. Click 🎲 Generate to create one.");
        return;
      }
      token.value = "";
      const result = await send("MONITOR_CONNECT", { token: secret });
      render(result, true);
      if (result.ok) {
        setup.open = false;
        setText(setupSummaryText, "Local Service Connected ✓");
        say("Connected! Choose passive or scheduled checks and click Save to start monitoring.");
      } else {
        say(errorText(result));
      }
    }));

    [passive, scheduled, timezone, excluded].forEach(control => control.addEventListener("input", () => { dirty = true; }));

    function settingsPayload(paused = false) {
      return {
        passive_enabled: paused ? false : passive.checked,
        scheduled_enabled: paused ? false : scheduled.checked,
        timezone: timezone.value.trim(),
        excluded_sites: excluded.value.split(",").map(value => value.trim()).filter(Boolean)
      };
    }

    save.addEventListener("click", () => perform(async () => {
      const result = await send("MONITOR_SETTINGS", { settings: settingsPayload() });
      render(result, true);
      say(result.ok ? "Monitoring choices saved locally and acknowledged by the service." : `${errorText(result)} Local visits remain paused.`);
    }));

    pause.addEventListener("click", () => perform(async () => {
      const local = snapshot?.preferences;
      const value = { passive_enabled: false, scheduled_enabled: false, timezone: local?.timezone || "UTC", excluded_sites: local?.excluded_sites || [] };
      passive.checked = false;
      scheduled.checked = false;
      const result = await send("MONITOR_SETTINGS", { settings: value });
      render(result, true);
      say(result.ok ? "Local visits paused; passive and scheduled monitoring disabled." : `Local pause requested. ${errorText(result)}`);
    }));

    current.addEventListener("click", () => perform(async () => {
      const result = await send("MONITOR_SCAN_CURRENT", { force: true });
      render(result);
      say(result.ok ? result.reused ? "The service reused an existing job; this is not a fresh check." : "Current public-site job queued." : errorText(result));
    }));

    watch.addEventListener("click", () => perform(async () => {
      const result = await send("MONITOR_CHECK_NOW");
      render(result);
      const skipped = Array.isArray(result.skipped) ? result.skipped : [];
      const note = skipped.length ? ` (${skipped.length} site(s) skipped)` : "";
      say(result.ok ? `Watch-list check queued${note}.` : errorText(result));
    }));

    refresh.addEventListener("click", () => perform(() => refreshAll()));

    async function perform(action) {
      if (busy) return;
      busy = true;
      updateButtons();
      try { await action(); }
      catch { say("Monitoring is unavailable. Refresh to retry; no successful check is assumed."); }
      finally { busy = false; updateButtons(); }
    }

    chrome.runtime.onMessage.addListener((message, sender) => {
      if (sender.id !== chrome.runtime.id || sender.tab || message?.type !== "PROTEX_MONITOR_UPDATED" || refreshTimer || busy || disposed) return;
      refreshTimer = setTimeout(() => {
        refreshTimer = null;
        if (!busy && !disposed && !dashboard.classList.contains("hidden")) perform(() => refreshAll(false));
      }, 1000);
    });

    window.addEventListener("pagehide", () => { disposed = true; clearTimeout(refreshTimer); }, { once: true });
    perform(() => refreshAll());
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount, { once: true });
  else mount();
})();
